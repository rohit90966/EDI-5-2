"""
Phase 8 Automated Validation Suite:
Research-Backed AML Red Flag Indicators across Rules (v3), Isolation Forest (20-feature v2026.3),
and Causal NetworkX Graph (v2.1):
- Single-transaction red flags (AML-S01..S05) vs benign ₹20K US & business payments
- Account & Cash indicators (AML-A01, AML-A02, AML-H01)
- TBML (AML-T01), Sanctions vs fuzzy name separation, Unverified KYC (AML-K01)
- FATF Black List vs Grey List (AML-G02) vs Low-Risk Partners
- Shared Beneficial Ownership graph detection & single-txn graph INSUFFICIENT_DATA
- GET /rules/catalog RBAC threshold masking
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.app import app
from detection.contracts import DetectorStatus, PolicyAction
from detection.jurisdiction_risk import classify_jurisdiction_tier
from detection.service import MultiDetectorService
from graph.graph_detector import GraphLaunderingDetector
from ml.anomaly_detector import IsolationForestDetector
from ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION


def _iso(days_ago: float = 0.0, hours_ago: float = 0.0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago, hours=hours_ago)).isoformat()


def test_jurisdiction_tiers_distinguish_blacklist_greylist_offshore_and_lowrisk():
    assert classify_jurisdiction_tier("IR") == "FATF_CALL_FOR_ACTION"
    assert classify_jurisdiction_tier("KP") == "FATF_CALL_FOR_ACTION"
    assert classify_jurisdiction_tier("KE") == "FATF_INCREASED_MONITORING"
    assert classify_jurisdiction_tier("UAE") == "INTERNAL_OFFSHORE_CORRIDOR"
    assert classify_jurisdiction_tier("US") == "LOW_RISK_PARTNER"
    assert classify_jurisdiction_tier("IN") == "DOMESTIC"


def test_isolation_forest_20_feature_pipeline_and_artifact():
    assert len(FEATURE_NAMES) == 20
    assert FEATURE_SCHEMA_VERSION == "2026.3"
    det = IsolationForestDetector()
    res = det.analyze_transactions([
        {"txn_id": "IF_20_1", "amount": 20000.0, "txn_type": "debit", "country": "US", "channel": "ONLINE", "timestamp": _iso(hours_ago=2), "status": "SETTLED"}
    ])
    assert det.artifact_loaded is True
    assert res.status == DetectorStatus.PARTIAL
    assert res.findings == []


def test_single_transaction_red_flags_and_benign_controls():
    svc = MultiDetectorService()

    # 1. Benign single ₹20,000 transfer to US -> LOW risk, zero findings
    benign_us = {
        "alert_id": "VAL_BEN_US",
        "customer_id": "CUST_VAL_BEN_US",
        "customer_profile": "Software Engineer",
        "customer_type": "INDIVIDUAL",
        "account_type": "Savings",
        "customer_financials": {"declared_monthly_income": 150000.0},
        "transactions": {"transaction_count": 1, "total_amount": 20000.0, "time_window_days": 1, "destination_country": "US"},
        "enrichment": {
            "accounts": [{"account_id": "ACC_V_1", "account_type": "SAVINGS", "opened_date": _iso(days_ago=400)}],
            "transactions": [{"txn_id": "TV_1", "from_account_id": "ACC_V_1", "to_account_id": "EXT_US_1", "amount": 20000.0, "currency": "INR", "origin_country": "IN", "destination_country": "US", "timestamp": _iso(hours_ago=4), "status": "SETTLED"}],
        },
    }
    r_ben = svc.run_analysis(benign_us, record_ledger=False)
    assert r_ben.findings == []
    assert r_ben.risk_tier == "LOW"
    assert r_ben.detector_results["graph_detector"]["status"] == DetectorStatus.INSUFFICIENT_DATA

    # 2. Single ₹800,000 cross-border wire by student earning ₹30,000 -> AML-S01 + AML-S02
    susp_single = {
        "alert_id": "VAL_SUSP_S1",
        "customer_id": "CUST_VAL_S1",
        "customer_profile": "Student",
        "customer_type": "INDIVIDUAL",
        "account_type": "Savings",
        "customer_financials": {"declared_monthly_income": 30000.0},
        "transactions": {"transaction_count": 1, "total_amount": 800000.0, "time_window_days": 1, "destination_country": "US"},
        "enrichment": {
            "accounts": [{"account_id": "ACC_V_2", "account_type": "SAVINGS", "opened_date": _iso(days_ago=400)}],
            "transactions": [{"txn_id": "TV_2", "from_account_id": "ACC_V_2", "to_account_id": "EXT_US_2", "amount": 800000.0, "currency": "INR", "origin_country": "IN", "destination_country": "US", "timestamp": _iso(hours_ago=4), "status": "SETTLED"}],
        },
    }
    r_s1 = svc.run_analysis(susp_single, record_ledger=False)
    codes_s1 = {f.finding_code for f in r_s1.findings}
    assert "AML-S01" in codes_s1
    assert "AML-S02" in codes_s1
    assert r_s1.policy_action == PolicyAction.SAR_DRAFT_ELIGIBLE

    # 3. Legitimate Business ₹450,000 payment on ₹150,000 income (3x < 15x business limit) -> NO AML-S01
    legit_biz = {
        "alert_id": "VAL_BIZ_OK",
        "customer_id": "CUST_VAL_BIZ",
        "customer_profile": "Business",
        "customer_type": "BUSINESS",
        "account_type": "Current",
        "customer_financials": {"declared_monthly_income": 150000.0},
        "transactions": {"transaction_count": 1, "total_amount": 450000.0, "time_window_days": 1, "destination_country": "US"},
        "enrichment": {
            "customer_profile": {"occupation": "Business", "customer_type": "BUSINESS", "declared_income": 150000.0},
            "accounts": [{"account_id": "ACC_V_BIZ", "account_type": "CURRENT", "opened_date": _iso(days_ago=600)}],
            "transactions": [{"txn_id": "TV_B1", "from_account_id": "ACC_V_BIZ", "to_account_id": "EXT_US_SUP", "amount": 450000.0, "currency": "INR", "origin_country": "IN", "destination_country": "US", "timestamp": _iso(hours_ago=3), "status": "SETTLED"}],
        },
    }
    r_biz = svc.run_analysis(legit_biz, record_ledger=False)
    assert "AML-S01" not in {f.finding_code for f in r_biz.findings}

    # 4. Confirmed Sanctions Hit (AML-S04) -> CRITICAL + SAR_DRAFT_ELIGIBLE
    sanc_hit = {
        "alert_id": "VAL_SANC",
        "customer_id": "CUST_VAL_SANC",
        "customer_profile": "Trader",
        "account_type": "Current",
        "customer_financials": {"declared_monthly_income": 200000.0},
        "transactions": {"transaction_count": 1, "total_amount": 150000.0, "time_window_days": 1, "destination_country": "IN"},
        "enrichment": {
            "accounts": [{"account_id": "ACC_V_SANC", "account_type": "CURRENT", "opened_date": _iso(days_ago=300)}],
            "transactions": [{"txn_id": "TV_SANC", "from_account_id": "ACC_V_SANC", "to_account_id": "EXT_SANC", "amount": 150000.0, "currency": "INR", "origin_country": "IN", "destination_country": "IN", "timestamp": _iso(hours_ago=2), "status": "SETTLED", "metadata_json": {"sanctions_match_confirmed": True}}],
        },
    }
    r_sanc = svc.run_analysis(sanc_hit, record_ledger=False)
    assert "AML-S04" in {f.finding_code for f in r_sanc.findings}
    assert r_sanc.policy_action == PolicyAction.SAR_DRAFT_ELIGIBLE


def test_cash_ctr_tbml_turnover_greylist_kyc_and_shared_ownership():
    svc = MultiDetectorService()
    payload = {
        "alert_id": "VAL_MULTI_CAT",
        "customer_id": "CUST_VAL_MC",
        "customer_profile": "Business",
        "customer_type": "BUSINESS",
        "account_type": "Current",
        "customer_financials": {"declared_monthly_income": 200000.0},
        "transactions": {"transaction_count": 4, "total_amount": 1650000.0, "time_window_days": 10, "destination_country": "KE"},
        "enrichment": {
            "customer_profile": {"occupation": "Business", "customer_type": "BUSINESS", "declared_income": 200000.0},
            "kyc": {"verification_status": "PENDING"},
            "accounts": [{"account_id": "ACC_MC_1", "account_type": "CURRENT", "current_balance": 25000.0, "opened_date": _iso(days_ago=300)}],
            "transactions": [
                {"txn_id": "MC_CASH_1", "from_account_id": "EXT_C1", "to_account_id": "ACC_MC_1", "amount": 600000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "origin_country": "IN", "destination_country": "IN", "timestamp": _iso(days_ago=5), "status": "SETTLED"},
                {"txn_id": "MC_CASH_2", "from_account_id": "EXT_C2", "to_account_id": "ACC_MC_1", "amount": 550000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "origin_country": "IN", "destination_country": "IN", "timestamp": _iso(days_ago=3), "status": "SETTLED"},
                {"txn_id": "MC_TBML_1", "from_account_id": "ACC_MC_1", "to_account_id": "EXT_KE_IMP", "amount": 500000.0, "currency": "INR", "channel": "WIRE", "origin_country": "IN", "destination_country": "KE", "timestamp": _iso(days_ago=1), "status": "SETTLED", "metadata_json": {"invoice_amount": 300000.0}},
            ],
        },
    }
    res = svc.run_analysis(payload, record_ledger=False)
    codes = {f.finding_code for f in res.findings}
    assert "AML-H01" in codes      # Connected monthly cash > 10L
    assert "AML-T01" in codes      # TBML 66.7% invoice variance
    assert "AML-A01" in codes      # Turnover/balance ratio > 10x
    assert "AML-K01" in codes      # Unverified KYC + high value
    assert "AML-G02" in codes      # FATF Grey List (KE, 30 Oct 2026) corroborated >= 250k

    # Graph detector: Shared Beneficial Ownership across 3 related accounts
    gdet = GraphLaunderingDetector()
    own_accs = [
        {"account_id": "ACC_O1", "is_joint": True},
        {"account_id": "ACC_O2", "is_joint": False},
        {"account_id": "ACC_O3", "is_joint": True},
    ]
    own_txns = [
        {"txn_id": "O_1", "from_account_id": "ACC_O1", "to_account_id": "ACC_O2", "amount": 120000.0, "currency": "INR", "timestamp": _iso(hours_ago=5), "status": "SETTLED"},
        {"txn_id": "O_2", "from_account_id": "ACC_O2", "to_account_id": "ACC_O3", "amount": 115000.0, "currency": "INR", "timestamp": _iso(hours_ago=3), "status": "SETTLED"},
        {"txn_id": "O_3", "from_account_id": "ACC_O3", "to_account_id": "ACC_O1", "amount": 110000.0, "currency": "INR", "timestamp": _iso(hours_ago=1), "status": "SETTLED"},
    ]
    g_res = gdet.analyze(own_txns, accounts=own_accs, customer_context={"occupation": "Analyst", "customer_type": "INDIVIDUAL"})
    assert "SHARED_BENEFICIAL_OWNERSHIP" in {f.finding_code for f in g_res.findings}


def test_rules_catalog_endpoint_rbac_transparency():
    with TestClient(app) as client:
        tok_a = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        tok_m = client.post("/login", json={"username": "manager", "password": "password123"}).json()["access_token"]

        r_a = client.get("/rules/catalog", headers={"Authorization": f"Bearer {tok_a}"})
        assert r_a.status_code == 200
        assert "note" in r_a.json()["thresholds"]
        assert len(r_a.json()["rules"]) >= 20

        r_m = client.get("/rules/catalog", headers={"Authorization": f"Bearer {tok_m}"})
        assert r_m.status_code == 200
        assert "ctr_statutory_inr" in r_m.json()["thresholds"]
