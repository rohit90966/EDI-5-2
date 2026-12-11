from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.app import app
from detection.contracts import FindingType, PolicyAction, Severity
from detection.jurisdiction_risk import (
    FATF_CALL_FOR_ACTION_ISO,
    FATF_INCREASED_MONITORING_ISO,
    classify_jurisdiction_tier,
)
from detection.service import MultiDetectorService
from rag_pipeline.rule_engine import calculate_risk_score, evaluate_rules, load_rule_config


def _iso(days_ago: int = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()


# ── 1. Single ₹20,000 international transfer to legitimate destination (US) ─────
def test_single_20k_us_transfer_not_suspicious():
    svc = MultiDetectorService()
    payload = {
        "alert_id": "AUDIT_US_20K",
        "customer_id": "CUST_AUDIT_20K",
        "customer_profile": "Software Engineer",
        "customer_type": "INDIVIDUAL",
        "account_type": "Savings",
        "customer_financials": {"declared_monthly_income": 120000.0},
        "transactions": {"transaction_count": 1, "total_amount": 20000.0, "time_window_days": 1, "destination_country": "US"},
        "enrichment": {
            "customer_profile": {"occupation": "Software Engineer", "customer_type": "INDIVIDUAL", "declared_income": 120000.0},
            "kyc": {"verification_status": "VERIFIED"},
            "accounts": [{"account_id": "ACC_20K_1", "account_type": "SAVINGS", "current_balance": 150000.0, "opened_date": _iso(500)}],
            "transactions": [
                {
                    "txn_id": "TXN_US_20K",
                    "from_account_id": "ACC_20K_1",
                    "to_account_id": "EXT_US_UNI",
                    "amount": 20000.0,
                    "currency": "INR",
                    "channel": "WIRE",
                    "origin_country": "IN",
                    "destination_country": "US",
                    "timestamp": _iso(1),
                    "status": "SETTLED",
                }
            ],
        },
    }
    res = svc.run_analysis(payload, record_ledger=False)
    codes = {f.finding_code for f in res.findings}
    assert "AML-007" not in codes
    assert "AML-CBWTR" not in codes
    assert "AML-S02" not in codes
    assert res.detector_results["rules_engine"]["normalized_score"] == 0.0
    assert res.policy_decision.action != PolicyAction.SAR_DRAFT_ELIGIBLE


# ── 2. ₹5 lakh CBWTR boundary + USD->INR conversion ────────────────────────────
def test_cbwtr_5l_boundary_and_inr_conversion():
    config = load_rule_config()

    # Exact ₹5,00,000 boundary -> NOT > 5,00,000 -> AML-CBWTR does not fire
    payload_eq = {
        "customer_id": "CUST_CBWTR_EQ",
        "customer_profile": "Corporate",
        "customer_type": "BUSINESS",
        "customer_financials": {"declared_monthly_income": 500000.0},
        "enrichment": {
            "transactions": [
                {
                    "txn_id": "TXN_CBWTR_EQ",
                    "from_account_id": "ACC_1",
                    "to_account_id": "EXT_US",
                    "amount": 500000.0,
                    "currency": "INR",
                    "channel": "WIRE",
                    "destination_country": "US",
                    "timestamp": _iso(1),
                    "status": "SETTLED",
                }
            ]
        },
    }
    blocks_eq = evaluate_rules(payload_eq, config)
    assert not any(b["rule_id"] == "AML-CBWTR" for b in blocks_eq)

    # Above threshold via USD conversion: USD 7,000 * 84 = INR 5,88,000 > INR 5,00,000
    payload_usd = {
        "customer_id": "CUST_CBWTR_USD",
        "customer_profile": "Corporate",
        "customer_type": "BUSINESS",
        "customer_financials": {"declared_monthly_income": 1000000.0},
        "enrichment": {
            "transactions": [
                {
                    "txn_id": "TXN_CBWTR_USD",
                    "from_account_id": "ACC_1",
                    "to_account_id": "EXT_US",
                    "amount": 7000.0,
                    "currency": "USD",
                    "channel": "WIRE",
                    "destination_country": "US",
                    "timestamp": _iso(1),
                    "status": "SETTLED",
                }
            ]
        },
    }
    blocks_usd = evaluate_rules(payload_usd, config)
    cbwtr = next(b for b in blocks_usd if b["rule_id"] == "AML-CBWTR")
    assert cbwtr["finding_type"] == FindingType.STATUTORY_REPORTING_CONDITION.value
    # Statutory reporting condition alone does NOT inflate AML suspicion score
    score, level = calculate_risk_score(blocks_usd)
    assert score == 0.0 and level == "LOW"


# ── 3. ₹10 lakh CTR boundary test ─────────────────────────────────────────────
def test_ctr_10l_boundary():
    config = load_rule_config()

    payload_eq = {
        "customer_id": "CUST_CTR_EQ",
        "customer_profile": "Retail business owner",
        "customer_type": "BUSINESS",
        "enrichment": {
            "transactions": [
                {
                    "txn_id": "TXN_CTR_EQ",
                    "from_account_id": "EXT_CASH",
                    "to_account_id": "ACC_C1",
                    "amount": 1000000.0,
                    "currency": "INR",
                    "channel": "CASH",
                    "transaction_type": "CASH_DEPOSIT",
                    "destination_country": "IN",
                    "timestamp": _iso(1),
                    "status": "SETTLED",
                }
            ]
        },
    }
    assert not any(b["rule_id"] == "AML-S03" for b in evaluate_rules(payload_eq, config))

    payload_gt = {
        "customer_id": "CUST_CTR_GT",
        "customer_profile": "Retail business owner",
        "customer_type": "BUSINESS",
        "enrichment": {
            "transactions": [
                {
                    "txn_id": "TXN_CTR_GT",
                    "from_account_id": "EXT_CASH",
                    "to_account_id": "ACC_C1",
                    "amount": 1000001.0,
                    "currency": "INR",
                    "channel": "CASH",
                    "transaction_type": "CASH_DEPOSIT",
                    "destination_country": "IN",
                    "timestamp": _iso(1),
                    "status": "SETTLED",
                }
            ]
        },
    }
    blocks_gt = evaluate_rules(payload_gt, config)
    s03 = next(b for b in blocks_gt if b["rule_id"] == "AML-S03")
    assert s03["finding_type"] == FindingType.STATUTORY_REPORTING_CONDITION.value
    score, _ = calculate_risk_score(blocks_gt)
    assert score == 0.0


# ── 4. Connected vs unconnected monthly cash transactions ─────────────────────
def test_connected_vs_unconnected_monthly_cash():
    config = load_rule_config()

    # Connected: 2 cash deposits on the SAME account within 30 days totaling > 10L
    connected_payload = {
        "customer_id": "CUST_CASH_CONN",
        "customer_profile": "Retail business owner",
        "customer_type": "BUSINESS",
        "enrichment": {
            "transactions": [
                {"txn_id": "CC_1", "to_account_id": "ACC_SAME", "amount": 600000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "timestamp": _iso(5), "status": "SETTLED"},
                {"txn_id": "CC_2", "to_account_id": "ACC_SAME", "amount": 550000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "timestamp": _iso(2), "status": "SETTLED"},
            ]
        },
    }
    assert any(b["rule_id"] == "AML-H01" for b in evaluate_rules(connected_payload, config))

    # Unconnected: 2 cash deposits on DIFFERENT accounts (or explicitly unconnected) -> AML-H01 must NOT fire
    unconnected_payload = {
        "customer_id": "CUST_CASH_UNCONN",
        "customer_profile": "Retail business owner",
        "customer_type": "BUSINESS",
        "enrichment": {
            "transactions": [
                {"txn_id": "UC_1", "to_account_id": "ACC_A", "amount": 600000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "timestamp": _iso(5), "status": "SETTLED"},
                {"txn_id": "UC_2", "to_account_id": "ACC_B", "amount": 550000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "timestamp": _iso(2), "status": "SETTLED"},
            ]
        },
    }
    assert not any(b["rule_id"] == "AML-H01" for b in evaluate_rules(unconnected_payload, config))


# ── 5. Six deposits near ₹50,000 != statutory AML violation ───────────────────
def test_six_near_50k_deposits_not_statutory_violation():
    config = load_rule_config()
    payload = {
        "customer_id": "CUST_SUB50K",
        "customer_profile": "Retail business owner",
        "customer_type": "BUSINESS",
        "customer_financials": {"declared_monthly_income": 200000.0},
        "enrichment": {
            "transactions": [
                {"txn_id": f"S50_{i}", "to_account_id": "ACC_S50", "amount": 48000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "timestamp": _iso(i + 1), "status": "SETTLED"}
                for i in range(6)
            ]
        },
    }
    blocks = evaluate_rules(payload, config)
    b008 = next(b for b in blocks if b["rule_id"] == "AML-008")
    assert b008["finding_type"] == FindingType.MONITORING_ALERT.value
    assert b008["threshold_metadata"]["classification"] == "TYPOLOGY"
    assert not any(b["finding_type"] == FindingType.STATUTORY_REPORTING_CONDITION.value for b in blocks)


# ── 6. Legitimate high-volume business not flagged solely on txn count ─────────
def test_legitimate_high_volume_business_not_flagged_on_count():
    config = load_rule_config()
    payload = {
        "customer_id": "CUST_BIZ_HV",
        "customer_profile": "Business",
        "customer_type": "BUSINESS",
        "customer_financials": {"declared_monthly_income": 200000.0},
        "enrichment": {
            "customer_profile": {"occupation": "Business", "customer_type": "BUSINESS", "declared_income": 200000.0},
            "accounts": [{"account_id": "ACC_BIZ_1", "account_type": "CURRENT", "current_balance": 500000.0, "opened_date": _iso(700)}],
            "transactions": [
                {
                    "txn_id": f"BIZ_{i}",
                    "from_account_id": f"EXT_CUST_{i}",
                    "to_account_id": "ACC_BIZ_1",
                    "amount": 50000.0,
                    "currency": "INR",
                    "channel": "NEFT",
                    "origin_country": "IN",
                    "destination_country": "IN",
                    "timestamp": _iso(i % 25 + 1),
                    "status": "SETTLED",
                }
                for i in range(30)
            ],
        },
    }
    blocks = evaluate_rules(payload, config)
    rule_ids = {b["rule_id"] for b in blocks}
    assert "AML-001" not in rule_ids
    assert "AML-004" not in rule_ids
    assert "AML-009" not in rule_ids


# ── 7. Dormant account reactivation with documented explanation ───────────────
def test_dormant_reactivation_with_documented_explanation():
    config = load_rule_config()
    txns_explained = [
        {"txn_id": "DORM_OLD", "from_account_id": "EXT_1", "to_account_id": "ACC_D", "amount": 5000.0, "currency": "INR", "timestamp": _iso(150), "status": "SETTLED"},
        {"txn_id": "DORM_NEW", "from_account_id": "EXT_FD", "to_account_id": "ACC_D", "amount": 350000.0, "currency": "INR", "timestamp": _iso(1), "status": "SETTLED", "metadata_json": {"documented_explanation": "FD Maturity", "legitimate_purpose_verified": True}},
    ]
    blocks_ok = evaluate_rules({"customer_id": "CUST_DORM_OK", "enrichment": {"transactions": txns_explained}}, config)
    assert not any(b["rule_id"] == "AML-S05" for b in blocks_ok)

    txns_unexplained = [
        {"txn_id": "DORM_OLD2", "from_account_id": "EXT_1", "to_account_id": "ACC_D2", "amount": 5000.0, "currency": "INR", "timestamp": _iso(150), "status": "SETTLED"},
        {"txn_id": "DORM_NEW2", "from_account_id": "EXT_UNK", "to_account_id": "ACC_D2", "amount": 350000.0, "currency": "INR", "timestamp": _iso(1), "status": "SETTLED"},
    ]
    blocks_flag = evaluate_rules({"customer_id": "CUST_DORM_FL", "enrichment": {"transactions": txns_unexplained}}, config)
    assert any(b["rule_id"] == "AML-S05" for b in blocks_flag)


# ── 8. Grey-list transfer without other suspicious indicators ─────────────────
def test_grey_list_transfer_without_corroboration():
    config = load_rule_config()
    assert "KE" in FATF_INCREASED_MONITORING_ISO
    payload = {
        "customer_id": "CUST_GREY_BENIGN",
        "customer_profile": "Business",
        "customer_type": "BUSINESS",
        "customer_financials": {"declared_monthly_income": 200000.0},
        "enrichment": {
            "customer_profile": {"occupation": "Business", "customer_type": "BUSINESS", "declared_income": 200000.0},
            "transactions": [
                {"txn_id": "GREY_1", "from_account_id": "ACC_G", "to_account_id": "EXT_KE", "amount": 300000.0, "currency": "INR", "channel": "WIRE", "destination_country": "KE", "timestamp": _iso(5), "status": "SETTLED"}
            ],
        },
    }
    blocks = evaluate_rules(payload, config)
    assert not any(b["rule_id"] == "AML-G02" for b in blocks)


# ── 9. Offshore corridor transfer handled separately from FATF Call for Action ──
def test_offshore_corridor_separated_from_fatf_call_for_action():
    assert "AE" not in FATF_CALL_FOR_ACTION_ISO
    assert "KY" not in FATF_CALL_FOR_ACTION_ISO
    assert classify_jurisdiction_tier("UAE") == "INTERNAL_OFFSHORE_CORRIDOR"
    assert classify_jurisdiction_tier("CAYMAN") == "INTERNAL_OFFSHORE_CORRIDOR"
    assert classify_jurisdiction_tier("IR") == "FATF_CALL_FOR_ACTION"

    config = load_rule_config()
    payload = {
        "customer_id": "CUST_UAE",
        "enrichment": {
            "transactions": [
                {"txn_id": "UAE_1", "from_account_id": "ACC_U", "to_account_id": "EXT_UAE", "amount": 250000.0, "currency": "INR", "channel": "WIRE", "destination_country": "UAE", "timestamp": _iso(2), "status": "SETTLED"}
            ]
        },
    }
    blocks = evaluate_rules(payload, config)
    ids = {b["rule_id"] for b in blocks}
    assert "AML-G03" in ids
    assert "AML-006" not in ids


# ── 10. Partial trade invoice payment without automatic TBML suspicion ─────────
def test_partial_trade_invoice_payment_no_tbml():
    config = load_rule_config()
    payload = {
        "customer_id": "CUST_TBML_PARTIAL",
        "customer_profile": "Business",
        "customer_type": "BUSINESS",
        "enrichment": {
            "transactions": [
                {
                    "txn_id": "TBML_P1",
                    "from_account_id": "ACC_T",
                    "to_account_id": "EXT_SUP",
                    "amount": 200000.0,
                    "currency": "INR",
                    "channel": "WIRE",
                    "destination_country": "DE",
                    "timestamp": _iso(2),
                    "status": "SETTLED",
                    "metadata_json": {
                        "invoice_amount": 500000.0,
                        "partial_payment": True,
                        "payment_terms": "40% advance milestone",
                    },
                }
            ]
        },
    }
    blocks = evaluate_rules(payload, config)
    assert not any(b["rule_id"] == "AML-T01" for b in blocks)


# ── 11. Failed & reversed transactions excluded from settled-volume totals ────
def test_failed_and_reversed_excluded_from_settled_totals():
    config = load_rule_config()
    payload = {
        "customer_id": "CUST_REV",
        "customer_profile": "Salaried employee",
        "customer_type": "INDIVIDUAL",
        "enrichment": {
            "transactions": [
                {"txn_id": "TXN_OK", "amount": 25000.0, "currency": "INR", "timestamp": _iso(2), "status": "SETTLED"},
                {"txn_id": "TXN_FAIL", "amount": 1500000.0, "currency": "INR", "timestamp": _iso(2), "status": "FAILED"},
                {"txn_id": "TXN_REV", "amount": 1500000.0, "currency": "INR", "timestamp": _iso(1), "status": "REVERSED", "transaction_type": "REVERSAL"},
                {"txn_id": "TXN_PEND", "amount": 1500000.0, "currency": "INR", "timestamp": _iso(1), "status": "PENDING"},
            ]
        },
    }
    blocks = evaluate_rules(payload, config)
    assert not any(b["rule_id"] in ("AML-004", "AML-005", "AML-S03") for b in blocks)


# ── 12. Missing income, missing balance, and insufficient customer history ────
def test_missing_income_balance_and_insufficient_history():
    svc = MultiDetectorService()
    # Insufficient history (0 settled txns)
    res_empty = svc.run_analysis(
        {
            "alert_id": "AUDIT_EMPTY",
            "customer_id": "CUST_EMPTY",
            "enrichment": {"kyc": None, "accounts": [], "transactions": []},
        },
        record_ledger=False,
    )
    assert res_empty.policy_decision.action == PolicyAction.INSUFFICIENT_DATA

    # Missing income & missing balance with valid txn -> income/balance rules do not fire
    config = load_rule_config()
    blocks = evaluate_rules(
        {
            "customer_id": "CUST_NO_INC",
            "enrichment": {
                "accounts": [{"account_id": "ACC_NB", "account_type": "SAVINGS", "current_balance": None}],
                "transactions": [{"txn_id": "T_NI", "to_account_id": "ACC_NB", "amount": 250000.0, "currency": "INR", "timestamp": _iso(1), "status": "SETTLED"}],
            },
        },
        config,
    )
    ids = {b["rule_id"] for b in blocks}
    assert "AML-S01" not in ids
    assert "AML-009" not in ids
    assert "AML-A01" not in ids


# ── 13. Zero-balance account handling (no ZeroDivisionError or fake ratio) ────
def test_zero_balance_account_handling():
    config = load_rule_config()
    blocks = evaluate_rules(
        {
            "customer_id": "CUST_ZERO_BAL",
            "enrichment": {
                "accounts": [{"account_id": "ACC_ZB", "account_type": "SAVINGS", "current_balance": 0.0}],
                "transactions": [{"txn_id": "T_ZB", "from_account_id": "ACC_ZB", "to_account_id": "EXT_1", "amount": 300000.0, "currency": "INR", "timestamp": _iso(1), "status": "SETTLED"}],
            },
        },
        config,
    )
    assert not any(b["rule_id"] == "AML-A01" for b in blocks)


# ── 14. Sanctions fuzzy match vs verified match ───────────────────────────────
def test_sanctions_fuzzy_vs_confirmed_match():
    svc = MultiDetectorService()
    fuzzy_res = svc.run_analysis(
        {
            "alert_id": "AUDIT_SANC_FUZZY",
            "customer_id": "CUST_FUZZY",
            "sanctions_fuzzy_hit": True,
            "sanctions_match_confirmed": False,
            "enrichment": {
                "transactions": [
                    {"txn_id": "T_FZ", "from_account_id": "ACC_F", "to_account_id": "EXT_F", "amount": 50000.0, "currency": "INR", "timestamp": _iso(1), "status": "SETTLED", "metadata_json": {"sanctions_fuzzy_hit": True}}
                ]
            },
        },
        record_ledger=False,
    )
    fuzzy_codes = {f.finding_code for f in fuzzy_res.findings}
    assert "AML-S04F" in fuzzy_codes
    assert "AML-S04" not in fuzzy_codes
    assert fuzzy_res.policy_decision.action != PolicyAction.SAR_DRAFT_ELIGIBLE

    confirmed_res = svc.run_analysis(
        {
            "alert_id": "AUDIT_SANC_CONF",
            "customer_id": "CUST_CONF",
            "sanctions_match_confirmed": True,
            "enrichment": {
                "transactions": [
                    {"txn_id": "T_CF", "from_account_id": "ACC_C", "to_account_id": "EXT_C", "amount": 50000.0, "currency": "INR", "timestamp": _iso(1), "status": "SETTLED", "metadata_json": {"sanctions_match_confirmed": True}}
                ]
            },
        },
        record_ledger=False,
    )
    conf_finding = next(f for f in confirmed_res.findings if f.finding_code == "AML-S04")
    assert conf_finding.finding_type == FindingType.SANCTIONS_REVIEW
    assert conf_finding.severity == Severity.CRITICAL
    assert confirmed_res.policy_decision.action == PolicyAction.SAR_DRAFT_ELIGIBLE


# ── 15. End-to-End Integration via Scenario Studio APIs ───────────────────────
def test_custom_studio_integration_benign_vs_cbwtr_fx():
    with TestClient(app) as client:
        token = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        suffix = uuid4().hex[:8]

        c_resp = client.post(
            "/studio/customers",
            json={
                "full_name": f"Audit Custom {suffix}",
                "customer_type": "INDIVIDUAL",
                "occupation": "Software Engineer",
                "declared_income": 150000.0,
                "country_of_residence": "IN",
                "kyc_verification_status": "VERIFIED",
            },
            headers=headers,
        )
        assert c_resp.status_code == 200
        cid = c_resp.json()["customer_id"]

        a_resp = client.post(
            "/studio/accounts",
            json={
                "customer_id": cid,
                "account_type": "SAVINGS",
                "currency": "INR",
                "country": "IN",
                "current_balance": 400000.0,
            },
            headers=headers,
        )
        assert a_resp.status_code == 200
        aid = a_resp.json()["account_id"]

        # Add a single ₹20,000 US transfer -> low risk
        t_resp = client.post(
            "/studio/transactions",
            json={
                "from_account_id": aid,
                "to_account_id": f"EXT_US_{suffix}",
                "amount": 20000.0,
                "currency": "INR",
                "origin_country": "IN",
                "destination_country": "US",
                "transaction_type": "WIRE",
                "channel": "WIRE",
                "status": "SETTLED",
                "timestamp": _iso(1),
            },
            headers=headers,
        )
        assert t_resp.status_code == 200

        inv_resp = client.post(
            "/studio/investigations",
            json={"customer_id": cid, "lookback_days": 30},
            headers=headers,
        )
        assert inv_resp.status_code == 200
        inv_data = inv_resp.json()
        det_results = inv_data.get("detector_results") or {}
        if "rules_engine" in det_results:
            assert det_results["rules_engine"]["normalized_score"] == 0.0
        assert inv_data.get("policy_action") != PolicyAction.SAR_DRAFT_ELIGIBLE.value
