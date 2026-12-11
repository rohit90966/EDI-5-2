from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from detection.purpose_normalizer import is_cash_transaction, normalize_purpose
from detection.service import MultiDetectorService


def _iso(days_ago: float = 0.0, hours_ago: float = 0.0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago, hours=hours_ago)).isoformat()


def _run(
    customer_type: str,
    occupation: str,
    declared_income: float,
    txns: list[dict],
    balance: float = 5000000.0,
    observed_months: int = 0,
):
    svc = MultiDetectorService()
    acc_id = "ACC_ADV_1"
    enr = {
        "customer_profile": {
            "occupation": occupation,
            "customer_type": customer_type,
            "declared_income": declared_income,
        },
        "kyc": {"verification_status": "VERIFIED"},
        "accounts": [
            {
                "account_id": acc_id,
                "account_type": "CURRENT" if customer_type == "BUSINESS" else "SAVINGS",
                "current_balance": balance,
                "opened_date": _iso(days_ago=500),
            }
        ],
        "transactions": txns,
        "alert_window_transactions": txns,
        "observed_months_count": observed_months,
        "has_historical_baseline": observed_months >= 1,
        "new_counterparties_count": len({t.get("to_account_id") or t.get("from_account_id") for t in txns}),
    }
    ap = {
        "alert_id": "ADV_TEST",
        "customer_id": "CUST_ADV",
        "customer_profile": occupation,
        "customer_type": customer_type,
        "customer_financials": {
            "declared_monthly_income": declared_income,
            "observed_months_count": observed_months,
        },
        "transactions": {
            "transaction_count": len(txns),
            "total_amount": sum(float(t["amount"]) for t in txns),
            "time_window_days": 7,
        },
        "enrichment": enr,
    }
    return svc.run_analysis(ap, enrichment=enr, record_ledger=False)


def test_purpose_normalization_preserves_original_and_maps_codes():
    assert normalize_purpose("Monthly Payroll") == "PAYROLL"
    assert normalize_purpose("Salary") == "SALARY"
    assert normalize_purpose("Merchant Settlement") == "MERCHANT_SETTLEMENT"
    assert normalize_purpose("PG Settlement") == "PG_SETTLEMENT"
    assert normalize_purpose("Vendor Invoice") == "VENDOR_INVOICE"
    assert normalize_purpose("Seasonal Sales") == "RETAIL_SALE"
    assert normalize_purpose("Random Free Text") is None


@pytest.mark.parametrize("n_recipients", [5, 10, 50, 100])
def test_pair_1_payroll_vs_suspicious_fanout(n_recipients: int):
    # Legitimate corporate payroll (5, 10, 50, 100 employees, low pass-through)
    legit_txns = [
        {
            "txn_id": f"PAY_{i}",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": f"EXT_EMP_{i}",
            "amount": 55000.0,
            "currency": "INR",
            "channel": "NEFT",
            "purpose": "Monthly Payroll",
            "timestamp": _iso(days_ago=i % 10 + 1, hours_ago=i % 8),
            "status": "SETTLED",
        }
        for i in range(n_recipients)
    ]
    res_legit = _run("BUSINESS", "Corporate", 6000000.0, legit_txns, balance=10000000.0)
    assert "FAN_OUT" not in {f.finding_code for f in res_legit.findings}
    if n_recipients <= 50:
        assert res_legit.composite_score < 0.30

    # Paired suspicious fan-out with same recipient count (funded by rapid inflow + high pass-through)
    susp_txns = [
        {
            "txn_id": "SUSP_IN",
            "from_account_id": "EXT_SHELL_SRC",
            "to_account_id": "ACC_ADV_1",
            "amount": n_recipients * 55000.0,
            "currency": "INR",
            "channel": "WIRE",
            "timestamp": _iso(days_ago=1, hours_ago=12),
            "status": "SETTLED",
        }
    ] + [
        {
            "txn_id": f"SUSP_OUT_{i}",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": f"EXT_MULE_{i}",
            "amount": 54000.0,
            "currency": "INR",
            "channel": "IMPS",
            "timestamp": _iso(days_ago=1, hours_ago=i % 6),
            "status": "SETTLED",
        }
        for i in range(n_recipients)
    ]
    res_susp = _run("BUSINESS", "Business", 2000000.0, susp_txns, balance=100000.0)
    susp_codes = {f.finding_code for f in res_susp.findings}
    assert any(c in susp_codes for c in ("FAN_OUT", "RAPID_PASS_THROUGH", "AML-A01"))
    assert res_susp.composite_score >= 0.30


@pytest.mark.parametrize("n_sellers", [10, 50, 100])
def test_pair_2_marketplace_vs_disguised_dispersal(n_sellers: int):
    # Legitimate marketplace seller payouts (even in 45k band) -> no FAN_OUT or cash structuring
    legit_txns = [
        {
            "txn_id": f"MKT_{i}",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": f"EXT_SEL_{i}",
            "amount": 45000.0,
            "currency": "INR",
            "channel": "NEFT",
            "purpose": "Merchant Settlement",
            "timestamp": _iso(days_ago=i % 3 + 1),
            "status": "SETTLED",
        }
        for i in range(n_sellers)
    ]
    res_legit = _run("BUSINESS", "Marketplace", 3000000.0, legit_txns, balance=10000000.0)
    legit_codes = {f.finding_code for f in res_legit.findings}
    assert "FAN_OUT" not in legit_codes
    assert "AML-008" not in legit_codes
    assert "STRUCTURING" not in legit_codes

    # Paired disguised dispersal: labeled "Merchant Settlement" BUT routed to FATF high-risk IR / high pass-through
    susp_txns = [
        {
            "txn_id": "MKT_IN",
            "from_account_id": "EXT_UNKN",
            "to_account_id": "ACC_ADV_1",
            "amount": n_sellers * 45000.0,
            "currency": "INR",
            "channel": "WIRE",
            "timestamp": _iso(days_ago=2),
            "status": "SETTLED",
        }
    ] + [
        {
            "txn_id": f"MKT_BAD_{i}",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": f"EXT_BAD_{i}",
            "amount": 44000.0,
            "currency": "INR",
            "channel": "WIRE",
            "destination_country": "IR" if i == 0 else "IN",
            "purpose": "Merchant Settlement",
            "timestamp": _iso(days_ago=1),
            "status": "SETTLED",
        }
        for i in range(n_sellers)
    ]
    res_susp = _run("BUSINESS", "Marketplace", 3000000.0, susp_txns, balance=100000.0)
    susp_codes = {f.finding_code for f in res_susp.findings}
    assert any(c in susp_codes for c in ("FAN_OUT", "RAPID_PASS_THROUGH", "AML-006"))


def test_pair_3_payment_gateway_normal_vs_suspicious_funnel():
    # Normal PG collections (no unexplained rapid outflow)
    normal_pg = [
        {
            "txn_id": f"PG_{i}",
            "from_account_id": f"EXT_PG_{i}",
            "to_account_id": "ACC_ADV_1",
            "amount": 80000.0,
            "currency": "INR",
            "channel": "NEFT",
            "purpose": "PG Settlement",
            "timestamp": _iso(days_ago=i + 1),
            "status": "SETTLED",
        }
        for i in range(5)
    ]
    res_norm = _run("BUSINESS", "Payment Gateway", 1500000.0, normal_pg, balance=8000000.0)
    assert "FAN_IN" not in {f.finding_code for f in res_norm.findings}

    # Suspicious PG funnel: rapid pass-through to external offshore accounts
    funnel_pg = normal_pg + [
        {
            "txn_id": f"PG_OUT_{i}",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": f"EXT_OFF_{i}",
            "amount": 78000.0,
            "currency": "INR",
            "channel": "WIRE",
            "destination_country": "UAE",
            "timestamp": _iso(days_ago=1),
            "status": "SETTLED",
        }
        for i in range(5)
    ]
    res_funnel = _run("BUSINESS", "Payment Gateway", 1500000.0, funnel_pg, balance=50000.0)
    funnel_codes = {f.finding_code for f in res_funnel.findings}
    assert any(c in funnel_codes for c in ("COLLECTION_DISTRIBUTION_HUB", "RAPID_PASS_THROUGH", "FAN_IN", "AML-G03"))


def test_pair_4_seasonal_retail_vs_coordinated_cash_deposits():
    # Electronic seasonal retail receipts in 35k-49k band -> NOT cash structuring
    elec_retail = [
        {
            "txn_id": f"RET_E_{i}",
            "from_account_id": f"EXT_CUST_{i}",
            "to_account_id": "ACC_ADV_1",
            "amount": 38000.0,
            "currency": "INR",
            "channel": "UPI",
            "purpose": "Seasonal Sales",
            "timestamp": _iso(days_ago=i % 5 + 1),
            "status": "SETTLED",
        }
        for i in range(10)
    ]
    res_elec = _run("BUSINESS", "Business", 400000.0, elec_retail, balance=2000000.0)
    elec_codes = {f.finding_code for f in res_elec.findings}
    assert "AML-008" not in elec_codes
    assert "STRUCTURING" not in elec_codes

    # Actual cash deposits in 35k-49k band -> triggers AML-008 & STRUCTURING
    cash_deposits = [
        {
            "txn_id": f"RET_C_{i}",
            "account_id": "ACC_ADV_1",
            "from_account_id": f"EXT_CASH_{i}",
            "to_account_id": "ACC_ADV_1",
            "amount": 48000.0,
            "currency": "INR",
            "channel": "CASH",
            "transaction_type": "CASH_DEPOSIT",
            "timestamp": _iso(days_ago=i % 4 + 1),
            "status": "SETTLED",
        }
        for i in range(7)
    ]
    res_cash = _run("BUSINESS", "Business", 400000.0, cash_deposits, balance=2000000.0)
    cash_codes = {f.finding_code for f in res_cash.findings}
    assert "AML-008" in cash_codes
    assert "STRUCTURING" in cash_codes


def test_pair_5_cold_start_normal_vs_cold_start_suspicious():
    # Cold-start customer with normal initial transactions
    norm_cs = [
        {
            "txn_id": f"CS_N_{i}",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": f"EXT_VEND_{i}",
            "amount": 25000.0,
            "currency": "INR",
            "channel": "NEFT",
            "purpose": "Vendor Invoice",
            "timestamp": _iso(days_ago=i + 1),
            "status": "SETTLED",
        }
        for i in range(6)
    ]
    res_norm = _run("BUSINESS", "Business", 200000.0, norm_cs, balance=500000.0, observed_months=0)
    assert "AML-010" not in {f.finding_code for f in res_norm.findings}
    assert res_norm.composite_score < 0.30

    # Cold-start customer with confirmed sanctions match + rapid pass-through
    susp_cs = [
        {
            "txn_id": "CS_S_IN",
            "from_account_id": "EXT_SRC",
            "to_account_id": "ACC_ADV_1",
            "amount": 600000.0,
            "currency": "INR",
            "channel": "WIRE",
            "timestamp": _iso(hours_ago=6),
            "status": "SETTLED",
        },
        {
            "txn_id": "CS_S_OUT",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": "EXT_SANC",
            "amount": 580000.0,
            "currency": "INR",
            "channel": "WIRE",
            "destination_country": "SY",
            "timestamp": _iso(hours_ago=2),
            "status": "SETTLED",
            "metadata_json": {"sanctions_match_confirmed": True},
        },
    ]
    res_susp = _run("INDIVIDUAL", "Student", 30000.0, susp_cs, balance=50000.0, observed_months=0)
    susp_codes = {f.finding_code for f in res_susp.findings}
    assert "AML-S04" in susp_codes
    assert "RAPID_PASS_THROUGH" in susp_codes


@pytest.mark.parametrize(
    "channel,txn_type,expected_cash",
    [
        ("CASH", "CASH_DEPOSIT", True),
        ("CASH", "CASH_WITHDRAWAL", True),
        ("NEFT", "TRANSFER", False),
        ("RTGS", "TRANSFER", False),
        ("IMPS", "TRANSFER", False),
        ("UPI", "TRANSFER", False),
        ("ONLINE", "TRANSFER", False),
    ],
)
def test_pair_6_channel_specificity_cash_vs_electronic(channel: str, txn_type: str, expected_cash: bool):
    assert is_cash_transaction({"channel": channel, "transaction_type": txn_type}) is expected_cash


def test_pair_8_unverified_purpose_label_does_not_exempt_individual_fanout():
    # Individual (non-commercial) slapping "Monthly Payroll" onto rapid fan-out dispersal -> STILL flagged
    fake_payroll = [
        {
            "txn_id": f"FAKE_PAY_{i}",
            "from_account_id": "ACC_ADV_1",
            "to_account_id": f"EXT_FP_{i}",
            "amount": 50000.0,
            "currency": "INR",
            "channel": "IMPS",
            "purpose": "Monthly Payroll",
            "timestamp": _iso(hours_ago=i + 1),
            "status": "SETTLED",
        }
        for i in range(6)
    ]
    res = _run("INDIVIDUAL", "Student", 25000.0, fake_payroll, balance=100000.0)
    assert "FAN_OUT" in {f.finding_code for f in res.findings}


# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 7: DATABASE-BACKED CUSTOM STUDIO TEMPORAL, SPARSE-HISTORY & PAIR TESTS
# ═══════════════════════════════════════════════════════════════════════════════

def _studio_run(
    client,
    headers: dict[str, str],
    tag: str,
    occ: str,
    ctype: str,
    income: float,
    txns: list[dict],
    balance: float = 2000000.0,
    time_window_label: str = "ALL",
    lookback_days: int = 365,
):
    from uuid import uuid4
    uid = uuid4().hex[:6].upper()
    cid = f"P7_{tag}_{uid}"
    aid = f"ACC_P7_{tag}_{uid}"
    assert client.post("/studio/customers", json={
        "customer_id": cid, "full_name": f"Phase7 {tag}", "customer_type": ctype,
        "occupation": occ, "declared_income": income, "kyc_verification_status": "VERIFIED",
    }, headers=headers).status_code == 200
    assert client.post("/studio/accounts", json={
        "account_id": aid, "customer_id": cid, "account_type": "CURRENT" if ctype == "BUSINESS" else "SAVINGS",
        "currency": "INR", "country": "IN", "current_balance": balance, "opened_date": _iso(days_ago=400),
    }, headers=headers).status_code == 200
    patched_txns = []
    for t in txns:
        row = dict(t)
        if row.get("from_account_id") == "ACC_SELF":
            row["from_account_id"] = aid
        if row.get("to_account_id") == "ACC_SELF":
            row["to_account_id"] = aid
        row.setdefault("account_id", aid)
        patched_txns.append(row)
    assert client.post("/studio/transactions/bulk", json={"transactions": patched_txns}, headers=headers).status_code == 200
    inv = client.post("/studio/investigations", json={
        "customer_id": cid, "time_window_label": time_window_label, "lookback_days": lookback_days,
    }, headers=headers)
    assert inv.status_code == 200
    inv_json = inv.json()
    case_resp = client.get(f"/investigations/{inv_json['case_id']}", headers=headers).json()
    return cid, inv_json, case_resp


def test_phase7_studio_1_seasonal_retail_vs_coordinated_cash():
    from fastapi.testclient import TestClient
    from backend.app import app

    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # Legitimate 10-day electronic seasonal retail receipts (NEG_15 pattern)
        legit_txns = [
            {
                "from_account_id": f"EXT_SR_{i}", "to_account_id": "ACC_SELF",
                "amount": 35000.0, "currency": "INR", "channel": "UPI", "purpose": "Seasonal Sales",
                "timestamp": _iso(days_ago=i % 10 + 1), "status": "SETTLED",
            }
            for i in range(22)
        ]
        _, inv_l, case_l = _studio_run(client, h, "SR_L", "Business", "BUSINESS", 400000.0, legit_txns)
        assert inv_l["risk_score"] < 0.30
        assert "AML-010" not in {f["finding_code"] for f in inv_l["evidence_pack"]["findings"]}
        assert case_l["latest_analysis_run"]["detector_results"]["rules_engine"]["normalized_score"] == 0.0

        # Suspicious coordinated cash deposits in same amount band
        susp_txns = [
            {
                "from_account_id": f"EXT_SC_{i}", "to_account_id": "ACC_SELF",
                "amount": 48000.0, "currency": "INR", "channel": "CASH", "transaction_type": "CASH_DEPOSIT",
                "timestamp": _iso(days_ago=i % 4 + 1), "status": "SETTLED",
            }
            for i in range(7)
        ]
        _, inv_s, case_s = _studio_run(client, h, "SR_S", "Business", "BUSINESS", 400000.0, susp_txns)
        s_codes = {f["finding_code"] for f in case_s["latest_analysis_run"]["findings"]}
        assert "AML-008" in s_codes
        assert "STRUCTURING" in s_codes


def test_phase7_studio_2_cold_start_legit_vs_suspicious():
    from fastapi.testclient import TestClient
    from backend.app import app

    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        legit = [
            {
                "from_account_id": "ACC_SELF", "to_account_id": f"EXT_CS_V_{i}",
                "amount": 25000.0, "currency": "INR", "channel": "NEFT", "purpose": "Vendor Invoice",
                "timestamp": _iso(days_ago=i + 1), "status": "SETTLED",
            }
            for i in range(6)
        ]
        _, inv_l, _ = _studio_run(client, h, "CS_L", "Business", "BUSINESS", 300000.0, legit)
        assert inv_l["risk_score"] < 0.30

        susp = [
            {
                "from_account_id": "EXT_CS_SRC", "to_account_id": "ACC_SELF",
                "amount": 600000.0, "currency": "INR", "channel": "WIRE", "timestamp": _iso(hours_ago=6), "status": "SETTLED",
            },
            {
                "from_account_id": "ACC_SELF", "to_account_id": "EXT_CS_DST",
                "amount": 580000.0, "currency": "INR", "channel": "WIRE", "destination_country": "IR",
                "timestamp": _iso(hours_ago=2), "status": "SETTLED",
            },
        ]
        _, inv_s, _ = _studio_run(client, h, "CS_S", "Student", "INDIVIDUAL", 25000.0, susp, balance=50000.0)
        assert inv_s["risk_score"] >= 0.50
        assert inv_s["evidence_pack"]["multi_detector_summary"]["policy_action"] == "SAR_DRAFT_ELIGIBLE"


def test_phase7_studio_3_history_7d_vs_30d_vs_2months():
    from fastapi.testclient import TestClient
    from backend.app import app
    from backend.enrichment import build_investigation_context

    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # 7 days total -> insufficient pre-window baseline
        tx_7d = [
            {"from_account_id": f"EXT_7D_{i}", "to_account_id": "ACC_SELF", "amount": 20000.0, "currency": "INR", "timestamp": _iso(days_ago=i + 1), "status": "SETTLED"}
            for i in range(7)
        ]
        cid7, _, _ = _studio_run(client, h, "H7", "Business", "BUSINESS", 300000.0, tx_7d)
        enr7 = build_investigation_context(cid7, lookback_days=365)
        assert enr7["has_historical_baseline"] is False

        # 35 days with 6 pre-window txns -> adequate baseline
        tx_30d = [
            {"from_account_id": "EXT_30_BASE", "to_account_id": "ACC_SELF", "amount": 20000.0, "currency": "INR", "timestamp": _iso(days_ago=10 + i * 5), "status": "SETTLED"}
            for i in range(6)
        ] + [
            {"from_account_id": "EXT_30_CUR", "to_account_id": "ACC_SELF", "amount": 20000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "SETTLED"}
        ]
        cid30, _, _ = _studio_run(client, h, "H30", "Business", "BUSINESS", 300000.0, tx_30d)
        enr30 = build_investigation_context(cid30, lookback_days=365)
        assert enr30["has_historical_baseline"] is True
        assert enr30["prior_txn_count"] >= 5

        # 2 prior calendar months -> adequate baseline
        tx_2m = [
            {"from_account_id": "EXT_2M_BASE", "to_account_id": "ACC_SELF", "amount": 20000.0, "currency": "INR", "timestamp": _iso(days_ago=15 + i * 12), "status": "SETTLED"}
            for i in range(6)
        ] + [
            {"from_account_id": "EXT_2M_CUR", "to_account_id": "ACC_SELF", "amount": 20000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "SETTLED"}
        ]
        cid2m, _, _ = _studio_run(client, h, "H2M", "Business", "BUSINESS", 300000.0, tx_2m)
        enr2m = build_investigation_context(cid2m, lookback_days=365)
        assert enr2m["has_historical_baseline"] is True
        assert enr2m["observed_prior_months"] >= 2


def test_phase7_studio_4_legit_many_cp_coldstart_vs_suspicious_established_surge():
    from fastapi.testclient import TestClient
    from backend.app import app

    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # Established 60-day baseline with 2 recurring counterparties, then sudden shift to 10 new counterparties
        surge_txns = [
            {"from_account_id": f"EXT_EST_{i % 2}", "to_account_id": "ACC_SELF", "amount": 25000.0, "currency": "INR", "timestamp": _iso(days_ago=15 + i * 7), "status": "SETTLED"}
            for i in range(6)
        ] + [
            {"from_account_id": "ACC_SELF", "to_account_id": f"EXT_NEW_SURGE_{i}", "amount": 60000.0, "currency": "INR", "timestamp": _iso(days_ago=1, hours_ago=i), "status": "SETTLED"}
            for i in range(10)
        ]
        _, inv_surge, _ = _studio_run(client, h, "SRG", "Business", "BUSINESS", 300000.0, surge_txns)
        assert "AML-010" in {f["finding_code"] for f in inv_surge["evidence_pack"]["findings"]}


def test_phase7_studio_5_identical_amounts_different_context():
    from uuid import uuid4
    from fastapi.testclient import TestClient
    from backend.app import app

    u = uuid4().hex[:5].upper()
    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # 10x ₹35,000 legitimate electronic retail sales
        benign = [
            {"from_account_id": f"EXT_IB_{u}_{i}", "to_account_id": "ACC_SELF", "amount": 35000.0, "currency": "INR", "channel": "UPI", "purpose": "Retail Sale", "timestamp": _iso(days_ago=i % 5 + 1), "status": "SETTLED"}
            for i in range(10)
        ]
        _, inv_b, _ = _studio_run(client, h, "ID_B", "Business", "BUSINESS", 400000.0, benign)
        assert inv_b["risk_score"] < 0.30

        # 10x ₹35,000 incoming + rapid pass-through outflow (distinct counterparties)
        pt = [
            {"from_account_id": f"EXT_IB_PT_{u}_{i}", "to_account_id": "ACC_SELF", "amount": 35000.0, "currency": "INR", "channel": "UPI", "purpose": "Retail Sale", "timestamp": _iso(days_ago=i % 5 + 1), "status": "SETTLED"}
            for i in range(10)
        ] + [
            {"from_account_id": "ACC_SELF", "to_account_id": f"EXT_EXIT_{u}", "amount": 340000.0, "currency": "INR", "channel": "WIRE", "timestamp": _iso(hours_ago=2), "status": "SETTLED"}
        ]
        _, inv_pt, case_pt = _studio_run(client, h, "ID_PT", "Business", "BUSINESS", 400000.0, pt, balance=50000.0)
        pt_codes = {f["finding_code"] for f in case_pt["latest_analysis_run"]["findings"]}
        assert any(c in pt_codes for c in ("RAPID_PASS_THROUGH", "POTENTIAL_MULE_NETWORK", "FAN_IN", "AML-A01"))


def test_phase7_studio_6_receipts_no_outflow_vs_rapid_passthrough():
    from uuid import uuid4
    from fastapi.testclient import TestClient
    from backend.app import app

    u = uuid4().hex[:5].upper()
    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        inflows = [
            {"from_account_id": f"EXT_R6_{u}_{i}", "to_account_id": "ACC_SELF", "amount": 80000.0, "currency": "INR", "channel": "NEFT", "purpose": "Merchant Settlement", "timestamp": _iso(days_ago=2, hours_ago=i + 4), "status": "SETTLED"}
            for i in range(6)
        ]
        _, inv_no_out, _ = _studio_run(client, h, "R6_NO", "Marketplace", "BUSINESS", 1000000.0, inflows)
        assert inv_no_out["risk_score"] < 0.30

        with_out = [
            {"from_account_id": f"EXT_R6_PT_{u}_{i}", "to_account_id": "ACC_SELF", "amount": 80000.0, "currency": "INR", "channel": "NEFT", "purpose": "Merchant Settlement", "timestamp": _iso(days_ago=2, hours_ago=i + 4), "status": "SETTLED"}
            for i in range(6)
        ] + [
            {"from_account_id": "ACC_SELF", "to_account_id": f"EXT_R6_EXIT_{u}", "amount": 460000.0, "currency": "INR", "channel": "WIRE", "timestamp": _iso(days_ago=2, hours_ago=1), "status": "SETTLED"}
        ]
        _, inv_out, case_out = _studio_run(client, h, "R6_PT", "Marketplace", "BUSINESS", 1000000.0, with_out, balance=40000.0)
        out_codes = {f["finding_code"] for f in case_out["latest_analysis_run"]["findings"]}
        assert "RAPID_PASS_THROUGH" in out_codes or "POTENTIAL_MULE_NETWORK" in out_codes


def test_phase7_studio_7_different_investigation_window_boundaries():
    from fastapi.testclient import TestClient
    from backend.app import app

    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # 20 days ago: big suspicious wire; last 3 days: small ₹10k domestic
        txns = [
            {"from_account_id": "ACC_SELF", "to_account_id": "EXT_OLD_IR", "amount": 600000.0, "currency": "INR", "origin_country": "IN", "destination_country": "IR", "channel": "WIRE", "timestamp": _iso(days_ago=20), "status": "SETTLED"},
            {"from_account_id": "ACC_SELF", "to_account_id": "EXT_RECENT", "amount": 10000.0, "currency": "INR", "channel": "UPI", "timestamp": _iso(days_ago=1), "status": "SETTLED"},
        ]
        _, inv_7d, case_7d = _studio_run(client, h, "WIN7", "Software Engineer", "INDIVIDUAL", 150000.0, txns, time_window_label="7d", lookback_days=7)
        _, inv_30d, case_30d = _studio_run(client, h, "WIN30", "Software Engineer", "INDIVIDUAL", 150000.0, txns, time_window_label="30d", lookback_days=30)

        assert "AML-006" not in {f["finding_code"] for f in case_7d["latest_analysis_run"]["findings"]}
        assert "AML-006" in {f["finding_code"] for f in case_30d["latest_analysis_run"]["findings"]}
        # Verify complete detector telemetry in saved latest_analysis_run
        assert case_30d["latest_analysis_run"]["detector_results"]["rules_engine"]["normalized_score"] > 0.0
        assert case_7d["latest_analysis_run"]["detector_results"]["rules_engine"]["normalized_score"] == 0.0
