"""Integration tests for Studio behaviour inputs, baseline lookback fix, UI sync, and seeded demo customers."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from backend.app import app
from backend.database import (
    Account,
    AccountOwnership,
    CustomScenario,
    Customer,
    KycRecord,
    SessionLocal,
    Transaction,
)
from scripts.seed_behavioural_demo import seed_behavioural_demos

ROOT = Path(__file__).resolve().parent.parent


def _cleanup_test_customer(cid: str) -> None:
    with SessionLocal() as db:
        db.execute(text("DELETE FROM analysis_runs WHERE alert_id LIKE :pat"), {"pat": f"%{cid}%"})
        db.query(CustomScenario).filter(CustomScenario.customer_id == cid).delete(synchronize_session=False)
        db.execute(text("DELETE FROM cases WHERE customer_id = :cid"), {"cid": cid})
        acc_ids = [a.account_id for a in db.query(Account).filter(Account.customer_id == cid).all()]
        if acc_ids:
            db.query(Transaction).filter(
                (Transaction.account_id.in_(acc_ids))
                | (Transaction.from_account_id.in_(acc_ids))
                | (Transaction.to_account_id.in_(acc_ids))
            ).delete(synchronize_session=False)
            db.query(AccountOwnership).filter(AccountOwnership.account_id.in_(acc_ids)).delete(synchronize_session=False)
        db.query(AccountOwnership).filter(AccountOwnership.customer_id == cid).delete(synchronize_session=False)
        db.query(Account).filter(Account.customer_id == cid).delete(synchronize_session=False)
        db.query(KycRecord).filter(KycRecord.customer_id == cid).delete(synchronize_session=False)
        db.query(Customer).filter(Customer.customer_id == cid).delete(synchronize_session=False)
        db.commit()


@pytest.fixture
def auth_client() -> TestClient:
    client = TestClient(app)
    res = client.post(
        "/login",
        json={"username": "analyst", "password": "password123"},
    )
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    client.headers.update({"Authorization": f"Bearer {token}"})
    return client


def test_studio_behaviour_inputs_persist_and_run_investigation(auth_client: TestClient) -> None:
    cid = "STU_BEHAV_E2E_01"
    acc_id = "STU_BEHAV_ACC_01"
    _cleanup_test_customer(cid)
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    try:
        c_res = auth_client.post(
            "/studio/customers",
            json={
                "customer_id": cid,
                "full_name": "Kavita Deshmukh",
                "occupation": "Product Manager",
                "customer_type": "INDIVIDUAL",
                "date_of_birth": "1990-07-22",
                "onboarding_date": "2024-01-15",
                "country_of_residence": "IN",
                "nationality": "IN",
                "declared_income": 120000,
                "risk_rating": "LOW",
                "kyc_verification_status": "VERIFIED",
                "address_verification_status": "VERIFIED",
                "source_of_funds": "Salary",
                "source_of_wealth": "Bonus & Savings",
                "identity_document_type": "PAN",
                "identity_document_reference": "PAN-BEHAV-TEST-01",
            },
        )
        assert c_res.status_code == 200, c_res.text

        a_res = auth_client.post(
            "/studio/accounts",
            json={
                "account_id": acc_id,
                "customer_id": cid,
                "account_type": "SAVINGS",
                "bank_name": "State National Bank",
                "country": "IN",
                "currency": "INR",
                "account_status": "ACTIVE",
                "current_balance": 350000.0,
                "opened_date": "2024-01-20",
                "is_joint": True,
            },
        )
        assert a_res.status_code == 200, a_res.text
        acc_json = a_res.json()
        assert acc_json["is_joint"] is True
        with SessionLocal() as db:
            db_cust = db.get(Customer, cid)
            db_kyc = db.query(KycRecord).filter(KycRecord.customer_id == cid).first()
            db_acc = db.get(Account, acc_id)
            assert db_cust is not None and db_cust.onboarding_date is not None
            assert db_kyc is not None and db_kyc.source_of_wealth == "Bonus & Savings"
            assert db_kyc.address_verification_status == "VERIFIED"
            assert db_acc is not None and float(db_acc.current_balance) == 350000.0
            assert db_acc.opened_date is not None

        # Create 15 strictly prior routine transactions spanning 65 days (-75d to -14d)
        bulk = []
        for i in range(15):
            bulk.append(
                {
                    "from_account_id": acc_id,
                    "to_account_id": f"EXT_LOCAL_UTIL_{i % 2}",
                    "account_id": acc_id,
                    "amount": 5500 + (i % 3) * 1200,
                    "currency": "INR",
                    "origin_country": "IN",
                    "destination_country": "IN",
                    "timestamp": (now - timedelta(days=75 - i * 4)).isoformat(),
                    "transaction_type": "UPI",
                    "channel": "MOBILE",
                    "purpose": "Routine Domestic Bill",
                    "status": "SETTLED",
                }
            )
        b_res = auth_client.post("/studio/transactions/bulk", json={"transactions": bulk})
        assert b_res.status_code == 200, b_res.text

        # Single surge transaction in alert window (-2h) using metadata & entity fields
        t_res = auth_client.post(
            "/studio/transactions",
            json={
                "from_account_id": acc_id,
                "to_account_id": "EXT_NEW_OFFSHORE_09",
                "account_id": acc_id,
                "sender_customer_id": cid,
                "receiver_customer_id": "EXT_CUST_AE_99",
                "amount": 325000.0,
                "currency": "INR",
                "origin_country": "IN",
                "destination_country": "AE",
                "timestamp": (now - timedelta(hours=2)).isoformat(),
                "transaction_type": "WIRE",
                "channel": "WEB",
                "purpose": "Urgent Consulting Settlement",
                "reference_id": "UTR_STU_BEHAV_999",
                "status": "SETTLED",
                "description": "High value offshore transfer",
                "metadata_json": {"documented_explanation": "Unverified urgent request"},
            },
        )
        assert t_res.status_code == 200, t_res.text
        tx_meta = t_res.json().get("metadata_json") or {}
        assert tx_meta.get("originator_customer_id") == cid
        assert tx_meta.get("beneficiary_customer_id") == "EXT_CUST_AE_99"
        assert tx_meta.get("documented_explanation") == "Unverified urgent request"

        # Run 7d alert window investigation — verify lookback_days=365 baseline is NOT truncated to 7d
        inv_res = auth_client.post(
            "/studio/investigations",
            json={
                "customer_id": cid,
                "time_window_label": "7d",
                "lookback_days": 365,
            },
        )
        assert inv_res.status_code == 200, inv_res.text
        inv = inv_res.json()
        ep = inv.get("evidence_pack") or inv.get("alert_payload", {}).get("evidence_pack") or {}
        behav = ep.get("behavioural_profile")
        assert behav is not None, "behavioural_profile missing from evidence_pack"
        hq = behav["history_quality"]
        assert hq["status"] == "SUFFICIENT", f"Expected SUFFICIENT baseline across 7d window, got {hq}"
        assert hq["prior_transaction_count"] >= 15
        assert hq["history_span_days"] >= 21
        assert behav["amount_deviation"]["level"] in {"HIGH", "EXTREME"}
        assert behav["beneficiary_novelty"]["is_first_time"] is True
        assert behav["country_novelty"]["is_new_country"] is True
        assert behav["country_novelty"]["observed_value"] == "AE"

        # Verify GET /cases/{case_id} exposes behavioural_profile for frontend rendering
        case_res = auth_client.get(f"/cases/{inv['case_id']}")
        assert case_res.status_code == 200, case_res.text
        case_json = case_res.json()
        assert case_json["evidence_pack"]["behavioural_profile"]["target_txn_id"] == behav["target_txn_id"]
    finally:
        _cleanup_test_customer(cid)


def test_seeded_behavioural_demo_customers_end_to_end(auth_client: TestClient) -> None:
    seed_behavioural_demos()

    # 1) BEHAV_DEMO_01: Consistent salaried customer (LOW deviations, mature history)
    r1 = auth_client.post(
        "/studio/investigations",
        json={"customer_id": "BEHAV_DEMO_01", "time_window_label": "7d", "lookback_days": 365},
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    b1 = d1["evidence_pack"]["behavioural_profile"]
    print("DEMO_01_METRICS:", d1.get("risk_level"), d1.get("risk_score"), b1["history_quality"], b1["amount_deviation"]["level"], b1["amount_deviation"]["ratio_to_baseline"], b1["beneficiary_novelty"]["is_first_time"], b1["country_novelty"]["is_new_country"])
    assert b1["history_quality"]["status"] == "SUFFICIENT"
    assert b1["history_quality"]["prior_transaction_count"] >= 30
    assert b1["amount_deviation"]["level"] == "LOW"
    assert b1["beneficiary_novelty"]["is_first_time"] is False
    assert b1["country_novelty"]["is_new_country"] is False

    # 2) BEHAV_DEMO_02: Salaried customer with sudden volume/frequency burst & new AE wire
    r2 = auth_client.post(
        "/studio/investigations",
        json={"customer_id": "BEHAV_DEMO_02", "time_window_label": "7d", "lookback_days": 365},
    )
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    b2 = d2["evidence_pack"]["behavioural_profile"]
    print("DEMO_02_METRICS:", d2.get("risk_level"), d2.get("risk_score"), b2["history_quality"], b2["amount_deviation"]["level"], b2["amount_deviation"]["ratio_to_baseline"], b2["frequency_deviation"]["level"], b2["beneficiary_novelty"]["is_first_time"], b2["country_novelty"]["observed_value"], b2["drift_signal"]["level"])
    assert b2["history_quality"]["status"] == "SUFFICIENT"
    assert b2["amount_deviation"]["level"] in {"HIGH", "EXTREME"}
    assert b2["frequency_deviation"]["level"] in {"MODERATE", "HIGH", "EXTREME"}
    assert b2["beneficiary_novelty"]["is_first_time"] is True
    assert b2["country_novelty"]["is_new_country"] is True
    assert b2["country_novelty"]["observed_value"] == "AE"

    # 3) BEHAV_DEMO_03: Dormancy reactivation + new offshore SG pass-through
    r3 = auth_client.post(
        "/studio/investigations",
        json={"customer_id": "BEHAV_DEMO_03", "time_window_label": "7d", "lookback_days": 365},
    )
    assert r3.status_code == 200, r3.text
    inv3 = r3.json()
    b3 = inv3["evidence_pack"]["behavioural_profile"]
    print("DEMO_03_METRICS:", inv3.get("risk_level"), inv3.get("risk_score"), b3["history_quality"], b3["dormancy_change"], b3["amount_deviation"]["level"], b3["beneficiary_novelty"]["is_first_time"], b3["country_novelty"]["observed_value"], b3["drift_signal"]["level"])
    assert b3["history_quality"]["status"] == "SUFFICIENT"
    assert b3["dormancy_change"]["level"] == "HIGH"
    assert b3["dormancy_change"]["observed_value"] >= 90.0
    assert b3["amount_deviation"]["level"] in {"HIGH", "EXTREME"}
    assert b3["beneficiary_novelty"]["is_first_time"] is True
    case3_res = auth_client.get(f"/cases/{inv3['case_id']}")
    assert case3_res.status_code == 200, case3_res.text
    case3 = case3_res.json()
    case3_txs = (
        case3.get("transactions")
        or case3.get("alert_payload", {}).get("enrichment", {}).get("network_transactions")
        or []
    )
    assert any(t.get("destination_country") == "SG" for t in case3_txs)
    finding_codes_3 = {f.get("finding_code") for f in (case3.get("evidence_pack") or {}).get("findings", [])}
    print("DEMO_03_FINDINGS:", sorted(str(c) for c in finding_codes_3))


def test_frontend_bundle_contains_studio_and_behavioural_ui() -> None:
    jsx_text = (ROOT / "frontend" / "app.jsx").read_text(encoding="utf-8")
    bundle_text = (ROOT / "app.bundle.js").read_text(encoding="utf-8")
    for token in [
        "onboarding_date",
        "source_of_wealth",
        "opened_date",
        "sender_customer_id",
        "documented_explanation",
        "ESTABLISHED_SURGE",
        "Behavioural Intelligence",
        "behavioural_profile",
        "beneficiary_concentration",
        "dormancy_change",
        "drift_signal",
    ]:
        assert token in jsx_text, f"Missing {token} in frontend/app.jsx"
        assert token in bundle_text, f"Missing {token} in compiled app.bundle.js"
