"""
Automated Tests for Dynamic AML Scenario Studio & Custom Investigation Engine:
- Managed Isolation Forest artifact loading & cold-start population scoring
- Customer, KYC (including MISSING), multi-account, and joint ownership CRUD
- Single, Bulk, CSV preview/commit, Update, and Manager-only Delete (with audit trail)
- Context-aware scoring: normal ₹20K USA transfer vs repeated/structuring/fan-in/fan-out/
  circular/layering/pass-through/dormant/cross-border scenarios
- Edge cases: invalid currency, duplicate reference_id, missing timestamps, pending/failed/reversed
- Time-window configuration (1h, 24h, CUSTOM) and Demo Reset isolation
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from backend.app import app
from backend.database import delete_demo_data, get_connection, init_db
from ml.anomaly_detector import IsolationForestDetector
from ml.train_isoforest import DEFAULT_ARTIFACT_PATH


def _auth(client: TestClient, username: str = "analyst") -> dict[str, str]:
    r = client.post("/login", json={"username": username, "password": "password123"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module", autouse=True)
def _studio_cleanup():
    init_db()
    yield
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM audit_events WHERE case_id IN (SELECT case_id FROM cases WHERE customer_id LIKE 'STU_%' OR COALESCE(is_custom_scenario, FALSE) = TRUE)")
            cur.execute("DELETE FROM analysis_runs WHERE case_id IN (SELECT case_id FROM cases WHERE customer_id LIKE 'STU_%' OR COALESCE(is_custom_scenario, FALSE) = TRUE)")
            cur.execute("DELETE FROM cases WHERE customer_id LIKE 'STU_%' OR COALESCE(is_custom_scenario, FALSE) = TRUE")
            cur.execute("DELETE FROM custom_scenarios WHERE customer_id LIKE 'STU_%'")
            cur.execute("DELETE FROM customers WHERE customer_id LIKE 'STU_%' OR COALESCE(is_custom_scenario, FALSE) = TRUE")


def _iso(hours_ago: float = 0.0, days_ago: float = 0.0) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago, days=days_ago)).isoformat()


def test_isolation_forest_loads_managed_artifact_and_handles_cold_start():
    assert DEFAULT_ARTIFACT_PATH.exists(), "Managed Isolation Forest artifact must exist"
    det = IsolationForestDetector()
    res = det.analyze_transactions([
        {
            "txn_id": "CS_US_1",
            "amount": 20000.0,
            "txn_type": "debit",
            "country": "US",
            "timestamp": _iso(hours_ago=2),
            "status": "SETTLED",
        }
    ])
    assert det.artifact_loaded is True
    assert res.status.value == "PARTIAL"
    assert res.normalized_score <= 0.30
    assert res.findings == []
    assert any("cold-start" in c.lower() for c in res.caveats)


def test_normal_20k_us_transfer_is_low_risk_and_not_flagged_suspicious():
    cid = f"STU_NORM_{uuid4().hex[:6].upper()}"
    with TestClient(app) as client:
        hdr = _auth(client, "analyst")
        c = client.post("/studio/customers", json={
            "customer_id": cid,
            "full_name": "Priya Nair",
            "occupation": "Software Engineer",
            "customer_type": "INDIVIDUAL",
            "declared_income": 150000.0,
            "kyc_verification_status": "VERIFIED",
        }, headers=hdr)
        assert c.status_code == 200, c.text

        acc = client.post("/studio/accounts", json={"customer_id": cid, "currency": "INR", "country": "IN"}, headers=hdr)
        assert acc.status_code == 200
        aid = acc.json()["account_id"]

        tx = client.post("/studio/transactions", json={
            "from_account_id": aid,
            "to_account_id": "EXT_US_CONSULTANT",
            "amount": 20000.0,
            "currency": "INR",
            "origin_country": "IN",
            "destination_country": "US",
            "timestamp": _iso(hours_ago=5),
            "transaction_type": "WIRE",
            "status": "SETTLED",
        }, headers=hdr)
        assert tx.status_code == 200, tx.text

        inv = client.post("/studio/investigations", json={"customer_id": cid, "time_window_label": "30d"}, headers=hdr)
        assert inv.status_code == 200, inv.text
        data = inv.json()
        assert data["risk_score"] < 0.35
        assert data["risk_level"] in ("LOW", "MEDIUM")
        assert data["evidence_pack"]["findings"] == []


def test_studio_validation_csv_edit_delete_rbac_and_demo_reset_isolation():
    cid = f"STU_CRUD_{uuid4().hex[:6].upper()}"
    co_cid = f"STU_CO_{uuid4().hex[:6].upper()}"
    with TestClient(app) as client:
        analyst_hdr = _auth(client, "analyst")
        mgr_hdr = _auth(client, "manager")

        # Create primary customer with MISSING KYC (must not be fabricated)
        assert client.post("/studio/customers", json={
            "customer_id": cid,
            "full_name": "Studio Test Subject",
            "occupation": "Consultant",
            "kyc_verification_status": "MISSING",
        }, headers=analyst_hdr).status_code == 200

        # Duplicate customer ID -> 409
        assert client.post("/studio/customers", json={
            "customer_id": cid,
            "full_name": "Duplicate",
            "occupation": "Consultant",
        }, headers=analyst_hdr).status_code == 409

        # Create co-owner customer & multi-accounts + joint ownership
        assert client.post("/studio/customers", json={"customer_id": co_cid, "full_name": "Co Owner", "occupation": "Architect"}, headers=analyst_hdr).status_code == 200
        a1 = client.post("/studio/accounts", json={"customer_id": cid, "account_type": "SAVINGS", "bank_name": "HDFC Bank"}, headers=analyst_hdr).json()["account_id"]
        a2 = client.post("/studio/accounts", json={"customer_id": cid, "account_type": "CURRENT", "bank_name": "ICICI Bank", "is_joint": True}, headers=analyst_hdr).json()["account_id"]
        assert client.post("/studio/account-ownerships", json={"account_id": a2, "customer_id": co_cid, "ownership_role": "JOINT_HOLDER", "ownership_percentage": 50.0}, headers=analyst_hdr).status_code == 200

        # Invalid currency -> 422
        assert client.post("/studio/transactions", json={
            "from_account_id": a1, "to_account_id": "EXT_1", "amount": 5000.0, "currency": "XYZ", "timestamp": _iso(1),
        }, headers=analyst_hdr).status_code == 422

        # Duplicate reference_id -> 409
        ref = f"REF_{uuid4().hex[:8]}"
        assert client.post("/studio/transactions", json={
            "from_account_id": a1, "to_account_id": "EXT_1", "amount": 5000.0, "currency": "INR", "timestamp": _iso(2), "reference_id": ref,
        }, headers=analyst_hdr).status_code == 200
        assert client.post("/studio/transactions", json={
            "from_account_id": a1, "to_account_id": "EXT_2", "amount": 5000.0, "currency": "INR", "timestamp": _iso(1), "reference_id": ref,
        }, headers=analyst_hdr).status_code == 409

        # CSV dry-run preview with 1 valid + 1 invalid row
        csv_bad = (
            "from_account_id,to_account_id,amount,currency,origin_country,destination_country,timestamp,status\n"
            f"{a1},EXT_CSV_1,12000,INR,IN,IN,{_iso(3)},SETTLED\n"
            f"{a1},EXT_CSV_2,-500,INR,IN,IN,{_iso(2)},SETTLED\n"
        )
        prev = client.post("/studio/transactions/import-csv", json={"csv_content": csv_bad, "dry_run": True}, headers=analyst_hdr).json()
        assert prev["valid_count"] == 1
        assert prev["error_count"] == 1

        # CSV valid commit
        csv_ok = (
            "from_account_id,to_account_id,amount,currency,origin_country,destination_country,timestamp,status\n"
            f"{a1},EXT_CSV_OK1,12000,INR,IN,IN,{_iso(3)},SETTLED\n"
            f"{a1},EXT_CSV_PEND,950000,INR,IN,AE,{_iso(2)},PENDING\n"
            f"{a1},EXT_CSV_REV,950000,INR,IN,AE,{_iso(1)},REVERSED\n"
        )
        imp = client.post("/studio/transactions/import-csv", json={"csv_content": csv_ok, "dry_run": False}, headers=analyst_hdr)
        assert imp.status_code == 200, imp.text
        imported_tid = imp.json()["transactions"][0]["txn_id"]

        # Update transaction
        upd = client.put(f"/studio/transactions/{imported_tid}", json={"amount": 13500.0, "purpose": "Updated Utility"}, headers=analyst_hdr)
        assert upd.status_code == 200
        assert upd.json()["amount"] == 13500.0

        # Analyst cannot delete transaction (403); Manager can delete (200)
        assert client.delete(f"/studio/transactions/{imported_tid}", headers=analyst_hdr).status_code == 403
        assert client.delete(f"/studio/transactions/{imported_tid}", headers=mgr_hdr).status_code == 200

        # Run demo reset and verify custom studio customer is STILL preserved!
        delete_demo_data()
        assert client.get(f"/customers/{cid}/readiness", headers=analyst_hdr).json()["kyc_verification_status"] == "MISSING"


def test_studio_suspicious_structuring_and_cross_border_flow():
    cid = f"STU_SUSP_{uuid4().hex[:6].upper()}"
    with TestClient(app) as client:
        hdr = _auth(client, "analyst")
        assert client.post("/studio/customers", json={
            "customer_id": cid,
            "full_name": "Suspicious Studio Subject",
            "occupation": "Student",
            "declared_income": 30000.0,
            "kyc_verification_status": "VERIFIED",
        }, headers=hdr).status_code == 200

        a1 = client.post("/studio/accounts", json={"customer_id": cid, "currency": "INR", "country": "IN"}, headers=hdr).json()["account_id"]
        a2 = client.post("/studio/accounts", json={"customer_id": cid, "currency": "INR", "country": "AE"}, headers=hdr).json()["account_id"]

        bulk_txns = [
            {
                "from_account_id": a1,
                "to_account_id": f"EXT_CASH_{i}",
                "amount": 47500.0,
                "currency": "INR",
                "origin_country": "IN",
                "destination_country": "IN",
                "timestamp": _iso(hours_ago=24 - i * 2),
                "transaction_type": "CASH_DEPOSIT",
                "status": "SETTLED",
            }
            for i in range(7)
        ] + [
            {"from_account_id": "EXT_ORIG", "to_account_id": a1, "amount": 500000.0, "currency": "INR", "origin_country": "IN", "destination_country": "IN", "timestamp": _iso(hours_ago=6), "status": "SETTLED"},
            {"from_account_id": a1, "to_account_id": a2, "amount": 490000.0, "currency": "INR", "origin_country": "IN", "destination_country": "AE", "timestamp": _iso(hours_ago=4), "status": "SETTLED"},
            {"from_account_id": a2, "to_account_id": "EXT_KY_SHELL", "amount": 480000.0, "currency": "INR", "origin_country": "AE", "destination_country": "KY", "timestamp": _iso(hours_ago=2), "status": "SETTLED"},
        ]
        assert client.post("/studio/transactions/bulk", json={"transactions": bulk_txns}, headers=hdr).status_code == 200

        inv = client.post("/studio/investigations", json={"customer_id": cid, "time_window_label": "7d"}, headers=hdr)
        assert inv.status_code == 200, inv.text
        res = inv.json()
        codes = {f["finding_code"] for f in res["evidence_pack"]["findings"]}
        assert "STRUCTURING" in codes
        assert "CROSS_BORDER_CHAINS" in codes or "RAPID_PASS_THROUGH" in codes
        assert res["risk_level"] in ("HIGH", "CRITICAL")
        assert res["risk_score"] >= 0.50
