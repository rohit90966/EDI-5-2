from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.app import app


def _iso(days_ago: float = 0.0, hours_ago: float = 0.0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago, hours=hours_ago)).isoformat()


def test_custom_studio_enrichment_preserves_metadata_and_balance():
    """
    Regression test for bugs discovered during Custom Studio validation:
    backend/enrichment.py must preserve Transaction.metadata_json (sanctions_match_confirmed,
    invoice_amount, documented_explanation) and Account.current_balance for DB-first investigations.
    """
    tag = uuid4().hex[:6].upper()
    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        # 1. Turnover-to-balance (AML-A01) requires Account.current_balance from DB
        cid_tb = f"CST_TB_{tag}"
        aid_tb = f"ACC_TB_{tag}"
        assert client.post("/studio/customers", json={
            "customer_id": cid_tb, "full_name": "Turnover Test", "customer_type": "INDIVIDUAL",
            "occupation": "Engineer", "declared_income": 100000.0, "kyc_verification_status": "VERIFIED",
        }, headers=headers).status_code == 200
        assert client.post("/studio/accounts", json={
            "account_id": aid_tb, "customer_id": cid_tb, "account_type": "SAVINGS",
            "currency": "INR", "country": "IN", "current_balance": 15000.0, "opened_date": _iso(days_ago=300),
        }, headers=headers).status_code == 200
        assert client.post("/studio/transactions/bulk", json={"transactions": [
            {"from_account_id": f"EXT_TB1_{tag}", "to_account_id": aid_tb, "amount": 210000.0, "currency": "INR", "timestamp": _iso(days_ago=2), "status": "SETTLED"},
            {"from_account_id": aid_tb, "to_account_id": f"EXT_TB2_{tag}", "amount": 205000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "SETTLED"},
        ]}, headers=headers).status_code == 200
        inv_tb = client.post("/studio/investigations", json={"customer_id": cid_tb, "lookback_days": 30}, headers=headers).json()
        tb_codes = {f["finding_code"] for f in (inv_tb.get("evidence_pack") or {}).get("findings", [])}
        assert "AML-A01" in tb_codes

        # 2. Confirmed sanctions match (AML-S04) requires Transaction.metadata_json from DB
        cid_sc = f"CST_SC_{tag}"
        aid_sc = f"ACC_SC_{tag}"
        assert client.post("/studio/customers", json={
            "customer_id": cid_sc, "full_name": "Sanctions Test", "customer_type": "INDIVIDUAL",
            "occupation": "Engineer", "declared_income": 100000.0, "kyc_verification_status": "VERIFIED",
        }, headers=headers).status_code == 200
        assert client.post("/studio/accounts", json={
            "account_id": aid_sc, "customer_id": cid_sc, "account_type": "SAVINGS",
            "currency": "INR", "country": "IN", "current_balance": 200000.0,
        }, headers=headers).status_code == 200
        assert client.post("/studio/transactions", json={
            "from_account_id": aid_sc, "to_account_id": f"EXT_SC_{tag}", "amount": 80000.0, "currency": "INR",
            "origin_country": "IN", "destination_country": "SY", "channel": "WIRE", "status": "SETTLED",
            "timestamp": _iso(days_ago=1), "metadata_json": {"sanctions_match_confirmed": True},
        }, headers=headers).status_code == 200
        inv_sc = client.post("/studio/investigations", json={"customer_id": cid_sc, "lookback_days": 30}, headers=headers).json()
        sc_codes = {f["finding_code"] for f in (inv_sc.get("evidence_pack") or {}).get("findings", [])}
        assert "AML-S04" in sc_codes
        assert inv_sc["evidence_pack"]["multi_detector_summary"]["policy_action"] == "SAR_DRAFT_ELIGIBLE"

        # 3. TBML invoice mismatch (AML-T01) requires metadata_json.invoice_amount from DB
        cid_tm = f"CST_TM_{tag}"
        aid_tm = f"ACC_TM_{tag}"
        assert client.post("/studio/customers", json={
            "customer_id": cid_tm, "full_name": "TBML Test", "customer_type": "BUSINESS",
            "occupation": "Business", "declared_income": 200000.0, "kyc_verification_status": "VERIFIED",
        }, headers=headers).status_code == 200
        assert client.post("/studio/accounts", json={
            "account_id": aid_tm, "customer_id": cid_tm, "account_type": "CURRENT",
            "currency": "INR", "country": "IN", "current_balance": 500000.0,
        }, headers=headers).status_code == 200
        assert client.post("/studio/transactions", json={
            "from_account_id": aid_tm, "to_account_id": f"EXT_TM_{tag}", "amount": 600000.0, "currency": "INR",
            "origin_country": "IN", "destination_country": "DE", "channel": "WIRE", "status": "SETTLED",
            "timestamp": _iso(days_ago=1), "metadata_json": {"invoice_amount": 300000.0},
        }, headers=headers).status_code == 200
        inv_tm = client.post("/studio/investigations", json={"customer_id": cid_tm, "lookback_days": 30}, headers=headers).json()
        tm_codes = {f["finding_code"] for f in (inv_tm.get("evidence_pack") or {}).get("findings", [])}
        assert "AML-T01" in tm_codes
