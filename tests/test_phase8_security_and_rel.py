from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from audit.ledger import append_ledger_block, compute_hmac_checkpoint
from backend.app import app, validate_runtime_security_config
from rag_pipeline.pipeline_service import SarRagService, mask_alert


def _login_headers(client: TestClient, username: str, password: str = "password123") -> dict[str, str]:
    tok = client.post("/login", json={"username": username, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_non_uuid_case_id_returns_404_or_422_not_500() -> None:
    """Regression test for AUD-BUG-004: invalid UUID case/investigation IDs must return 404 cleanly."""
    with TestClient(app) as client:
        h = _login_headers(client, "manager")
        for path in (
            "/cases/NONEXISTENT_CASE",
            "/investigations/NONEXISTENT_CASE",
            "/cases/NONEXISTENT_CASE/audit",
            "/cases/NONEXISTENT_CASE/export/pdf",
        ):
            r = client.get(path, headers=h)
            assert r.status_code in (404, 422), f"{path} returned {r.status_code}"


def test_recursive_pii_masking_and_pdf_export() -> None:
    """Regression test for AUD-SAR-001: mask_alert recursively redacts enrichment/kyc/transactions PII."""
    payload = {
        "customer_id": "CUST_PII_991",
        "customer_name": "Ananya Deshmukh",
        "enrichment": {
            "customer_profile": {"customer_id": "CUST_PII_991", "full_name": "Ananya Deshmukh", "occupation": "Doctor"},
            "kyc": {"identity_document_reference": "PAN-ABCD1234E", "date_of_birth": "1990-05-12"},
            "transactions": [{"txn_id": "T1", "note": "Transfer for Ananya Deshmukh (CUST_PII_991)"}],
        },
    }
    masked = mask_alert(payload)
    serialized = str(masked)
    assert "Ananya Deshmukh" not in serialized
    assert "CUST_PII_991" not in serialized
    assert "PAN-ABCD1234E" not in serialized
    assert "1990-05-12" not in serialized


def test_groq_429_triggers_deterministic_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression test for AUD-SAR-002: HTTP 429 from Groq triggers grounded deterministic fallback, not crash."""
    svc = SarRagService()

    def _boom_429(*args, **kwargs):
        raise RuntimeError("Groq API generation failed (429): rate_limit_exceeded")

    monkeypatch.setattr(svc, "_chat_with_fallback", _boom_429)
    alert = {
        "alert_id": "ALT_429_TEST",
        "customer_id": "CUST_429",
        "customer_name": "Test Entity",
        "customer_profile": "Trader",
        "account_type": "CURRENT",
        "customer_financials": {"declared_monthly_income": 50000.0, "avg_monthly_deposits_12m": 40000.0},
        "transactions": {"transaction_count": 2, "total_amount": 900000.0, "time_window_days": 2, "destination_country": "AE"},
        "enrichment": {
            "alert_window_transactions": [
                {"txn_id": "TXN_FB_1", "amount": 450000.0, "currency": "INR", "txn_type": "debit", "country": "AE"},
                {"txn_id": "TXN_FB_2", "amount": 450000.0, "currency": "INR", "txn_type": "debit", "country": "AE"},
            ]
        },
    }
    prompt_bundle = svc._build_prompt_bundle(alert, [], {"documents": [], "chunks": []})
    narrative = svc._generate_narrative(alert, prompt_bundle)
    assert "TXN_FB_1" in narrative
    assert svc._latest_llm_fallback_used is True


def test_production_mode_fails_closed_without_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression test for AUD-SEC-001: production mode requires strong JWT_SECRET_KEY, LEDGER_HMAC_SECRET, and non-default passwords."""
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        validate_runtime_security_config()

    monkeypatch.setenv("JWT_SECRET_KEY", "x" * 40)
    monkeypatch.delenv("LEDGER_HMAC_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="LEDGER_HMAC_SECRET"):
        validate_runtime_security_config()
    with pytest.raises(RuntimeError, match="LEDGER_HMAC_SECRET"):
        compute_hmac_checkpoint("abc", 1)

    monkeypatch.setenv("LEDGER_HMAC_SECRET", "y" * 24)
    monkeypatch.setenv("ANALYST_DEFAULT_PASSWORD", "password123")
    with pytest.raises(RuntimeError, match="password123"):
        validate_runtime_security_config()


def test_rbac_four_eyes_and_privileged_routes() -> None:
    """Regression test for AUD-SEC-002: analyst blocked from APPROVE/PDF/reset; four-eyes blocks manager self-approval."""
    with TestClient(app) as client:
        h_analyst = _login_headers(client, "analyst")
        h_mgr = _login_headers(client, "manager")
        h_admin = _login_headers(client, "admin")

        # Manager runs demo scenario -> creator is 'manager'
        r = client.post("/demo/scenarios/POS_01_STRUCTURING/run", json={"lookback_days": 365}, headers=h_mgr)
        assert r.status_code == 200
        cid = r.json()["investigation"]["case_id"]

        # Analyst cannot approve, export PDF, or reset demo
        assert client.post(f"/cases/{cid}/review", json={"decision": "APPROVE", "comment": "Attempt by analyst"}, headers=h_analyst).status_code == 403
        assert client.get(f"/cases/{cid}/export/pdf", headers=h_analyst).status_code == 403
        assert client.post("/demo/reset", json={}, headers=h_analyst).status_code == 403

        # Four-eyes: 'manager' created this investigation, so 'manager' cannot self-approve it
        self_app = client.post(f"/cases/{cid}/review", json={"decision": "APPROVE", "comment": "Self approval test"}, headers=h_mgr)
        assert self_app.status_code == 403
        assert "Four-eyes" in self_app.json()["detail"]

        # Distinct privileged reviewer ('admin') approves & exports PDF cleanly
        ok_app = client.post(f"/cases/{cid}/review", json={"decision": "APPROVE", "comment": "Four-eyes approved"}, headers=h_admin)
        assert ok_app.status_code == 200
        pdf = client.get(f"/cases/{cid}/export/pdf", headers=h_mgr)
        assert pdf.status_code == 200

        # Cleanup via privileged reset
        assert client.post("/demo/reset", json={"scenario_id": "POS_01_STRUCTURING"}, headers=h_admin).status_code == 200


def test_atomic_ledger_advisory_lock_no_silent_fallback() -> None:
    """Regression test for AUD-REL-001: failed DB ledger query must raise, never silently fallback to memory."""
    class _BrokenCursor:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def execute(self, *args, **kwargs):
            raise RuntimeError("DB ledger lock failure")

    class _BrokenConn:
        def cursor(self):
            return _BrokenCursor()

    with pytest.raises(RuntimeError, match="DB ledger lock failure"):
        append_ledger_block(
            case_id=None,
            action_type="TEST_FAIL",
            payload={"k": "v"},
            connection=_BrokenConn(),
        )
