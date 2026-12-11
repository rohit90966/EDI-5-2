"""
Phase 14 Automated Tests (End-to-End Platform, Security, Policy Safety & Demo Lab):
- Zero detection leakage from caller-supplied alert_type / pattern.
- Database-first endpoints: /customers, /kyc, /accounts, /transactions, /readiness, /alerts, /investigations, /graph.
- Missing-data & relationship scenarios: no KYC, no accounts, no transactions, multiple accounts, joint ownership,
  unresolved external counterparties, invalid customer_id (404), duplicate investigation idempotency.
- Failure-safety & policy checks: detector timeout, detector exception -> never LOW risk / never auto-SAR,
  DB failure -> explicit error, SAR generation failure -> deterministic findings preserved.
- Security / RBAC: 401 unauthenticated, 401 bad token, 403 insufficient role, analyst_id spoofing blocked.
- Isolated Demo Lab & 27-Scenario Evaluation: real backend pipeline, confusion matrix metrics, /demo/reset isolation.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from backend.app import app, multi_detector, require_roles, service
from backend.database import (
    Account,
    AccountOwnership,
    Customer,
    KycRecord,
    SessionLocal,
    Transaction,
    delete_demo_data,
    get_connection,
    get_customer_record,
    init_db,
)
from detection.contracts import DetectorStatus, PolicyAction
from detection.service import MultiDetectorService
from graph.graph_detector import GraphLaunderingDetector


def _auth_header(client: TestClient, username: str = "analyst", password: str = "password123") -> dict[str, str]:
    resp = client.post("/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def db_setup():
    init_db()
    yield
    # Ensure demo rows created during tests are cleaned up without touching production data
    delete_demo_data()


@pytest.fixture()
def isolated_e2e_customers(db_setup):
    """Creates non-demo temporary E2E test customers cleanly deleted on teardown."""
    suffix = uuid4().hex[:6].upper()
    now = datetime.now(timezone.utc)
    ids = {
        "no_kyc": f"TEST_NOKYC_{suffix}",
        "no_acc": f"TEST_NOACC_{suffix}",
        "no_txn": f"TEST_NOTXN_{suffix}",
        "multi": f"TEST_MULTI_{suffix}",
        "co_owner": f"TEST_COOWN_{suffix}",
        "unres_cp": f"TEST_UNRES_{suffix}",
    }

    with SessionLocal() as session:
        customers = [
            Customer(
                customer_id=ids["no_kyc"],
                name="Test No KYC",
                full_name="Test No KYC",
                occupation="Engineer",
                customer_type="INDIVIDUAL",
                monthly_income=80000.0,
                declared_income=80000.0,
                risk_rating="LOW",
                is_demo=False,
            ),
            Customer(
                customer_id=ids["no_acc"],
                name="Test No Accounts",
                full_name="Test No Accounts",
                occupation="Teacher",
                customer_type="INDIVIDUAL",
                monthly_income=50000.0,
                declared_income=50000.0,
                risk_rating="LOW",
                is_demo=False,
            ),
            Customer(
                customer_id=ids["no_txn"],
                name="Test No Transactions",
                full_name="Test No Transactions",
                occupation="Doctor",
                customer_type="INDIVIDUAL",
                monthly_income=150000.0,
                declared_income=150000.0,
                risk_rating="LOW",
                is_demo=False,
            ),
            Customer(
                customer_id=ids["multi"],
                name="Test Multi Joint Owner",
                full_name="Test Multi Joint Owner",
                occupation="Consultant",
                customer_type="INDIVIDUAL",
                monthly_income=100000.0,
                declared_income=100000.0,
                risk_rating="MEDIUM",
                is_demo=False,
            ),
            Customer(
                customer_id=ids["co_owner"],
                name="Test Joint CoOwner",
                full_name="Test Joint CoOwner",
                occupation="Architect",
                customer_type="INDIVIDUAL",
                monthly_income=110000.0,
                declared_income=110000.0,
                risk_rating="LOW",
                is_demo=False,
            ),
            Customer(
                customer_id=ids["unres_cp"],
                name="Test Unresolved Counterparty",
                full_name="Test Unresolved Counterparty",
                occupation="Clerk",
                customer_type="INDIVIDUAL",
                monthly_income=45000.0,
                declared_income=45000.0,
                risk_rating="LOW",
                is_demo=False,
            ),
        ]
        session.add_all(customers)
        session.flush()

        # KYC for all except no_kyc
        kyc_rows = [
            KycRecord(
                kyc_id=f"KYC_{ids['no_acc']}",
                customer_id=ids["no_acc"],
                verification_status="VERIFIED",
                address_verification_status="VERIFIED",
                identity_document_type="PAN",
                identity_document_reference="PAN-XXXX-1001",
                is_demo=False,
            ),
            KycRecord(
                kyc_id=f"KYC_{ids['no_txn']}",
                customer_id=ids["no_txn"],
                verification_status="VERIFIED",
                address_verification_status="VERIFIED",
                identity_document_type="PAN",
                identity_document_reference="PAN-XXXX-1002",
                is_demo=False,
            ),
            KycRecord(
                kyc_id=f"KYC_{ids['multi']}",
                customer_id=ids["multi"],
                verification_status="VERIFIED",
                address_verification_status="VERIFIED",
                identity_document_type="PAN",
                identity_document_reference="PAN-XXXX-1003",
                is_demo=False,
            ),
            KycRecord(
                kyc_id=f"KYC_{ids['unres_cp']}",
                customer_id=ids["unres_cp"],
                verification_status="VERIFIED",
                address_verification_status="VERIFIED",
                identity_document_type="PAN",
                identity_document_reference="PAN-XXXX-1004",
                is_demo=False,
            ),
        ]
        session.add_all(kyc_rows)

        acc_nokyc = f"ACC_NOKYC_{suffix}"
        acc_notxn = f"ACC_NOTXN_{suffix}"
        acc_m1 = f"ACC_M1_{suffix}"
        acc_m2 = f"ACC_M2_{suffix}"
        acc_joint = f"ACC_JNT_{suffix}"
        acc_unres = f"ACC_UNRES_{suffix}"

        accounts = [
            Account(account_id=acc_nokyc, customer_id=ids["no_kyc"], account_type="SAVINGS", opened_date=now - timedelta(days=200), currency="INR", country="IN", is_demo=False),
            Account(account_id=acc_notxn, customer_id=ids["no_txn"], account_type="SAVINGS", opened_date=now - timedelta(days=200), currency="INR", country="IN", is_demo=False),
            Account(account_id=acc_m1, customer_id=ids["multi"], account_type="SAVINGS", opened_date=now - timedelta(days=300), currency="INR", country="IN", is_demo=False),
            Account(account_id=acc_m2, customer_id=ids["multi"], account_type="CURRENT", opened_date=now - timedelta(days=150), currency="INR", country="IN", is_demo=False),
            # Primary owner in accounts table is co_owner, joined to multi via AccountOwnership!
            Account(account_id=acc_joint, customer_id=ids["co_owner"], account_type="JOINT", opened_date=now - timedelta(days=100), currency="INR", country="IN", is_joint=True, is_demo=False),
            Account(account_id=acc_unres, customer_id=ids["unres_cp"], account_type="SAVINGS", opened_date=now - timedelta(days=100), currency="INR", country="IN", is_demo=False),
        ]
        session.add_all(accounts)
        session.flush()

        session.add_all([
            AccountOwnership(ownership_id=f"OWN_1_{suffix}", account_id=acc_joint, customer_id=ids["co_owner"], ownership_role="PRIMARY_HOLDER", ownership_percentage=50.0, is_demo=False),
            AccountOwnership(ownership_id=f"OWN_2_{suffix}", account_id=acc_joint, customer_id=ids["multi"], ownership_role="JOINT_HOLDER", ownership_percentage=50.0, is_demo=False),
        ])

        txns = [
            Transaction(
                txn_id=f"TX_NK_1_{suffix}",
                account_id=acc_nokyc,
                from_account_id="EXT_EMP_X",
                to_account_id=acc_nokyc,
                amount=45000.0,
                txn_type="credit",
                transaction_type="CREDIT",
                currency="INR",
                country="IN",
                origin_country="IN",
                destination_country="IN",
                timestamp=now - timedelta(days=3),
                counterparty="EXT_EMP_X",
                status="SETTLED",
                is_demo=False,
            ),
            Transaction(
                txn_id=f"TX_M_1_{suffix}",
                account_id=acc_m1,
                from_account_id=acc_m1,
                to_account_id=acc_m2,
                amount=60000.0,
                txn_type="debit",
                transaction_type="INTERNAL_TRANSFER",
                currency="INR",
                country="IN",
                origin_country="IN",
                destination_country="IN",
                timestamp=now - timedelta(days=5),
                counterparty=acc_m2,
                status="SETTLED",
                is_demo=False,
            ),
            Transaction(
                txn_id=f"TX_JNT_1_{suffix}",
                account_id=acc_joint,
                from_account_id="EXT_J_SRC",
                to_account_id=acc_joint,
                amount=55000.0,
                txn_type="credit",
                transaction_type="CREDIT",
                currency="INR",
                country="IN",
                origin_country="IN",
                destination_country="IN",
                timestamp=now - timedelta(days=2),
                counterparty="EXT_J_SRC",
                status="SETTLED",
                is_demo=False,
            ),
            # Unresolved external counterparty (neither source nor destination counterparty provided for credit)
            Transaction(
                txn_id=f"TX_UNRES_1_{suffix}",
                account_id=acc_unres,
                from_account_id=None,
                to_account_id=acc_unres,
                amount=22000.0,
                txn_type="credit",
                transaction_type="EXTERNAL_DEPOSIT",
                currency="INR",
                country="IN",
                origin_country="IN",
                destination_country="IN",
                timestamp=now - timedelta(days=1),
                counterparty=None,
                status="SETTLED",
                is_demo=False,
            ),
        ]
        session.add_all(txns)
        session.commit()

    yield ids, {"acc_m1": acc_m1, "acc_m2": acc_m2, "acc_joint": acc_joint, "acc_unres": acc_unres}

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM audit_events WHERE case_id IN (SELECT case_id FROM cases WHERE customer_id LIKE 'TEST_%')")
            cur.execute("DELETE FROM analysis_runs WHERE case_id IN (SELECT case_id FROM cases WHERE customer_id LIKE 'TEST_%')")
            cur.execute("DELETE FROM cases WHERE customer_id LIKE 'TEST_%'")
            cur.execute("DELETE FROM customers WHERE customer_id LIKE 'TEST_%'")


# ---------------------------------------------------------------------------
# 1. Zero Detection Leakage
# ---------------------------------------------------------------------------


def test_zero_detection_leakage_from_alert_type_and_pattern():
    svc = MultiDetectorService()
    base = datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)
    benign_txns = [
        {
            "txn_id": f"BEN_{i}",
            "from_account_id": "EXT_SALARY_CORP",
            "to_account_id": "ACC_BENIGN_01",
            "amount": 18000.0,
            "currency": "INR",
            "timestamp": (base - timedelta(days=30 * i)).isoformat(),
            "status": "SETTLED",
            "transaction_type": "CREDIT",
            "origin_country": "IN",
            "destination_country": "IN",
        }
        for i in range(6)
    ]
    spoiled_payload = {
        "alert_id": "ALT_LEAK_TEST",
        "customer_id": "CUST_BENIGN",
        "alert_type": "Layering",
        "pattern": "high velocity pass-through structuring fan-in smurfing circular shell",
        "customer_profile": "Salaried Software Engineer",
        "account_type": "Savings",
        "customer_financials": {"declared_monthly_income": 90000.0, "avg_monthly_deposits_12m": 30000.0, "observed_months_count": 6},
        "transactions": {"transaction_count": 6, "total_amount": 108000.0, "time_window_days": 180, "destination_country": "IN"},
        "enrichment": {
            "accounts": [{"account_id": "ACC_BENIGN_01", "customer_id": "CUST_BENIGN"}],
            "transactions": benign_txns,
            "network_transactions": benign_txns,
            "declared_income": 90000.0,
            "historical_avg": 30000.0,
            "observed_months_count": 6,
            "alert_window_transaction_count": 1,
            "alert_window_total_inflow": 18000.0,
            "alert_window_total_volume": 18000.0,
            "alert_window_unique_counterparties": 1,
            "structuring_window_count": 0,
            "dominant_destination_country": "IN",
            "account_type": "Savings",
        },
    }
    run = svc.run_analysis(spoiled_payload, record_ledger=False)
    # Neither rules nor graph detector may invent findings from alert_type / pattern!
    finding_codes = {f.finding_code for f in run.findings}
    assert not any(code in finding_codes for code in ("AML-008", "AML-009", "AML-010", "AML-011", "AML-012", "RAPID_PASS_THROUGH", "FAN_IN", "MULTI_HOP_LAYERING", "STRUCTURING", "CIRCULAR_FUNDS_FLOW"))
    assert run.composite_score < 0.40
    assert run.policy_action != PolicyAction.SAR_DRAFT_ELIGIBLE


# ---------------------------------------------------------------------------
# 2. Database-First Investigation & Data Quality Edge Cases
# ---------------------------------------------------------------------------


def test_database_first_endpoints_and_missing_data_edge_cases(isolated_e2e_customers):
    ids, accs = isolated_e2e_customers
    with TestClient(app) as client:
        headers = _auth_header(client)

        # Invalid customer ID -> 404
        assert client.get("/customers/CUST_DOES_NOT_EXIST/readiness", headers=headers).status_code == 404
        assert client.post("/investigations", json={"customer_id": "CUST_DOES_NOT_EXIST"}, headers=headers).status_code == 404

        # Customer with NO KYC -> readiness surfaces missing KYC and does NOT fail 500
        r_nokyc = client.get(f"/customers/{ids['no_kyc']}/readiness", headers=headers)
        assert r_nokyc.status_code == 200
        assert r_nokyc.json()["kyc_available"] is False
        assert r_nokyc.json()["kyc_verification_status"] == "MISSING"

        # Customer with NO accounts -> INSUFFICIENT_DATA
        inv_noacc = client.post("/investigations", json={"customer_id": ids["no_acc"]}, headers=headers)
        assert inv_noacc.status_code == 200
        assert inv_noacc.json()["status"] == "INSUFFICIENT_DATA"

        # Customer with NO transactions -> INSUFFICIENT_DATA
        inv_notxn = client.post("/investigations", json={"customer_id": ids["no_txn"]}, headers=headers)
        assert inv_notxn.status_code == 200
        assert inv_notxn.json()["status"] == "INSUFFICIENT_DATA"

        # Multiple accounts + Joint account ownership via AccountOwnership
        acc_resp = client.get(f"/customers/{ids['multi']}/accounts", headers=headers)
        assert acc_resp.status_code == 200
        returned_acc_ids = {a["account_id"] for a in acc_resp.json()}
        assert {accs["acc_m1"], accs["acc_m2"], accs["acc_joint"]}.issubset(returned_acc_ids)

        inv_multi = client.post("/investigations", json={"customer_id": ids["multi"]}, headers=headers)
        assert inv_multi.status_code == 200
        multi_case_id = inv_multi.json()["case_id"]
        graph_resp = client.get(f"/investigations/{multi_case_id}/graph", headers=headers)
        assert graph_resp.status_code == 200
        node_ids = {n["id"] for n in graph_resp.json()["nodes"]}
        assert {accs["acc_m1"], accs["acc_m2"]}.issubset(node_ids)

        # Unresolved external counterparty -> no fake CP_ node fabricated, explicit limitation returned, never auto-SAR
        inv_unres = client.post("/investigations", json={"customer_id": ids["unres_cp"]}, headers=headers)
        assert inv_unres.status_code == 200
        unres_data = inv_unres.json()
        assert unres_data["status"] in ("INSUFFICIENT_DATA", "MANUAL_REVIEW_REQUIRED")
        assert unres_data["data_completeness"]["missing_identity_count"] >= 1
        graph_unres = client.get(f"/investigations/{unres_data['case_id']}/graph", headers=headers)
        for n in graph_unres.json()["nodes"]:
            assert not str(n["id"]).startswith("CP_")


def test_duplicate_investigation_idempotency():
    svc = MultiDetectorService()
    payload = {
        "alert_id": "ALT_IDEMP_1",
        "customer_id": "CUST_1001",
        "customer_profile": "Test",
        "account_type": "Savings",
        "customer_financials": {"declared_monthly_income": 50000.0},
        "transactions": {"transaction_count": 0, "total_amount": 0.0, "time_window_days": 7, "destination_country": "IN"},
    }
    r1 = svc.run_analysis(payload, idempotency_key="IDEMP_KEY_PHASE14", record_ledger=False)
    r2 = svc.run_analysis(payload, idempotency_key="IDEMP_KEY_PHASE14", record_ledger=False)
    assert r1.run_id == r2.run_id
    assert r1.snapshot_hash == r2.snapshot_hash


# ---------------------------------------------------------------------------
# 3. Error & Policy Safety (Timeout, Exception, DB Failure, SAR Failure)
# ---------------------------------------------------------------------------


def test_detector_timeout_produces_partial_never_silent_zero():
    det = GraphLaunderingDetector(time_budget_sec=0.0)
    base = datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)
    txns = [
        {
            "txn_id": f"TO_{i}",
            "from_account_id": f"EXT_{i}",
            "to_account_id": "ACC_TO",
            "amount": 150000.0,
            "currency": "INR",
            "timestamp": (base + timedelta(hours=i)).isoformat(),
            "status": "SETTLED",
        }
        for i in range(4)
    ]
    res = det.analyze(txns, accounts=[{"account_id": "ACC_TO"}], target_account_ids={"ACC_TO"})
    assert res.status == DetectorStatus.PARTIAL
    assert any("time budget" in c.lower() for c in res.caveats)


def test_detector_exception_never_produces_low_risk_or_auto_sar():
    svc = MultiDetectorService()

    def _boom(*args, **kwargs):
        raise RuntimeError("Simulated detector crash")

    svc.graph_detector.analyze = _boom  # type: ignore[method-assign]
    base = datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)
    payload = {
        "alert_id": "ALT_ERR_1",
        "customer_id": "CUST_ERR",
        "customer_profile": "Test",
        "account_type": "Savings",
        "customer_financials": {"declared_monthly_income": 50000.0, "avg_monthly_deposits_12m": 50000.0, "observed_months_count": 3},
        "transactions": {"transaction_count": 2, "total_amount": 30000.0, "time_window_days": 7, "destination_country": "IN"},
        "enrichment": {
            "accounts": [{"account_id": "ACC_ERR"}],
            "transactions": [
                {
                    "txn_id": "E_1",
                    "from_account_id": "EXT_1",
                    "to_account_id": "ACC_ERR",
                    "amount": 15000.0,
                    "currency": "INR",
                    "timestamp": base.isoformat(),
                    "status": "SETTLED",
                    "origin_country": "IN",
                    "destination_country": "IN",
                }
            ],
        },
    }
    run = svc.run_analysis(payload, record_ledger=False)
    assert run.risk_tier != "LOW"
    assert run.policy_decision.is_sar_draft_eligible is False
    assert run.policy_action in (PolicyAction.MANUAL_REVIEW_REQUIRED, PolicyAction.ANALYSIS_FAILED)


def test_database_failure_raises_error_instead_of_fake_result(monkeypatch):
    with TestClient(app) as client:
        headers = _auth_header(client)

        def _db_down(*args, **kwargs):
            raise RuntimeError("PostgreSQL connection refused")

        app_mod = importlib.import_module("backend.app")
        monkeypatch.setattr(app_mod, "build_investigation_context", _db_down)
        with pytest.raises(RuntimeError, match="PostgreSQL connection refused"):
            client.post("/investigations", json={"customer_id": "CUST_1001"}, headers=headers)


def test_sar_generation_failure_preserves_deterministic_findings(monkeypatch, db_setup):
    # Provision a high-risk demo scenario and simulate LLM / SAR failure during investigation
    with TestClient(app) as client:
        headers = _auth_header(client)

        def _sar_boom(*args, **kwargs):
            raise RuntimeError("Ollama model unavailable")

        monkeypatch.setattr(service, "process_alert", _sar_boom)
        resp = client.post("/demo/scenarios/POS_07_CIRCULAR_FLOW/run", json={"lookback_days": 365}, headers=headers)
        assert resp.status_code == 200, resp.text
        inv = resp.json()["investigation"]
        assert inv["status"] == "SAR_GENERATION_FAILED"
        assert inv["risk_score"] >= 0.40
        assert len(inv["evidence_pack"]["findings"]) > 0
        delete_demo_data("POS_07_CIRCULAR_FLOW")


# ---------------------------------------------------------------------------
# 4. Security / Authentication / RBAC / Analyst Identity Integrity
# ---------------------------------------------------------------------------


def test_auth_rbac_and_analyst_spoofing_protection(db_setup):
    # RBAC check helper raises 403 for non-permitted role
    with pytest.raises(HTTPException) as exc_info:
        require_roles("admin")({"username": "analyst", "role": "analyst"})
    assert exc_info.value.status_code == 403

    with TestClient(app) as client:
        # Missing Bearer token -> 401
        assert client.get("/customers").status_code == 401
        assert client.post("/investigations", json={"customer_id": "CUST_1001"}).status_code == 401

        # Invalid Bearer token -> 401
        assert client.get("/customers", headers={"Authorization": "Bearer forged.jwt.token"}).status_code == 401

        # Spoofed analyst_id in review payload is ignored; analyst cannot approve (403); manager approves cleanly (four-eyes)
        headers = _auth_header(client, "analyst", "password123")
        mgr_headers = _auth_header(client, "manager", "password123")
        run_resp = client.post("/demo/scenarios/POS_01_STRUCTURING/run", json={"lookback_days": 365}, headers=headers)
        assert run_resp.status_code == 200
        case_id = run_resp.json()["investigation"]["case_id"]

        forb_resp = client.post(
            f"/cases/{case_id}/review",
            json={"decision": "APPROVE", "comment": "Self approve attempt", "analyst_id": "spoofed_admin"},
            headers=headers,
        )
        assert forb_resp.status_code == 403

        rev_resp = client.post(
            f"/cases/{case_id}/review",
            json={"decision": "APPROVE", "comment": "Verified structuring", "analyst_id": "spoofed_admin"},
            headers=mgr_headers,
        )
        assert rev_resp.status_code == 200, rev_resp.text
        assert rev_resp.json()["analyst_review"]["analyst_id"] == "manager"
        delete_demo_data("POS_01_STRUCTURING")


# ---------------------------------------------------------------------------
# 5. Isolated Demonstration Lab (27 Scenarios), Evaluation & Safe Reset
# ---------------------------------------------------------------------------


def test_demo_lab_evaluation_and_production_isolation(db_setup):
    prod_customer_before = get_customer_record("CUST_1001")
    assert prod_customer_before is not None

    with TestClient(app) as client:
        headers = _auth_header(client)

        sc_resp = client.get("/demo/scenarios", headers=headers)
        assert sc_resp.status_code == 200
        scenarios = sc_resp.json()
        assert len(scenarios) == 27
        assert sum(1 for s in scenarios if s["polarity"] == "POSITIVE") == 14
        assert sum(1 for s in scenarios if s["polarity"] == "NEGATIVE") == 13

        # Run a negative non-causal cycle scenario through real API & graph pipeline
        neg_resp = client.post("/demo/scenarios/NEG_21_STATIC_CYCLE_BAD_CHRONO/run", json={"lookback_days": 365}, headers=headers)
        assert neg_resp.status_code == 200
        neg_inv = neg_resp.json()["investigation"]
        neg_codes = {f["finding_code"] for f in neg_inv["evidence_pack"]["findings"]}
        assert "CIRCULAR_FUNDS_FLOW" not in neg_codes

        # Run full 27-scenario evaluation dashboard
        eval_resp = client.post("/demo/evaluate", headers=headers)
        assert eval_resp.status_code == 200, eval_resp.text
        ev = eval_resp.json()
        assert ev["total_scenarios"] == 27
        cm = ev["confusion_matrix"]
        assert cm["TP"] + cm["FP"] + cm["TN"] + cm["FN"] == 27
        assert ev["metrics"]["recall"] >= 0.90
        assert ev["metrics"]["precision"] >= 0.85

        # Analyst cannot reset demo data (403); manager/admin succeeds and preserves CUST_1001
        assert client.post("/demo/reset", json={}, headers=headers).status_code == 403
        mgr_headers = _auth_header(client, "manager", "password123")
        reset_resp = client.post("/demo/reset", json={}, headers=mgr_headers)
        assert reset_resp.status_code == 200
        assert get_customer_record("CUST_1001") is not None


def test_malformed_llm_json_never_leaks_into_sar_narrative():
    from rag_pipeline.pipeline_service import SarRagService

    svc = SarRagService.__new__(SarRagService)
    broken_llm_output = (
        ',"sentences":,"type":"transaction_data"}]},{"paragraphs":,"sentences":,"type":"transaction_data"},'
        '{"sentence":"The total inbound and outbound volume reached INR 1,623,211.99, indicating a mismatch.","evidence":,"type":"transaction_data"}]}'
    )
    sample_alert = {
        "customer_id": "CUST_1001",
        "account_type": "Savings",
        "customer_profile": "Student",
        "customer_financials": {"declared_monthly_income": 120000.0, "avg_monthly_deposits_12m": 30000.0},
        "transactions": {"transaction_count": 24, "total_amount": 1623211.99, "time_window_days": 7, "destination_country": "UAE"},
        "enrichment": {
            "alert_window_transactions": [
                {"txn_id": "TXN_00032", "amount": 48000.0, "txn_type": "debit", "country": "UAE", "counterparty": "Gulf Exports"}
            ]
        },
    }
    narrative, structured = svc._extract_structured_generation(broken_llm_output, sample_alert)
    assert '"sentences"' not in narrative
    assert '"paragraphs"' not in narrative
    assert '"type":' not in narrative
    assert "{" not in narrative and "}" not in narrative
    assert "FIU-IND" in narrative
    assert len(structured) >= 5
