from __future__ import annotations

from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.app import app
from detection.contracts import DetectorStatus, Severity
from detection.service import MultiDetectorService
from ml.anomaly_detector import DEFAULT_ARTIFACT_PATH, IsolationForestDetector
from ml.customer_behavior_profiler import CustomerBehaviorProfiler


def _auth_headers(client: TestClient, username: str = "analyst") -> dict[str, str]:
    tok = client.post("/login", json={"username": username, "password": "password123"}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _make_txn(
    tid: str,
    ts: str,
    amt: float = 2000.0,
    from_acc: str = "ACC_A",
    to_acc: str = "MERCH_1",
    ttype: str = "debit",
    channel: str = "UPI",
    dest_country: str = "IN",
    origin_country: str = "IN",
    status: str = "SETTLED",
    currency: str = "INR",
) -> dict:
    return {
        "txn_id": tid,
        "account_id": "ACC_A",
        "from_account_id": from_acc,
        "to_account_id": to_acc,
        "amount": amt,
        "currency": currency,
        "txn_type": ttype,
        "channel": channel,
        "destination_country": dest_country,
        "origin_country": origin_country,
        "status": status,
        "timestamp": ts,
    }


def test_profiler_edge_cases_and_point_in_time_exclusion() -> None:
    profiler = CustomerBehaviorProfiler()
    target = _make_txn("T_TGT", "2026-10-15T12:00:00+00:00", amt=5000.0, to_acc="BEN_1")

    # 1. Zero history
    p0 = profiler.profile_transaction(target, [], owned_account_ids={"ACC_A"})
    assert p0["history_quality"]["status"] == "NO_HISTORY"
    assert p0["amount_deviation"]["level"] == "INSUFFICIENT_DATA"

    # 2. One transaction (self only)
    p1 = profiler.profile_transaction(target, [target], owned_account_ids={"ACC_A"})
    assert p1["history_quality"]["prior_transaction_count"] == 0

    # 3. Fewer than 5 prior vs duplicate IDs vs tied timestamps vs future/reversal/non-settled
    noisy = [
        _make_txn("T_DUP", "2026-09-01T10:00:00+00:00", amt=1000.0),
        _make_txn("T_DUP", "2026-09-01T10:00:00+00:00", amt=1000.0),  # duplicate
        _make_txn("T_REV", "2026-09-05T10:00:00+00:00", amt=999999.0, ttype="reversal"),
        _make_txn("T_FAIL", "2026-09-06T10:00:00+00:00", amt=999999.0, status="FAILED"),
        _make_txn("T_BAD_TS", "not-a-timestamp", amt=1000.0),
        _make_txn("T_ZERO", "2026-09-07T10:00:00+00:00", amt=0.0),
        _make_txn("T_NEG", "2026-09-08T10:00:00+00:00", amt=-50.0),
        _make_txn("T_FUTURE", "2026-11-01T10:00:00+00:00", amt=800000.0),  # future!
        _make_txn("T_2", "2026-09-10T10:00:00+00:00", amt=1000.0),
        _make_txn("T_3", "2026-09-10T10:00:00+00:00", amt=1000.0),  # tied ts, distinct id
        _make_txn("T_4", "2026-09-20T10:00:00+00:00", amt=1000.0),
    ]
    p_four = profiler.profile_transaction(target, noisy + [target], owned_account_ids={"ACC_A"})
    # Valid prior = T_DUP, T_2, T_3, T_4 => 4
    assert p_four["history_quality"]["prior_transaction_count"] == 4
    assert p_four["beneficiary_novelty"]["level"] == "INSUFFICIENT_DATA"

    # 4. Exactly 5 strictly prior with zero MAD -> floored MAD prevents NaN/crash
    five_prior = noisy + [_make_txn("T_5", "2026-09-25T10:00:00+00:00", amt=1000.0)]
    p_five = profiler.profile_transaction(target, five_prior + [target], owned_account_ids={"ACC_A"})
    assert p_five["history_quality"]["prior_transaction_count"] == 5
    assert p_five["amount_deviation"]["mad_inr"] == 0.0
    assert p_five["amount_deviation"]["level"] in ("MODERATE", "HIGH")
    assert p_five["beneficiary_novelty"]["level"] == "HIGH"


def test_profiler_customer_a_vs_customer_b_and_shrinkage() -> None:
    det = IsolationForestDetector(model_path=DEFAULT_ARTIFACT_PATH, use_managed_artifact=True)
    if DEFAULT_ARTIFACT_PATH.exists():
        det.load_model(DEFAULT_ARTIFACT_PATH)
    profiler = CustomerBehaviorProfiler(peer_scorer=det.peer_scorer)

    # Customer A: regularly sends INR 40k to FAM_BEN in AE over >= 21 days
    hist_a = [
        _make_txn(f"A_{i}", f"2026-08-{(i * 2) + 1:02d}T12:00:00+00:00", amt=40000.0, to_acc="FAM_BEN", channel="WIRE", dest_country="AE")
        for i in range(15)
    ] + [
        _make_txn("A_15", "2026-08-30T12:00:00+00:00", amt=40000.0, to_acc="FAM_BEN", channel="WIRE", dest_country="AE")
    ]
    tgt_a = _make_txn("A_TGT", "2026-09-10T12:00:00+00:00", amt=250000.0, to_acc="FAM_BEN", channel="WIRE", dest_country="AE")
    prof_a = profiler.profile_transaction(tgt_a, hist_a + [tgt_a], owned_account_ids={"ACC_A"})
    assert prof_a["history_quality"]["evidence_source"] == "PERSONAL"
    assert prof_a["amount_deviation"]["level"] == "HIGH"
    assert prof_a["beneficiary_novelty"]["level"] == "LOW"
    assert prof_a["country_novelty"]["level"] == "LOW"
    assert "UNUSUAL_AMOUNT_TO_FAMILIAR_BENEFICIARY" in prof_a["interaction_tags"]

    # Customer B: domestic routine, sudden 250k to new foreign beneficiary in PA + burst
    hist_b = [
        _make_txn(f"B_{i}", f"2026-08-{i+1:02d}T12:00:00+00:00", amt=4000.0, to_acc="LOCAL_SHOP", channel="UPI", dest_country="IN")
        for i in range(10)
    ]
    tgt_b = _make_txn("B_TGT", "2026-09-10T02:00:00+00:00", amt=250000.0, to_acc="NEW_OFFSHORE", channel="WIRE", dest_country="PA")
    prof_b = profiler.profile_transaction(tgt_b, hist_b + [tgt_b], owned_account_ids={"ACC_A"})
    assert prof_b["history_quality"]["evidence_source"] == "SHRUNK"
    assert prof_b["beneficiary_novelty"]["level"] == "HIGH"
    assert prof_b["country_novelty"]["level"] == "HIGH"
    assert prof_b["channel_novelty"]["level"] == "MODERATE"
    assert "NEW_BENEFICIARY_AND_NEW_COUNTRY" in prof_b["interaction_tags"]


def test_profiler_drift_requires_sustained_shift_not_single_outlier() -> None:
    profiler = CustomerBehaviorProfiler()
    hist = [
        _make_txn(f"S_{i}", f"2026-07-{(i % 28) + 1:02d}T12:00:00+00:00", amt=2000.0, to_acc="SHOP_1")
        for i in range(10)
    ]
    # Single outlier in recent 21d -> must NOT trigger sustained drift
    single_tgt = _make_txn("SINGLE", "2026-09-10T12:00:00+00:00", amt=90000.0, to_acc="NEW_CP")
    p_single = profiler.profile_transaction(single_tgt, hist + [single_tgt], owned_account_ids={"ACC_A"})
    assert p_single["drift_signal"]["level"] == "INSUFFICIENT_DATA"

    # Sustained 4 recent high-value foreign transactions -> triggers drift
    recent_shift = [
        _make_txn(f"R_{k}", f"2026-09-0{k+1}T12:00:00+00:00", amt=85000.0, to_acc=f"NEW_FOR_{k}", dest_country="AE", channel="WIRE")
        for k in range(4)
    ]
    tgt_shift = _make_txn("SHIFT_TGT", "2026-09-10T12:00:00+00:00", amt=90000.0, to_acc="NEW_FOR_4", dest_country="AE", channel="WIRE")
    p_shift = profiler.profile_transaction(tgt_shift, hist + recent_shift + [tgt_shift], owned_account_ids={"ACC_A"})
    assert p_shift["drift_signal"]["level"] in ("MODERATE", "HIGH")


def test_behavioural_familiarity_never_suppresses_graph_or_rule_findings() -> None:
    svc = MultiDetectorService()
    # Familiar beneficiary repeatedly used in a rapid circular flow A -> FAM_B -> C -> A
    txns = [
        _make_txn(f"BASE_{i}", f"2026-08-{i+1:02d}T12:00:00+00:00", amt=35000.0, to_acc="FAM_B", channel="WIRE", dest_country="AE")
        for i in range(10)
    ] + [
        _make_txn("CYC_1", "2026-09-15T10:00:00+00:00", amt=300000.0, from_acc="ACC_A", to_acc="FAM_B", ttype="debit", channel="WIRE", dest_country="AE"),
        {"txn_id": "CYC_2", "account_id": "FAM_B", "from_account_id": "FAM_B", "to_account_id": "SHELL_C", "amount": 295000.0, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "status": "SETTLED", "timestamp": "2026-09-15T11:00:00+00:00"},
        _make_txn("CYC_3", "2026-09-15T12:00:00+00:00", amt=290000.0, from_acc="SHELL_C", to_acc="ACC_A", ttype="credit", channel="WIRE", origin_country="AE"),
    ]
    enr = {
        "customer_found": True,
        "customer_profile": {"customer_id": "CUST_FAM", "customer_type": "INDIVIDUAL", "occupation": "Salaried Employee", "declared_income": 80000.0},
        "kyc": {"verification_status": "VERIFIED"},
        "customer_accounts": [{"account_id": "ACC_A", "account_type": "savings"}],
        "accounts": [{"account_id": "ACC_A", "account_type": "savings"}],
        "network_accounts": [{"account_id": "ACC_A", "account_type": "savings"}],
        "transactions": txns,
        "network_transactions": txns,
        "alert_window_transactions": txns[-3:],
        "alert_window_transaction_count": 3,
        "alert_window_total_inflow": 290000.0,
        "alert_window_total_outflow": 300000.0,
        "historical_avg": 80000.0,
        "observed_months_count": 2,
        "has_historical_baseline": True,
        "dominant_destination_country": "AE",
        "readiness": {"missing_items": []},
    }
    alert = {
        "alert_id": "ALT_FAM_CYCLE",
        "customer_id": "CUST_FAM",
        "customer_profile": "Salaried Employee",
        "customer_financials": {"declared_monthly_income": 80000.0, "avg_monthly_deposits_12m": 80000.0, "observed_months_count": 2},
        "transactions": {"transaction_count": 3, "total_amount": 590000.0, "time_window_days": 7, "destination_country": "AE", "lookback_days": 90},
    }
    run = svc.run_analysis(alert, enrichment=enr, case_id="CASE_FAM_CYC", record_ledger=False)
    assert run.behavioural_profile
    assert any(f.detector_id == "graph_detector" for f in run.findings)
    assert run.composite_score >= 0.35


def test_studio_templates_and_simulate_endpoint_and_validation() -> None:
    with TestClient(app) as client:
        headers = _auth_headers(client, "analyst")

        tpl_resp = client.get("/studio/templates", headers=headers)
        assert tpl_resp.status_code == 200
        templates = tpl_resp.json()
        assert len(templates) == 12

        # Run a suspicious template and a legitimate template through /studio/simulate
        layer_tpl = next(t for t in templates if t["template_id"] == "TPL_LAYERING")
        sim_pos = client.post("/studio/simulate", headers=headers, json=layer_tpl["payload"])
        assert sim_pos.status_code == 200
        body_pos = sim_pos.json()
        for key in (
            "rule_engine", "isolation_forest", "peer_robust", "graph_detector",
            "behavioural_profile", "hybrid_aggregation", "policy_decision",
            "evidence_pack", "historical_baseline", "escalation_explanation",
        ):
            assert key in body_pos
        ep = body_pos["evidence_pack"]
        for ek in ("findings", "suspicion_indicators", "rule_summary", "flow_matching", "data_completeness", "limitations", "provenance", "behavioural_profile"):
            assert ek in ep
        assert body_pos["hybrid_aggregation"]["composite_score"] >= 0.35

        sal_tpl = next(t for t in templates if t["template_id"] == "TPL_LEGIT_SALARY")
        sim_neg = client.post("/studio/simulate", headers=headers, json=sal_tpl["payload"])
        assert sim_neg.status_code == 200
        assert sim_neg.json()["policy_decision"]["is_sar_draft_eligible"] is False

        # Invalid timestamp -> 422
        bad_payload = dict(sal_tpl["payload"])
        bad_payload["target_transaction"] = {**sal_tpl["payload"]["target_transaction"], "timestamp": "bad-ts"}
        sim_bad = client.post("/studio/simulate", headers=headers, json=bad_payload)
        assert sim_bad.status_code == 422
