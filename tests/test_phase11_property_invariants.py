from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

import pytest

from backend.enrichment import classify_customer_direction
from detection.contracts import DetectorStatus, PolicyAction
from detection.fx_rates import convert_to_inr
from detection.service import MultiDetectorService
from graph.flow_matcher import match_financial_flows
from graph.graph_builder import build_validated_transaction_graph
from graph.graph_detector import GraphLaunderingDetector
from ml.anomaly_detector import IsolationForestDetector
from ml.features import FEATURE_SCHEMA_VERSION_V2, build_validated_feature_matrix


def _ts(base: datetime, hours: float) -> str:
    return (base + timedelta(hours=hours)).isoformat()


def test_property_fifo_conservation_and_permutation_invariance() -> None:
    """Invariants 1 & 3: Capacity conservation + identical output regardless of input txn permutation."""
    base = datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": "IN1", "from_account_id": "SRC1", "to_account_id": "HUB", "account_id": "HUB", "amount": 400000.0, "currency": "INR", "timestamp": _ts(base, 0), "status": "SETTLED"},
        {"txn_id": "IN2", "from_account_id": "SRC2", "to_account_id": "HUB", "account_id": "HUB", "amount": 500000.0, "currency": "INR", "timestamp": _ts(base, 2), "status": "SETTLED"},
        {"txn_id": "OUT1", "from_account_id": "HUB", "to_account_id": "DST1", "account_id": "HUB", "amount": 600000.0, "currency": "INR", "timestamp": _ts(base, 4), "status": "SETTLED"},
        {"txn_id": "OUT2", "from_account_id": "HUB", "to_account_id": "DST2", "account_id": "HUB", "amount": 250000.0, "currency": "INR", "timestamp": _ts(base, 6), "status": "SETTLED"},
    ]
    g1 = build_validated_transaction_graph(txns, [{"account_id": "HUB"}]).graph
    r1 = match_financial_flows(g1, max_window_hours=72.0, target_accounts={"HUB"})

    rng = random.Random(42)
    shuffled = list(txns)
    rng.shuffle(shuffled)
    g2 = build_validated_transaction_graph(shuffled, [{"account_id": "HUB"}]).graph
    r2 = match_financial_flows(g2, max_window_hours=72.0, target_accounts={"HUB"})

    assert r1["total_matched_amount"] == 850000.0
    assert r1["retained_amount"] == 50000.0
    assert r1["total_matched_amount"] <= min(r1["total_inflow"], r1["total_outflow"])
    assert r1["total_matched_amount"] == r2["total_matched_amount"]
    assert r1["matched_links"] == r2["matched_links"]


def test_property_fifo_no_future_inflow_and_pass1_window_cap() -> None:
    """Invariants 2 & 5: Outflow cannot borrow from future inflow; Pass-1 DIRECT_REFERENCE_LINKED respects max_window_hours."""
    base = datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc)
    txns_future = [
        {"txn_id": "OUT_EARLY", "from_account_id": "HUB", "to_account_id": "DST", "account_id": "HUB", "amount": 300000.0, "currency": "INR", "timestamp": _ts(base, 0), "status": "SETTLED"},
        {"txn_id": "IN_LATE", "from_account_id": "SRC", "to_account_id": "HUB", "account_id": "HUB", "amount": 300000.0, "currency": "INR", "timestamp": _ts(base, 5), "status": "SETTLED"},
    ]
    res_future = match_financial_flows(
        build_validated_transaction_graph(txns_future, [{"account_id": "HUB"}]).graph,
        max_window_hours=72.0,
        target_accounts={"HUB"},
    )
    assert res_future["total_matched_amount"] == 0.0

    txns_ref = [
        {"txn_id": "IN_REF", "from_account_id": "SRC", "to_account_id": "HUB", "account_id": "HUB", "amount": 500000.0, "currency": "INR", "timestamp": _ts(base, 0), "reference_id": "REF_X", "status": "SETTLED"},
        {"txn_id": "OUT_REF", "from_account_id": "HUB", "to_account_id": "DST", "account_id": "HUB", "amount": 500000.0, "currency": "INR", "timestamp": _ts(base, 240), "reference_id": "REF_X", "status": "SETTLED"},
    ]
    res_ref = match_financial_flows(
        build_validated_transaction_graph(txns_ref, [{"account_id": "HUB"}]).graph,
        max_window_hours=72.0,
        target_accounts={"HUB"},
    )
    assert res_ref["total_matched_amount"] == 0.0
    assert res_ref["retained_amount"] == 0.0


def test_property_fifo_cross_currency_isolation() -> None:
    """Invariant 4: Mixed-currency inflows/outflows are never matched without FX equivalence."""
    base = datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": "IN_USD", "from_account_id": "SRC", "to_account_id": "HUB", "account_id": "HUB", "amount": 10000.0, "currency": "USD", "timestamp": _ts(base, 0), "status": "SETTLED"},
        {"txn_id": "OUT_INR", "from_account_id": "HUB", "to_account_id": "DST", "account_id": "HUB", "amount": 800000.0, "currency": "INR", "timestamp": _ts(base, 2), "status": "SETTLED"},
    ]
    res = match_financial_flows(
        build_validated_transaction_graph(txns, [{"account_id": "HUB"}]).graph,
        max_window_hours=72.0,
        target_accounts={"HUB"},
    )
    assert res["total_matched_amount"] == 0.0


def test_property_ownership_direction_symmetry() -> None:
    """Invariant 8: Identical wire row resolves asymmetrically based on inspected owner."""
    wire = {
        "txn_id": "WIRE_1",
        "from_account_id": "ACC_SENDER",
        "to_account_id": "ACC_RECEIVER",
        "txn_type": "debit",
        "amount": 150000.0,
    }
    assert classify_customer_direction(wire, {"ACC_SENDER"}) == "outflow"
    assert classify_customer_direction(wire, {"ACC_RECEIVER"}) == "inflow"
    assert classify_customer_direction(wire, {"ACC_SENDER", "ACC_RECEIVER"}) == "internal_transfer"
    assert classify_customer_direction(wire, {"ACC_OTHER"}) == "unknown"


def test_property_fx_equivalence_and_no_future_leakage() -> None:
    """Invariants 6 & 7: Economically equal INR vs foreign FX produce identical v2 features; future txns past as_of_time do not affect earlier scores."""
    base = datetime(2026, 5, 1, 9, 0, tzinfo=timezone.utc)
    usd_amt = 1000.0
    inr_equiv, fx_ok = convert_to_inr(usd_amt, "USD")
    assert fx_ok is True
    inr_txns = [
        {"txn_id": f"T{i}", "account_id": "ACC_1", "from_account_id": f"EXT_{i}", "to_account_id": "ACC_1", "txn_type": "credit", "amount": inr_equiv, "currency": "INR", "timestamp": _ts(base, i * 24), "status": "SETTLED"}
        for i in range(6)
    ]
    usd_txns = [
        {"txn_id": f"T{i}", "account_id": "ACC_1", "from_account_id": f"EXT_{i}", "to_account_id": "ACC_1", "txn_type": "credit", "amount": usd_amt, "currency": "USD", "timestamp": _ts(base, i * 24), "status": "SETTLED"}
        for i in range(6)
    ]
    m_inr, _, _, _ = build_validated_feature_matrix(inr_txns, schema_version=FEATURE_SCHEMA_VERSION_V2)
    m_usd, _, _, _ = build_validated_feature_matrix(usd_txns, schema_version=FEATURE_SCHEMA_VERSION_V2)
    # Exclude is_cross_border feature index (USD vs INR defaults); financial scale/velocity/zscore features match
    assert m_inr[-1][0] == pytest.approx(m_usd[-1][0], abs=1e-4)  # amount_inr / amount_log_inr
    assert m_inr[-1][1] == pytest.approx(m_usd[-1][1], abs=1e-4)

    with_future = list(inr_txns) + [
        {"txn_id": "T_FUT", "account_id": "ACC_1", "from_account_id": "ACC_1", "to_account_id": "EXT_99", "txn_type": "debit", "amount": 9000000.0, "currency": "INR", "timestamp": _ts(base, 400), "status": "SETTLED"}
    ]
    cutoff = _ts(base, 200)
    m_cutoff, _, _, _ = build_validated_feature_matrix(with_future, as_of_time=cutoff, schema_version=FEATURE_SCHEMA_VERSION_V2)
    assert len(m_cutoff) == len(m_inr)
    assert m_cutoff[-1].tolist() == pytest.approx(m_inr[-1].tolist(), abs=1e-6)


def test_property_service_idempotency_and_failure_isolation() -> None:
    """Invariants 9 & 10: Same idempotency_key returns identical run_id; detector failure never becomes low risk."""
    base = datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": f"T{i}", "account_id": "ACC_1", "from_account_id": "SRC", "to_account_id": "ACC_1", "txn_type": "credit", "amount": 25000.0, "currency": "INR", "timestamp": _ts(base, i * 12), "status": "SETTLED"}
        for i in range(6)
    ]
    alert = {
        "alert_id": "PROP_ALT_1",
        "customer_id": "CUST_PROP_1",
        "customer_profile": {"occupation": "Salaried", "monthly_income": 80000},
        "transactions": {"transaction_count": 6, "total_amount": 150000, "time_window_days": 5},
    }
    enrichment = {
        "customer_accounts": [{"account_id": "ACC_1", "opened_date": _ts(base, -24 * 60)}],
        "network_accounts": [{"account_id": "ACC_1", "opened_date": _ts(base, -24 * 60)}],
        "transactions": txns,
        "alert_window_transactions": txns,
        "network_transactions": txns,
        "has_historical_baseline": True,
        "prior_txn_count": 6,
    }
    svc = MultiDetectorService()
    r1 = svc.run_analysis(alert, enrichment=enrichment, case_id="CASE_PROP_1", idempotency_key="KEY_PROP_1", record_ledger=False)
    r2 = svc.run_analysis(alert, enrichment=enrichment, case_id="CASE_PROP_1", idempotency_key="KEY_PROP_1", record_ledger=False)
    assert r1.run_id == r2.run_id
    assert r1.composite_score == r2.composite_score

    # Force Graph detector failure -> policy must NOT return NO_ACTION / CRITICAL zero risk
    class _BrokenGraph(GraphLaunderingDetector):
        def analyze(self, *args, **kwargs):
            raise RuntimeError("Simulated graph store outage")

    broken_svc = MultiDetectorService(graph_detector=_BrokenGraph())
    r_fail = broken_svc.run_analysis(alert, enrichment=enrichment, case_id="CASE_PROP_2", record_ledger=False)
    g_res = r_fail.detector_results["graph_detector"]
    g_status = g_res.get("status") if isinstance(g_res, dict) else g_res.status
    assert g_status == DetectorStatus.FAILED.value
    assert r_fail.risk_tier != "CRITICAL"
    assert r_fail.policy_action in (
        PolicyAction.ANALYSIS_FAILED,
        PolicyAction.ANALYSIS_INCOMPLETE,
        PolicyAction.ANALYST_REVIEW_REQUIRED,
        PolicyAction.MANUAL_REVIEW_REQUIRED,
    )


def test_property_cold_start_clean_customer_and_invalid_txn_exclusion() -> None:
    """Invariants 11 & 12: Clean cold-start customer stays NO_ACTION; non-positive & invalid timestamps excluded."""
    base = datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": "VALID_1", "account_id": "ACC_CS", "from_account_id": "EMP_1", "to_account_id": "ACC_CS", "txn_type": "credit", "amount": 40000.0, "currency": "INR", "timestamp": _ts(base, 0), "status": "SETTLED"},
        {"txn_id": "ZERO_1", "account_id": "ACC_CS", "from_account_id": "EMP_1", "to_account_id": "ACC_CS", "txn_type": "credit", "amount": 0.0, "currency": "INR", "timestamp": _ts(base, 1), "status": "SETTLED"},
        {"txn_id": "NEG_1", "account_id": "ACC_CS", "from_account_id": "EMP_1", "to_account_id": "ACC_CS", "txn_type": "credit", "amount": -5000.0, "currency": "INR", "timestamp": _ts(base, 2), "status": "SETTLED"},
        {"txn_id": "BAD_TS", "account_id": "ACC_CS", "from_account_id": "EMP_1", "to_account_id": "ACC_CS", "txn_type": "credit", "amount": 500000.0, "currency": "INR", "timestamp": "NOT_A_DATE", "status": "SETTLED"},
        {"txn_id": "PENDING_1", "account_id": "ACC_CS", "from_account_id": "EMP_1", "to_account_id": "ACC_CS", "txn_type": "credit", "amount": 900000.0, "currency": "INR", "timestamp": _ts(base, 3), "status": "PENDING"},
    ]
    g = build_validated_transaction_graph(txns, [{"account_id": "ACC_CS"}])
    assert len(g.settled_transactions) == 1
    assert g.settled_transactions[0]["txn_id"] == "VALID_1"

    alert = {
        "alert_id": "CS_CLEAN",
        "customer_id": "CUST_CS_CLEAN",
        "customer_profile": {"occupation": "Salaried", "monthly_income": 60000},
        "transactions": {"transaction_count": 1, "total_amount": 40000, "time_window_days": 5},
    }
    enrichment = {
        "customer_accounts": [{"account_id": "ACC_CS"}],
        "network_accounts": [{"account_id": "ACC_CS"}],
        "transactions": [g.settled_transactions[0]],
        "alert_window_transactions": [g.settled_transactions[0]],
        "has_historical_baseline": False,
        "prior_txn_count": 0,
        "kyc": {"verification_status": "VERIFIED"},
        "data_completeness": {"has_kyc": True, "has_accounts": True, "has_transactions": True, "limitations": []},
    }
    res = MultiDetectorService().run_analysis(alert, enrichment=enrichment, case_id="CASE_CS_CLEAN", record_ledger=False)
    assert res.risk_tier in ("LOW", "MINIMAL")
    assert res.policy_action == PolicyAction.NO_ADDITIONAL_REVIEW_TRIGGERED


def test_property_cycle_causality_two_node_ping_pong_and_stranger_isolation() -> None:
    """Invariants 13 & 14: 2-node ping-pong detected; out-of-order cycle rejected; stranger accounts excluded from shared ownership."""
    base = datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc)
    det = GraphLaunderingDetector()

    # Non-causal 3-node cycle
    non_causal = [
        {"txn_id": "C1", "from_account_id": "A", "to_account_id": "B", "amount": 300000.0, "currency": "INR", "timestamp": _ts(base, 10), "status": "SETTLED"},
        {"txn_id": "C2", "from_account_id": "B", "to_account_id": "C", "amount": 295000.0, "currency": "INR", "timestamp": _ts(base, 5), "status": "SETTLED"},
        {"txn_id": "C3", "from_account_id": "C", "to_account_id": "A", "amount": 290000.0, "currency": "INR", "timestamp": _ts(base, 12), "status": "SETTLED"},
    ]
    res_nc = det.analyze(non_causal, accounts=[{"account_id": "A"}, {"account_id": "B"}, {"account_id": "C"}], target_account_ids={"A", "B", "C"})
    assert not any(f.finding_code == "CIRCULAR_FUNDS_FLOW" for f in res_nc.findings)

    # 2-node high-value rapid ping-pong
    ping_pong = [
        {"txn_id": "PP1", "from_account_id": "A", "to_account_id": "B", "amount": 300000.0, "currency": "INR", "timestamp": _ts(base, 0), "status": "SETTLED"},
        {"txn_id": "PP2", "from_account_id": "B", "to_account_id": "A", "amount": 290000.0, "currency": "INR", "timestamp": _ts(base, 4), "status": "SETTLED"},
    ]
    res_pp = det.analyze(ping_pong, accounts=[{"account_id": "A"}, {"account_id": "B"}], target_account_ids={"A", "B"})
    assert any(f.finding_code == "CIRCULAR_FUNDS_FLOW" for f in res_pp.findings)

    # Stranger account isolation: customer owns ACC_CUST only; EXT_1/EXT_2/EXT_3 also in accounts metadata must NOT count as shared beneficial ownership
    stranger_txns = [
        {"txn_id": "S1", "from_account_id": "ACC_CUST", "to_account_id": "EXT_1", "amount": 200000.0, "currency": "INR", "timestamp": _ts(base, 0), "status": "SETTLED"},
        {"txn_id": "S2", "from_account_id": "EXT_1", "to_account_id": "EXT_2", "amount": 195000.0, "currency": "INR", "timestamp": _ts(base, 1), "status": "SETTLED"},
    ]
    res_s = det.analyze(
        stranger_txns,
        accounts=[{"account_id": "ACC_CUST"}, {"account_id": "EXT_1"}, {"account_id": "EXT_2"}],
        customer_accounts=[{"account_id": "ACC_CUST"}],
        target_account_ids={"ACC_CUST"},
    )
    assert not any(f.finding_code == "SHARED_BENEFICIAL_OWNERSHIP" for f in res_s.findings)
