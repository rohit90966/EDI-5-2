from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import numpy as np
import pytest

from backend.database import Account, AlertRecord, Customer, SessionLocal, Transaction
from backend.enrichment import build_investigation_context
from detection.contracts import DetectorStatus
from evaluation.evaluator import (
    BenchmarkHarness,
    perform_leakage_check,
    run_cohort_v2_benchmark,
    validate_evaluator_model_schema,
)
from ml.anomaly_detector import (
    DEFAULT_ARTIFACT_PATH,
    V1_LEGACY_ARTIFACT_PATH,
    IsolationForestDetector,
    compute_feature_attributions,
)
from ml.features import (
    FEATURE_NAMES,
    FEATURE_NAMES_V2,
    FEATURE_SCHEMA_VERSION,
    FEATURE_SCHEMA_VERSION_V2,
)
from scripts.multi_seed_evaluation import run_multi_seed


def _cleanup_prefix(prefix: str) -> None:
    with SessionLocal() as s:
        s.query(AlertRecord).filter(AlertRecord.alert_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.query(Transaction).filter(Transaction.txn_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.query(Account).filter(Account.account_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.query(Customer).filter(Customer.customer_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.commit()


# ═════════════════════════════════════════════════════════════════════════════
# P0-01: Future Transaction Leakage in 3-Hop Graph Enrichment
# ═════════════════════════════════════════════════════════════════════════════

def test_p0_01_three_hop_cutoff_when_window_end_is_none_and_when_provided() -> None:
    prefix = f"P01_{uuid4().hex[:6]}_"
    t0 = datetime(2026, 5, 10, 12, 0, tzinfo=timezone.utc)
    c1, c2, c3 = f"{prefix}C1", f"{prefix}C2", f"{prefix}C3"
    a1, a2, a3, a4 = f"{prefix}A1", f"{prefix}A2", f"{prefix}A3", f"{prefix}A4"
    try:
        with SessionLocal() as s:
            s.add_all([
                Customer(customer_id=c1, full_name="P01 One", name="P01 One", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Customer(customer_id=c2, full_name="P01 Two", name="P01 Two", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Customer(customer_id=c3, full_name="P01 Three", name="P01 Three", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Account(account_id=a1, customer_id=c1, account_type="CURRENT", opened_date=t0 - timedelta(days=90), current_balance=500000.0, is_demo=False),
                Account(account_id=a2, customer_id=c2, account_type="CURRENT", opened_date=t0 - timedelta(days=90), current_balance=500000.0, is_demo=False),
                Account(account_id=a3, customer_id=c3, account_type="CURRENT", opened_date=t0 - timedelta(days=90), current_balance=500000.0, is_demo=False),
                Account(account_id=a4, customer_id=c3, account_type="CURRENT", opened_date=t0 - timedelta(days=90), current_balance=500000.0, is_demo=False),
                # Customer C1 latest txn is at t0 (anchor for reference_end when window_end is None)
                Transaction(txn_id=f"{prefix}BEFORE", account_id=a1, from_account_id=a1, to_account_id=a2, amount=100000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a2, timestamp=t0 - timedelta(hours=2), is_demo=False),
                Transaction(txn_id=f"{prefix}AT_END", account_id=a1, from_account_id=a1, to_account_id=a2, amount=50000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a2, timestamp=t0, is_demo=False),
                # Third-party 3-hop txn BEFORE/AT t0 (included) vs AFTER t0 (must be excluded!)
                Transaction(txn_id=f"{prefix}HOP_AT", account_id=a2, from_account_id=a2, to_account_id=a3, amount=45000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a3, timestamp=t0, is_demo=False),
                Transaction(txn_id=f"{prefix}HOP_FUTURE", account_id=a2, from_account_id=a2, to_account_id=a4, amount=900000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a4, timestamp=t0 + timedelta(days=10), is_demo=False),
            ])
            s.commit()

        # 1-4: window_end=None -> reference_end == t0; BEFORE and AT_END/HOP_AT included, HOP_FUTURE excluded
        ctx_none_1 = build_investigation_context(c1, lookback_days=365, window_end=None)
        ctx_none_2 = build_investigation_context(c1, lookback_days=365, window_end=None)
        net_none = {t["txn_id"] for t in ctx_none_1["network_transactions"]}
        assert f"{prefix}BEFORE" in net_none
        assert f"{prefix}AT_END" in net_none
        assert f"{prefix}HOP_AT" in net_none
        assert f"{prefix}HOP_FUTURE" not in net_none
        # 6: deterministic across repeated runs
        assert [t["txn_id"] for t in ctx_none_1["network_transactions"]] == [t["txn_id"] for t in ctx_none_2["network_transactions"]]
        assert ctx_none_1["reference_end"] == ctx_none_2["reference_end"]

        # 5: window_end=t0 also excludes HOP_FUTURE
        ctx_win = build_investigation_context(c1, lookback_days=365, window_end=t0)
        net_win = {t["txn_id"] for t in ctx_win["network_transactions"]}
        assert f"{prefix}HOP_AT" in net_win
        assert f"{prefix}HOP_FUTURE" not in net_win
    finally:
        _cleanup_prefix(prefix)


def test_p0_01_alert_timestamp_anchors_live_downstream_hops_and_excludes_post_alert() -> None:
    prefix = f"P01A_{uuid4().hex[:6]}_"
    t_alert = datetime(2026, 6, 15, 18, 0, tzinfo=timezone.utc)
    c1, c2, c3 = f"{prefix}C1", f"{prefix}C2", f"{prefix}C3"
    a1, a2, a3 = f"{prefix}A1", f"{prefix}A2", f"{prefix}A3"
    alt_id = f"{prefix}ALT"
    try:
        with SessionLocal() as s:
            s.add_all([
                Customer(customer_id=c1, full_name="Layer1", name="Layer1", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Customer(customer_id=c2, full_name="Layer2", name="Layer2", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Customer(customer_id=c3, full_name="Layer3", name="Layer3", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
            ])
            s.flush()
            s.add_all([
                Account(account_id=a1, customer_id=c1, account_type="CURRENT", opened_date=t_alert - timedelta(days=60), current_balance=500000.0, is_demo=False),
                Account(account_id=a2, customer_id=c2, account_type="CURRENT", opened_date=t_alert - timedelta(days=60), current_balance=500000.0, is_demo=False),
                Account(account_id=a3, customer_id=c3, account_type="CURRENT", opened_date=t_alert - timedelta(days=60), current_balance=500000.0, is_demo=False),
                AlertRecord(alert_id=alt_id, customer_id=c1, account_id=a1, alert_timestamp=t_alert, is_demo=False),
            ])
            s.flush()
            s.add_all([
                Transaction(txn_id=f"{prefix}H1", account_id=a1, from_account_id=a1, to_account_id=a2, amount=500000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a2, timestamp=t_alert - timedelta(hours=12), is_demo=False),
                Transaction(txn_id=f"{prefix}H2_LIVE", account_id=a2, from_account_id=a2, to_account_id=a3, amount=490000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a3, timestamp=t_alert - timedelta(hours=6), is_demo=False),
                Transaction(txn_id=f"{prefix}H3_POST", account_id=a2, from_account_id=a2, to_account_id=a3, amount=480000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a3, timestamp=t_alert + timedelta(hours=2), is_demo=False),
            ])
            s.commit()

        ctx = build_investigation_context(c1, alert_id=alt_id, lookback_days=365)
        net_ids = {t["txn_id"] for t in ctx["network_transactions"]}
        assert f"{prefix}H1" in net_ids
        assert f"{prefix}H2_LIVE" in net_ids
        assert f"{prefix}H3_POST" not in net_ids
    finally:
        _cleanup_prefix(prefix)


# ═════════════════════════════════════════════════════════════════════════════
# P0-02: V1 / V2 Feature Attribution Alignment
# ═════════════════════════════════════════════════════════════════════════════

def test_p0_02_attribution_v1_v2_alignment_and_mismatch_safety() -> None:
    # 1. V1 mapping at index 4 ("rolling_amount_24h")
    v1_vec = np.zeros(len(FEATURE_NAMES), dtype=np.float64)
    v1_med = np.zeros(len(FEATURE_NAMES), dtype=np.float64)
    v1_mad = np.ones(len(FEATURE_NAMES), dtype=np.float64)
    v1_vec[4] = 500000.0
    attr_v1 = compute_feature_attributions(v1_vec, v1_med, v1_mad, top_k=1, feature_names=FEATURE_NAMES)
    assert attr_v1[0]["feature"] == "rolling_amount_24h"

    # 2 & 6. V2 mapping at index 4 ("velocity_ratio_24h_to_30d") and index 20 ("burst_concentration_ratio")
    v2_vec = np.zeros(len(FEATURE_NAMES_V2), dtype=np.float64)
    v2_med = np.zeros(len(FEATURE_NAMES_V2), dtype=np.float64)
    v2_mad = np.ones(len(FEATURE_NAMES_V2), dtype=np.float64)
    v2_vec[20] = 99.0
    v2_vec[4] = 50.0
    attr_v2 = compute_feature_attributions(v2_vec, v2_med, v2_mad, top_k=2, feature_names=FEATURE_NAMES_V2)
    returned_names = [d["feature"] for d in attr_v2]
    assert returned_names == ["burst_concentration_ratio", "velocity_ratio_24h_to_30d"]
    v1_only_names = set(FEATURE_NAMES) - set(FEATURE_NAMES_V2)
    assert not (set(returned_names) & v1_only_names)

    # 5. Length mismatch handled safely without IndexError or mislabeling
    assert compute_feature_attributions(v1_vec, v2_med, v2_mad, feature_names=FEATURE_NAMES_V2) == []

    # 3 & 4. Empty peer drivers trigger v2 fallback; non-empty peer drivers preserved
    det = IsolationForestDetector()
    det.load_model(DEFAULT_ARTIFACT_PATH)
    orig_peer_scorer = det.peer_scorer
    base = datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)
    hist = [
        {"txn_id": f"P02_H{i}", "account_id": "ACC_P02", "amount": 1000.0, "currency": "INR", "txn_type": "debit", "channel": "UPI", "country": "IN", "counterparty": "CAFE", "timestamp": (base + timedelta(days=i)).isoformat(), "status": "SETTLED"}
        for i in range(15)
    ]
    burst = [
        {"txn_id": f"P02_B{j}", "account_id": "ACC_P02", "amount": 950000.0, "currency": "INR", "txn_type": "debit", "channel": "CASH_DEPOSIT", "country": "AE", "counterparty": f"NEW_{j}", "timestamp": (base + timedelta(days=20, hours=j)).isoformat(), "status": "SETTLED"}
        for j in range(4)
    ]

    # Non-empty peer drivers
    res_with_peer = det.analyze_transactions(hist + burst, has_historical_baseline=True, alert_window_txn_ids={t["txn_id"] for t in burst})
    assert len(res_with_peer.findings) > 0
    for f in res_with_peer.findings:
        names = {d["feature"] for d in f.computed_features["top_contributing_features"]}
        assert names.issubset(set(FEATURE_NAMES_V2))

    # Empty peer drivers fallback -> still strictly uses FEATURE_NAMES_V2 (never v1 names!)
    det.peer_scorer = None
    res_fallback = det.analyze_transactions(hist + burst, has_historical_baseline=True, alert_window_txn_ids={t["txn_id"] for t in burst})
    det.peer_scorer = orig_peer_scorer
    for f in res_fallback.findings:
        names = {d["feature"] for d in f.computed_features["top_contributing_features"]}
        assert names.issubset(set(FEATURE_NAMES_V2))
        assert not (names & v1_only_names)


# ═════════════════════════════════════════════════════════════════════════════
# P0-03: Isolation Forest Maturity Gate (No Alert-Window Bypass)
# ═════════════════════════════════════════════════════════════════════════════

def test_p0_03_maturity_gate_cannot_be_bypassed_by_alert_window_txn_ids() -> None:
    det = IsolationForestDetector()
    base = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    # 1 & 2. 5 total txns (idx 0..4 -> max 4 prior txns) WITH alert_window_txn_ids and has_historical_baseline=None
    five_txns = [
        {"txn_id": f"IMM_{i}", "account_id": "ACC_IMM", "amount": 900000.0, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "country": "AE", "counterparty": f"CP_{i}", "timestamp": (base + timedelta(days=i)).isoformat(), "status": "SETTLED"}
        for i in range(5)
    ]
    res_bypass = det.analyze_transactions(
        five_txns,
        has_historical_baseline=None,
        alert_window_txn_ids={"IMM_4"},
    )
    assert res_bypass.status == DetectorStatus.PARTIAL
    assert (res_bypass.normalized_score or 0.0) <= 0.30
    assert res_bypass.findings == []

    # 4 & 5. 2 prior txns + 4 alert-window txns = 6 total; prior history before alert window is only 2 (< 5)
    two_prior_four_alert = [
        {"txn_id": f"PR_{i}", "account_id": "ACC_M2", "amount": 5000.0, "currency": "INR", "txn_type": "debit", "channel": "UPI", "country": "IN", "counterparty": "SHOP", "timestamp": (base + timedelta(days=i)).isoformat(), "status": "SETTLED"}
        for i in range(2)
    ] + [
        {"txn_id": f"AW_{j}", "account_id": "ACC_M2", "amount": 850000.0, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "country": "AE", "counterparty": f"X_{j}", "timestamp": (base + timedelta(days=10, hours=j)).isoformat(), "status": "SETTLED"}
        for j in range(4)
    ]
    res_multi_aw = det.analyze_transactions(
        two_prior_four_alert,
        has_historical_baseline=None,
        alert_window_txn_ids={f"AW_{j}" for j in range(4)},
    )
    assert res_multi_aw.status == DetectorStatus.PARTIAL
    assert (res_multi_aw.normalized_score or 0.0) <= 0.30
    assert res_multi_aw.findings == []

    # 3. 10 prior valid txns + 1 target -> mature scoring permitted
    mature_txns = [
        {"txn_id": f"MAT_{i}", "account_id": "ACC_MAT", "amount": 2000.0, "currency": "INR", "txn_type": "debit", "channel": "UPI", "country": "IN", "counterparty": "GROCER", "timestamp": (base + timedelta(days=i * 3)).isoformat(), "status": "SETTLED"}
        for i in range(10)
    ] + [
        {"txn_id": "MAT_TARGET", "account_id": "ACC_MAT", "amount": 2500.0, "currency": "INR", "txn_type": "debit", "channel": "UPI", "country": "IN", "counterparty": "GROCER", "timestamp": (base + timedelta(days=35)).isoformat(), "status": "SETTLED"}
    ]
    res_mature = det.analyze_transactions(mature_txns, has_historical_baseline=True, alert_window_txn_ids={"MAT_TARGET"})
    assert res_mature.status == DetectorStatus.COMPLETE

    # 7. Explicit has_historical_baseline=False keeps cold-start scoring
    res_explicit_cs = det.analyze_transactions(mature_txns, has_historical_baseline=False, alert_window_txn_ids={"MAT_TARGET"})
    assert res_explicit_cs.status == DetectorStatus.PARTIAL
    assert (res_explicit_cs.normalized_score or 0.0) <= 0.30


# ═════════════════════════════════════════════════════════════════════════════
# P0-04: Evaluation Schema Alignment (V2 2026.4 vs Legacy V1 2026.3)
# ═════════════════════════════════════════════════════════════════════════════

def test_p0_04_evaluator_v2_schema_validation_and_multi_seed() -> None:
    # 1 & 2. Default perform_leakage_check uses v2 (2026.4, 21 features)
    sample_txn = [{"txn_id": "T1", "account_id": "A1", "amount": 1000.0, "currency": "INR", "txn_type": "debit", "timestamp": "2026-06-01T10:00:00+00:00"}]
    leak_v2 = perform_leakage_check(sample_txn, [{"txn_id": "T1", "is_suspicious": False, "typology": "BENIGN"}])
    assert leak_v2["passed"] is True
    assert leak_v2["schema_version"] == FEATURE_SCHEMA_VERSION_V2

    # 7. Legacy v1 leakage check remains explicitly supported
    leak_v1 = perform_leakage_check(sample_txn, [{"txn_id": "T1", "is_suspicious": False, "typology": "BENIGN"}], schema_version=FEATURE_SCHEMA_VERSION)
    assert leak_v1["passed"] is True
    assert leak_v1["schema_version"] == FEATURE_SCHEMA_VERSION

    # 3. Prevent v1 feature schema from silently entering v2 evaluation (and vice versa)
    det_v2 = IsolationForestDetector(model_path=DEFAULT_ARTIFACT_PATH).load_model(DEFAULT_ARTIFACT_PATH)
    validate_evaluator_model_schema(det_v2, FEATURE_SCHEMA_VERSION_V2)
    with pytest.raises(ValueError, match="schema mismatch"):
        validate_evaluator_model_schema(det_v2, FEATURE_SCHEMA_VERSION)

    det_v1 = IsolationForestDetector(model_path=V1_LEGACY_ARTIFACT_PATH).load_model(V1_LEGACY_ARTIFACT_PATH)
    validate_evaluator_model_schema(det_v1, FEATURE_SCHEMA_VERSION)
    with pytest.raises(ValueError, match="schema mismatch"):
        validate_evaluator_model_schema(det_v1, FEATURE_SCHEMA_VERSION_V2)

    # 4, 5 & 6. Primary cohort_v2 benchmark & multi_seed use 2026.4 + cohort_v2
    v2_res = run_cohort_v2_benchmark(seed=202612, split="TEST", detector=det_v2)
    assert v2_res["schema_version"] == FEATURE_SCHEMA_VERSION_V2
    assert v2_res["feature_count"] == len(FEATURE_NAMES_V2) == 21
    assert v2_res["customers_evaluated"] == 162

    ms_v2 = run_multi_seed(seeds=[202612], mode="v2")
    assert ms_v2["mode"] == "v2"
    assert ms_v2["feature_schema_version"] == FEATURE_SCHEMA_VERSION_V2
    assert ms_v2["dataset_generator"] == "data_generator.cohort_v2"
