from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.app import app
from detection.contracts import DetectorStatus
from ml.anomaly_detector import IsolationForestDetector
from ml.features import FEATURE_SCHEMA_VERSION, FEATURE_SCHEMA_VERSION_V2, build_validated_feature_matrix
from rag_pipeline.pipeline_service import SarRagService


def _mk_txn(tid: str, ts: datetime, amt: float = 2500.0, country: str = "IN", cp: str = "SHOP") -> dict:
    return {
        "txn_id": tid,
        "account_id": "ACC_EDGE",
        "amount": amt,
        "currency": "INR",
        "txn_type": "debit",
        "channel": "UPI",
        "country": country,
        "counterparty": cp,
        "timestamp": ts.isoformat(),
        "status": "SETTLED",
    }


# ═════════════════════════════════════════════════════════════════════════════
# FIX 1: Strictly Prior Transaction Maturity (Tied Timestamps & Duplicates)
# ═════════════════════════════════════════════════════════════════════════════

def test_fix1_six_distinct_vs_six_tied_timestamps() -> None:
    det = IsolationForestDetector()
    t0 = datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)

    # 1. Six transactions with distinct timestamps -> row 5 has 5 strictly prior -> mature
    distinct_txns = [_mk_txn(f"D_{i}", t0 + timedelta(days=i)) for i in range(6)]
    res_distinct = det.analyze_transactions(distinct_txns, has_historical_baseline=None)
    assert res_distinct.status == DetectorStatus.COMPLETE

    # 2. Six transactions sharing exact same timestamp -> 0 strictly prior for every row -> PARTIAL
    tied_txns = [_mk_txn(f"T_{i}", t0, amt=850000.0, country="AE", cp=f"CP_{i}") for i in range(6)]
    res_tied = det.analyze_transactions(tied_txns, has_historical_baseline=None)
    assert res_tied.status == DetectorStatus.PARTIAL
    assert (res_tied.normalized_score or 0.0) <= 0.30
    assert res_tied.findings == []


def test_fix1_five_tied_followed_by_later_and_exact_five_prior() -> None:
    det = IsolationForestDetector()
    t0 = datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)

    # 3 & 7. Five transactions sharing t0 + one later transaction at t1 -> t1 has 5 strictly prior!
    txns = [_mk_txn(f"B_{i}", t0, amt=1500.0) for i in range(5)] + [
        _mk_txn("LATER_1", t0 + timedelta(days=1), amt=1800.0)
    ]
    _, _, _, meta = build_validated_feature_matrix(txns, schema_version=FEATURE_SCHEMA_VERSION_V2)
    assert meta["strictly_prior_counts"] == [0, 0, 0, 0, 0, 5]

    res = det.analyze_transactions(txns, has_historical_baseline=None, alert_window_txn_ids={"LATER_1"})
    assert res.status == DetectorStatus.COMPLETE

    # Alert window targeting one of the 5 tied rows at t0 -> 0 strictly prior -> PARTIAL
    res_tied_aw = det.analyze_transactions(txns, has_historical_baseline=None, alert_window_txn_ids={"B_4"})
    assert res_tied_aw.status == DetectorStatus.PARTIAL
    assert res_tied_aw.findings == []


def test_fix1_duplicates_mixed_ordering_and_unsegmented_path() -> None:
    t0 = datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)

    # 4. Duplicate txn_ids cannot inflate count (5 unique + 3 duplicates -> PARTIAL)
    det = IsolationForestDetector()
    dup_txns = [_mk_txn(f"U_{i}", t0 + timedelta(days=i), amt=800000.0) for i in range(5)] + [
        _mk_txn("U_0", t0, amt=800000.0),
        _mk_txn("U_1", t0 + timedelta(days=1), amt=800000.0),
        _mk_txn("U_2", t0 + timedelta(days=2), amt=800000.0),
    ]
    res_dup = det.analyze_transactions(dup_txns, has_historical_baseline=None)
    assert res_dup.status == DetectorStatus.PARTIAL
    assert res_dup.findings == []

    # 5. Tied timestamps + shuffled ordering -> deterministic strictly_prior_counts
    mixed = (
        [_mk_txn(f"G1_{i}", t0, amt=1200.0) for i in range(3)]
        + [_mk_txn(f"G2_{i}", t0 + timedelta(hours=5), amt=1300.0) for i in range(3)]
        + [_mk_txn("G3_0", t0 + timedelta(days=2), amt=1400.0)]
    )
    shuffled = list(mixed)
    random.Random(99).shuffle(shuffled)
    _, _, ids_1, m1 = build_validated_feature_matrix(mixed, schema_version=FEATURE_SCHEMA_VERSION_V2)
    _, _, ids_2, m2 = build_validated_feature_matrix(shuffled, schema_version=FEATURE_SCHEMA_VERSION_V2)
    assert ids_1 == ids_2
    assert m1["strictly_prior_counts"] == [0, 0, 0, 3, 3, 3, 6]
    assert m2["strictly_prior_counts"] == m1["strictly_prior_counts"]

    # 6. Unsegmented IsolationForest path also enforces strictly_prior_counts >= 5
    unseg = IsolationForestDetector(use_managed_artifact=False)
    X_fit, _, _, _ = build_validated_feature_matrix(
        [_mk_txn(f"FIT_{i}", t0 + timedelta(days=i), amt=1000.0 + i * 100) for i in range(12)],
        schema_version=FEATURE_SCHEMA_VERSION,
    )
    unseg.fit(X_fit)
    tied_unseg = [_mk_txn(f"UT_{i}", t0, amt=950000.0, country="AE") for i in range(6)]
    res_unseg = unseg.analyze_transactions(tied_unseg, has_historical_baseline=None, alert_window_txn_ids={"UT_5"})
    assert res_unseg.status == DetectorStatus.PARTIAL
    assert res_unseg.findings == []


# ═════════════════════════════════════════════════════════════════════════════
# FIX 2: Consistent Evidence-Pack Contract (SAR & Non-SAR Paths)
# ═════════════════════════════════════════════════════════════════════════════

def test_fix2_evidence_pack_direct_empty_and_multiple_indicators() -> None:
    svc = SarRagService()
    base_alert = {
        "alert_id": "EP_TEST_1",
        "customer_id": "CUST_EP_1",
        "customer_name": "Test User",
        "account_type": "SAVINGS",
        "customer_profile": "Engineer",
        "transactions": {"transaction_count": 0, "total_amount": 0.0, "time_window_days": 7},
    }

    # Empty findings -> empty collections, never fabricated
    pack_empty = svc._build_evidence_pack(base_alert, evidence_blocks=[], risk_score=0.05, risk_level="LOW", analysis_run=None)
    assert pack_empty["findings"] == []
    assert pack_empty["suspicion_indicators"] == []
    assert pack_empty["rule_summary"] == []
    json.dumps(pack_empty, default=str)

    # Multiple indicators & analysis_run findings preserved and serializable
    blocks = [
        {"rule_id": "AML-001", "rule_name": "Structuring", "detector_id": "rules_engine", "confidence": 0.85, "observation": "Repeated deposits", "evidence_txns": ["T1"], "graph_path": [], "audit_reason": {"why_flagged": "Threshold pattern", "regulation": "PMLA"}},
        {"rule_id": "FAN_IN", "rule_name": "Fan-In", "detector_id": "graph_detector", "confidence": 0.80, "observation": "Multiple senders", "evidence_txns": ["T1", "T2"], "graph_path": ["A", "B"], "audit_reason": {"why_flagged": "Graph fan-in", "regulation": "FIU"}},
    ]
    run_dict = {
        "run_id": "RUN_EP",
        "snapshot_hash": "abc",
        "composite_score": 0.72,
        "risk_tier": "HIGH",
        "policy_action": "SAR_DRAFT_ELIGIBLE",
        "findings": [
            {"finding_code": "AML-001", "typology": "Structuring", "detector_id": "rules_engine", "severity": "HIGH", "score": 0.85, "reason": "Repeated deposits", "evidence_txns": ["T1"], "graph_path": []},
            {"finding_code": "FAN_IN", "typology": "Fan-In", "detector_id": "graph_detector", "severity": "HIGH", "score": 0.80, "reason": "Multiple senders", "evidence_txns": ["T1", "T2"], "graph_path": ["A", "B"]},
        ],
    }
    pack_multi = svc._build_evidence_pack(base_alert, evidence_blocks=blocks, risk_score=0.72, risk_level="HIGH", analysis_run=run_dict)
    assert len(pack_multi["findings"]) == 2
    assert {f["finding_code"] for f in pack_multi["findings"]} == {"AML-001", "FAN_IN"}
    assert len(pack_multi["suspicion_indicators"]) == 2
    assert len(pack_multi["rule_summary"]) == 2
    json.dumps(pack_multi, default=str)


def test_fix2_sar_and_non_sar_api_investigations_expose_canonical_findings() -> None:
    with TestClient(app) as client:
        tok = client.post("/login", json={"username": "analyst", "password": "password123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # SAR-eligible path (POS_01_STRUCTURING)
        r_sar = client.post("/demo/scenarios/POS_01_STRUCTURING/run", json={"lookback_days": 365}, headers=h)
        assert r_sar.status_code == 200
        ep_sar = r_sar.json()["investigation"]["evidence_pack"]
        assert isinstance(ep_sar["findings"], list) and len(ep_sar["findings"]) > 0
        assert isinstance(ep_sar["suspicion_indicators"], list) and len(ep_sar["suspicion_indicators"]) > 0
        assert isinstance(ep_sar["rule_summary"], list) and len(ep_sar["rule_summary"]) > 0

        # Non-SAR path (NEG_15_NORMAL_SALARY)
        r_neg = client.post("/demo/scenarios/NEG_15_NORMAL_SALARY/run", json={"lookback_days": 365}, headers=h)
        assert r_neg.status_code == 200
        inv_neg = r_neg.json()["investigation"]
        ep_neg = inv_neg["evidence_pack"]
        assert isinstance(ep_neg["findings"], list)
        assert len(ep_neg["findings"]) == len(inv_neg["latest_analysis_run"]["findings"])
        assert len(ep_neg["suspicion_indicators"]) == len(ep_neg["findings"])
        assert len(ep_neg["rule_summary"]) == len(ep_neg["findings"])

        # Zero-findings non-SAR path (NEG_21_STATIC_CYCLE_BAD_CHRONO)
        r_zero = client.post("/demo/scenarios/NEG_21_STATIC_CYCLE_BAD_CHRONO/run", json={"lookback_days": 365}, headers=h)
        assert r_zero.status_code == 200
        ep_zero = r_zero.json()["investigation"]["evidence_pack"]
        assert ep_zero["findings"] == []
        assert ep_zero["suspicion_indicators"] == []
        assert ep_zero["rule_summary"] == []
