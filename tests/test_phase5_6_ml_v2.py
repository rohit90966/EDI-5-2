from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile

import pytest

from detection.contracts import DetectorStatus, Severity
from ml.anomaly_detector import (
    DEFAULT_ARTIFACT_PATH,
    V1_LEGACY_ARTIFACT_PATH,
    IsolationForestDetector,
)
from ml.features import (
    FEATURE_NAMES_V2,
    FEATURE_SCHEMA_VERSION_V2,
    build_validated_feature_matrix,
    compute_transaction_feature_dict,
)


def test_segmented_isoforest_v2_no_micro_upi_false_outliers() -> None:
    """Regression test for AUD-ML-001: benign high-frequency micro-UPI must yield 0 false outliers."""
    det = IsolationForestDetector()
    base = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {
            "txn_id": f"UPI_{i}",
            "account_id": "ACC_UPI",
            "amount": 250.0 + (i % 5) * 40.0,
            "currency": "INR",
            "txn_type": "debit",
            "channel": "UPI",
            "country": "IN",
            "counterparty": f"KIRANA_{i % 6}",
            "timestamp": (base + timedelta(days=i)).isoformat(),
            "status": "SETTLED",
        }
        for i in range(40)
    ]
    res = det.analyze_transactions(
        txns,
        has_historical_baseline=True,
        customer_context={"occupation": "Kirana Shopkeeper", "customer_type": "INDIVIDUAL"},
    )
    assert det.artifact_loaded is True
    assert det.schema_version == FEATURE_SCHEMA_VERSION_V2
    assert len(res.findings) == 0


def test_ml_features_fx_normalization_and_schema() -> None:
    """Regression test for AUD-ML-002: 150k JPY and 84k INR must produce identical ML features & score."""
    assert len(FEATURE_NAMES_V2) == 21
    base = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    hist = [
        {
            "txn_id": f"HIST_{i}",
            "account_id": "ACC_FX",
            "amount": 80000.0 + i * 500.0,
            "currency": "INR",
            "txn_type": "debit",
            "channel": "WIRE",
            "country": "JP",
            "counterparty": "VENDOR_JP",
            "timestamp": (base + timedelta(days=i * 3)).isoformat(),
            "status": "SETTLED",
        }
        for i in range(10)
    ]
    jpy = {"txn_id": "J1", "account_id": "ACC_FX", "amount": 150000.0, "currency": "JPY", "txn_type": "debit", "channel": "WIRE", "country": "JP", "counterparty": "VENDOR_JP", "timestamp": (base + timedelta(days=35)).isoformat(), "status": "SETTLED"}
    inr = {"txn_id": "I1", "account_id": "ACC_FX", "amount": 84000.0, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "country": "JP", "counterparty": "VENDOR_JP", "timestamp": (base + timedelta(days=35)).isoformat(), "status": "SETTLED"}

    det = IsolationForestDetector()
    r_j = det.analyze_transactions(hist + [jpy], has_historical_baseline=True, alert_window_txn_ids={"J1"})
    r_i = det.analyze_transactions(hist + [inr], has_historical_baseline=True, alert_window_txn_ids={"I1"})
    assert abs((r_j.normalized_score or 0.0) - (r_i.normalized_score or 0.0)) < 1e-6


def test_single_rent_zscore_not_forced_critical() -> None:
    """Regression test for AUD-ML-003: deterministic z_score >= 10 must NEVER force CRITICAL severity."""
    base = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    coffees = [
        {"txn_id": f"CF_{i}", "account_id": "ACC_R", "amount": 1500.0, "currency": "INR", "txn_type": "debit", "channel": "UPI", "country": "IN", "counterparty": "CAFE", "timestamp": (base + timedelta(days=i)).isoformat(), "status": "SETTLED"}
        for i in range(20)
    ]
    rent = {"txn_id": "RENT_55K", "account_id": "ACC_R", "amount": 55000.0, "currency": "INR", "txn_type": "debit", "channel": "IMPS", "country": "IN", "counterparty": "LANDLORD", "timestamp": (base + timedelta(days=21)).isoformat(), "status": "SETTLED"}

    res = IsolationForestDetector().analyze_transactions(
        coffees + [rent],
        has_historical_baseline=True,
        alert_window_txn_ids={"RENT_55K"},
    )
    assert all(f.severity != Severity.CRITICAL for f in res.findings)


def test_alert_window_scoring_and_artifact_integrity() -> None:
    """Regression test for AUD-ML-004: old historical spike does not taint current window + SHA-256 verification."""
    base = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    old_burst = [
        {"txn_id": f"OLD_BURST_{i}", "account_id": "ACC_W", "amount": 49500.0, "currency": "INR", "txn_type": "credit", "channel": "CASH_DEPOSIT", "country": "AE", "counterparty": f"SM_{i}", "timestamp": (base + timedelta(hours=i * 2)).isoformat(), "status": "SETTLED"}
        for i in range(8)
    ]
    normal_now = [
        {"txn_id": f"NOW_{i}", "account_id": "ACC_W", "amount": 1200.0, "currency": "INR", "txn_type": "debit", "channel": "UPI", "country": "IN", "counterparty": "GROCER", "timestamp": (base + timedelta(days=120 + i)).isoformat(), "status": "SETTLED"}
        for i in range(6)
    ]
    res = IsolationForestDetector().analyze_transactions(
        old_burst + normal_now,
        has_historical_baseline=True,
        alert_window_txn_ids={t["txn_id"] for t in normal_now},
    )
    assert all(t_id.startswith("NOW_") for f in res.findings for t_id in f.evidence_txns)

    # SHA-256 tamper protection on load
    assert V1_LEGACY_ARTIFACT_PATH.exists()  # Verify v1 legacy artifact remained untouched
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        art = tmp / "model.pkl"
        meta = tmp / "model_meta.json"
        art.write_bytes(DEFAULT_ARTIFACT_PATH.read_bytes())
        meta.write_text(json.dumps({"file_sha256": "0" * 64}), encoding="utf-8")
        with pytest.raises(ValueError, match="SHA-256"):
            IsolationForestDetector().load_model(art)


def test_ownership_aware_ml_inflow_outflow() -> None:
    """Regression test for AUD-ML-005: sender-logged debit transfer into ACC_REC counts as inflow."""
    base = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    hist = [
        {
            "txn_id": f"H_{i}",
            "account_id": "ACC_SENDER",
            "from_account_id": "ACC_SENDER",
            "to_account_id": "ACC_REC",
            "amount": 25000.0,
            "currency": "INR",
            "txn_type": "debit",
            "timestamp": (base + timedelta(days=i)).isoformat(),
            "status": "SETTLED",
        }
        for i in range(5)
    ]
    target = {
        "txn_id": "T_CUR",
        "account_id": "ACC_REC",
        "from_account_id": "ACC_REC",
        "to_account_id": "EXT_DEST",
        "amount": 10000.0,
        "currency": "INR",
        "txn_type": "debit",
        "timestamp": (base + timedelta(days=10)).isoformat(),
        "status": "SETTLED",
    }
    feats = compute_transaction_feature_dict(target, hist, owned_account_ids={"ACC_REC"})
    assert feats["inflow_outflow_ratio"] >= 1.5  # Recognized all 5 prior txns as inflows into ACC_REC!


def test_cold_start_ml_gating() -> None:
    """Regression test for AUD-ML-006: cold-start returns PARTIAL capped <= 0.30 with zero extreme outlier."""
    base = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [{"txn_id": f"CS_{i}", "account_id": "ACC_CS", "amount": 4000.0, "currency": "INR", "txn_type": "debit", "channel": "UPI", "timestamp": (base + timedelta(days=i)).isoformat(), "status": "SETTLED"} for i in range(3)]
    res = IsolationForestDetector().analyze_transactions(txns, has_historical_baseline=False)
    assert res.status == DetectorStatus.PARTIAL
    assert (res.normalized_score or 0.0) <= 0.30
    assert res.findings == []
