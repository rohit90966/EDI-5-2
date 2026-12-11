"""
Trains and persists the managed Isolation Forest baseline model artifact
(`ml/artifacts/isoforest_v1.pkl`) using the exact `FEATURE_NAMES` pipeline
from `ml/features.py` across diverse normal retail, SME, and corporate cohorts.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.anomaly_detector import CONTAMINATION_ASSUMPTION, MODEL_VERSION, RANDOM_SEED, IsolationForestDetector
from ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, build_validated_feature_matrix

ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts"
DEFAULT_ARTIFACT_PATH = ARTIFACT_DIR / "isoforest_v1.pkl"
DEFAULT_META_PATH = ARTIFACT_DIR / "isoforest_v1_meta.json"


def generate_calibrated_training_transactions(seed: int = RANDOM_SEED) -> list[dict]:
    """
    Generates realistic normal banking transactions across salaried retail,
    legitimate small-business vendor payouts, and routine international B2B remittances.
    """
    rng = np.random.default_rng(seed)
    base = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    txns: list[dict] = []

    # 1. Salaried retail customer baseline (120 days)
    for d in range(0, 120, 3):
        ts = base + timedelta(days=d, hours=int(rng.integers(0, 10)))
        is_sal = (d % 30 == 0)
        amt = float(rng.uniform(75000, 110000)) if is_sal else float(rng.uniform(400, 18000))
        txns.append({
            "txn_id": f"TRAIN_SAL_{d}",
            "amount": round(amt, 2),
            "txn_type": "credit" if is_sal else "debit",
            "counterparty": "TECH_CORP_PAYROLL" if is_sal else f"MERCH_{d % 8}",
            "country": "IN",
            "timestamp": ts.isoformat(),
            "status": "SETTLED",
        })

    # 2. Legitimate SME / business vendor payments
    for d in range(0, 120, 4):
        ts = base + timedelta(days=d, hours=int(rng.integers(1, 9)))
        amt = float(rng.uniform(12000, 95000))
        txns.append({
            "txn_id": f"TRAIN_SME_{d}",
            "amount": round(amt, 2),
            "txn_type": "debit" if d % 3 != 0 else "credit",
            "counterparty": f"SUPPLIER_{d % 6}",
            "country": "IN",
            "timestamp": ts.isoformat(),
            "status": "SETTLED",
        })

    # 3. Routine low-risk international remittances (US, GB, SG)
    for i in range(18):
        ts = base + timedelta(days=i * 6, hours=int(rng.integers(2, 8)))
        amt = float(rng.uniform(15000, 180000))
        txns.append({
            "txn_id": f"TRAIN_INTL_{i}",
            "amount": round(amt, 2),
            "txn_type": "debit",
            "counterparty": f"GLOBAL_VENDOR_{i % 4}",
            "country": ["US", "GB", "SG"][i % 3],
            "timestamp": ts.isoformat(),
            "status": "SETTLED",
        })

    return txns


def train_and_save_artifact(
    artifact_path: Path = DEFAULT_ARTIFACT_PATH,
    meta_path: Path = DEFAULT_META_PATH,
) -> dict:
    txns = generate_calibrated_training_transactions()
    X, _, _, val_meta = build_validated_feature_matrix(txns)
    detector = IsolationForestDetector(
        n_estimators=150,
        contamination=CONTAMINATION_ASSUMPTION,
        random_state=RANDOM_SEED,
        use_managed_artifact=False,
    )
    detector.fit(X)
    model_hash = detector.save_model(str(artifact_path))

    meta = {
        "model_version": MODEL_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": FEATURE_NAMES,
        "n_samples": int(len(X)),
        "n_estimators": 150,
        "contamination": CONTAMINATION_ASSUMPTION,
        "random_state": RANDOM_SEED,
        "model_hash": model_hash,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "validation_meta": val_meta,
    }
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


if __name__ == "__main__":
    result = train_and_save_artifact()
    print(json.dumps(result, indent=2))
