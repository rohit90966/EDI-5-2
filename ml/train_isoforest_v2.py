"""
Trains segmented Isolation Forest v2 + PeerRobustScorer (`ml/artifacts/isoforest_v2.pkl`)
strictly on customer-isolated clean TRAIN windows without touching `isoforest_v1.pkl`.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import pickle
import sys
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_generator.cohort_v2 import generate_cohort_v2_dataset, write_dataset_manifest
from ml.features import FEATURE_NAMES_V2, FEATURE_SCHEMA_VERSION_V2
from ml.peer_scorer import ALL_COHORTS, PeerRobustScorer

MODEL_VERSION_V2 = "isoforest-v2.0-segmented"
CONTAMINATION_V2 = 0.015
RANDOM_SEED_V2 = 202612

ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts"
V2_ARTIFACT_PATH = ARTIFACT_DIR / "isoforest_v2.pkl"
V2_META_PATH = ARTIFACT_DIR / "isoforest_v2_meta.json"
V2_CANDIDATE_ARTIFACT_PATH = ARTIFACT_DIR / "isoforest_v2_candidate.pkl"
V2_CANDIDATE_META_PATH = ARTIFACT_DIR / "isoforest_v2_candidate_meta.json"
MANIFEST_PATH = ROOT_DIR / "evaluation" / "dataset_v2_manifest.json"


def calibrate_ecdf_score(raw_score: float, sorted_benign_raw: np.ndarray) -> float:
    """
    Converts sklearn decision_function raw score (lower = more anomalous) into a
    monotonically calibrated anomaly percentile/probability score in [0.0, 1.0].
    Benign median ~ 0.25, benign p95 ~ 0.60, tail beyond benign min -> 0.85..0.99.
    """
    if len(sorted_benign_raw) < 10:
        val = -float(raw_score) * 8.0
        return round(1.0 / (1.0 + np.exp(-val)), 4)

    idx = int(np.searchsorted(sorted_benign_raw, raw_score, side="right"))
    lower_tail_frac = idx / float(len(sorted_benign_raw))
    p005 = float(sorted_benign_raw[max(int(0.005 * len(sorted_benign_raw)), 0)])
    p02 = float(sorted_benign_raw[max(int(0.02 * len(sorted_benign_raw)), 0)])
    p10 = float(sorted_benign_raw[max(int(0.10 * len(sorted_benign_raw)), 0)])
    if raw_score >= p10:
        # Normal core region [0.04, 0.25]
        return round(float(max(0.04, 0.25 * (1.0 - lower_tail_frac))), 4)
    if raw_score >= p02:
        # Mild tail (p02..p10) [0.26, 0.45]
        span = max(p10 - p02, 1e-4)
        frac = (p10 - raw_score) / span
        return round(float(0.26 + 0.19 * frac), 4)
    if raw_score >= p005:
        # Rare benign tail (p005..p02) [0.46, 0.64]
        span = max(p02 - p005, 1e-4)
        frac = (p02 - raw_score) / span
        return round(float(0.46 + 0.18 * frac), 4)
    # Extreme anomaly beyond benign 0.5th percentile -> 0.68..0.98
    excess = (p005 - raw_score) / max(abs(p005), 0.05)
    return round(float(min(0.98, 0.68 + 0.30 * (1.0 - np.exp(-excess * 1.8)))), 4)


def train_and_save_v2_candidate(
    artifact_path: Path = V2_CANDIDATE_ARTIFACT_PATH,
    meta_path: Path = V2_CANDIDATE_META_PATH,
    manifest_path: Path = MANIFEST_PATH,
    seed: int = RANDOM_SEED_V2,
) -> dict[str, Any]:
    dataset = generate_cohort_v2_dataset(seed=seed)
    manifest = write_dataset_manifest(dataset, manifest_path)

    # 1. Fit ONLY on clean benign TRAIN customers (strict zero test/val/suspicious leakage)
    train_by_cohort: dict[str, list[np.ndarray]] = defaultdict(list)
    for item in dataset["splits"]["TRAIN"]:
        if item["is_suspicious"]:
            continue
        # Use mature non-initial transactions (idx >= 5) OR full array for cold-start representation
        train_by_cohort[item["cohort"]].append(item["X"])

    cohort_arrays: dict[str, np.ndarray] = {
        c: np.vstack(mats) for c, mats in train_by_cohort.items() if mats
    }
    X_all_train = np.vstack(list(cohort_arrays.values()))

    segment_models: dict[str, IsolationForest] = {}
    for cohort_name in list(ALL_COHORTS) + ["GLOBAL"]:
        X_fit = X_all_train if cohort_name == "GLOBAL" else cohort_arrays.get(cohort_name, X_all_train)
        if len(X_fit) < 30:
            X_fit = X_all_train
        clf = IsolationForest(
            n_estimators=200,
            max_samples=min(512, len(X_fit)),
            contamination=CONTAMINATION_V2,
            random_state=seed,
            n_jobs=1,
        )
        clf.fit(X_fit)
        segment_models[cohort_name] = clf

    # 2. Fit PeerRobustScorer on clean TRAIN cohorts
    peer_scorer = PeerRobustScorer(feature_names=FEATURE_NAMES_V2).fit(cohort_arrays)

    # 3. Calibrate per-segment ECDF quantiles strictly using clean VAL benign split
    val_scores_by_cohort: dict[str, list[float]] = defaultdict(list)
    for item in dataset["splits"]["VAL"]:
        if item["is_suspicious"]:
            continue
        c_name = item["cohort"]
        clf = segment_models.get(c_name) or segment_models["GLOBAL"]
        raw = clf.decision_function(item["X"])
        val_scores_by_cohort[c_name].extend(float(v) for v in raw)
        val_scores_by_cohort["GLOBAL"].extend(float(v) for v in raw)

    calibration_raw: dict[str, np.ndarray] = {
        k: np.sort(np.array(vals, dtype=np.float64))
        for k, vals in val_scores_by_cohort.items()
        if vals
    }

    payload = {
        "model_version": MODEL_VERSION_V2,
        "feature_schema_version": FEATURE_SCHEMA_VERSION_V2,
        "feature_names": list(FEATURE_NAMES_V2),
        "contamination": CONTAMINATION_V2,
        "random_state": seed,
        "segment_models": segment_models,
        "calibration_raw": calibration_raw,
        "peer_scorer": peer_scorer.to_dict(),
        "train_cohort_counts": {k: int(len(v)) for k, v in cohort_arrays.items()},
    }

    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    with artifact_path.open("wb") as handle:
        pickle.dump(payload, handle)

    file_sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    meta = {
        "model_version": MODEL_VERSION_V2,
        "feature_schema_version": FEATURE_SCHEMA_VERSION_V2,
        "feature_names": list(FEATURE_NAMES_V2),
        "feature_count": len(FEATURE_NAMES_V2),
        "file_sha256": file_sha256,
        "contamination": CONTAMINATION_V2,
        "random_state": seed,
        "total_train_benign_windows": int(len(X_all_train)),
        "train_cohort_counts": {k: int(len(v)) for k, v in cohort_arrays.items()},
        "dataset_manifest": manifest,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


if __name__ == "__main__":
    info = train_and_save_v2_candidate()
    print(json.dumps(info, indent=2))
