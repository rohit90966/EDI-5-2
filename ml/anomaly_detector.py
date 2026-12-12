from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import time
from typing import Any
from uuid import uuid4

import numpy as np
from sklearn.ensemble import IsolationForest

from detection.contracts import (
    DetectionFinding,
    DetectorExecutionResult,
    DetectorStatus,
    Severity,
)
from .customer_behavior_profiler import CustomerBehaviorProfiler
from .features import (
    FEATURE_NAMES,
    FEATURE_NAMES_V2,
    FEATURE_SCHEMA_VERSION,
    FEATURE_SCHEMA_VERSION_V2,
    build_validated_feature_matrix,
)
from .peer_scorer import PeerRobustScorer, resolve_customer_cohort
from .train_isoforest_v2 import calibrate_ecdf_score

MODEL_VERSION = "isoforest-v2.0-segmented"
CONTAMINATION_ASSUMPTION = 0.025
RANDOM_SEED = 42
ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts"
DEFAULT_ARTIFACT_PATH = ARTIFACT_DIR / "isoforest_v2.pkl"
V1_LEGACY_ARTIFACT_PATH = ARTIFACT_DIR / "isoforest_v1.pkl"
V2_CANDIDATE_ARTIFACT_PATH = DEFAULT_ARTIFACT_PATH


def sigmoid_normalize(raw_score: float) -> float:
    """
    Maps raw scikit-learn IsolationForest decision_function (typically in [-0.5, 0.5])
    to a normalized anomaly score in [0.0, 1.0].
    """
    val = -float(raw_score) * 10.0
    return 1.0 / (1.0 + math.exp(-val))


def _build_reference_baseline_cohort(seed: int = RANDOM_SEED, n_samples: int = 60) -> np.ndarray:
    """
    Generates a deterministic reference baseline feature matrix representing normal
    retail/salaried banking behavior. Used when an uncalibrated detector is invoked
    on a small, potentially homogeneous alert window to prevent target self-masking.
    """
    rng = np.random.default_rng(seed)
    rows: list[list[float]] = []
    for i in range(n_samples):
        amt = float(rng.uniform(800.0, 15000.0))
        med = 4500.0
        mad_z = (amt - med) / (1.4826 * 2000.0)
        c24 = float(rng.integers(0, 3))
        a24 = c24 * float(rng.uniform(1000.0, 5000.0))
        c7 = c24 + float(rng.integers(1, 5))
        a7 = a24 + float(rng.uniform(2000.0, 18000.0))
        c30 = c7 + float(rng.integers(4, 15))
        a30 = a7 + float(rng.uniform(15000.0, 65000.0))
        u_cp = float(rng.integers(2, 8))
        new_cp_ratio = float(rng.uniform(0.0, 0.25))
        vel = round(c7 / 7.0, 4)
        hour = float(rng.integers(9, 21))
        h_sin = math.sin(2 * math.pi * hour / 24.0)
        h_cos = math.cos(2 * math.pi * hour / 24.0)
        dow = float(i % 7)
        io_ratio = float(rng.uniform(0.6, 1.4))
        rows.append([
            amt,
            round(amt / med, 4),
            round(mad_z, 4),
            c24,
            round(a24, 2),
            c7,
            round(a7, 2),
            c30,
            round(a30, 2),
            u_cp,
            round(new_cp_ratio, 4),
            vel,
            round(h_sin, 4),
            round(h_cos, 4),
            dow,
            round(io_ratio, 4),
            0.0,
            0.05,
            2.0,
            float(rng.uniform(1.0, 5.0)),
        ])
    return np.array(rows, dtype=np.float64)


def compute_feature_attributions(
    x_vec: np.ndarray,
    ref_medians: np.ndarray,
    ref_mads: np.ndarray,
    top_k: int = 3,
    feature_names: list[str] | tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """
    Computes robust per-feature attribution scores (modified Z-score against reference median/MAD)
    to explain which behavioral dimensions drove the Isolation Forest anomaly flag.
    """
    names = list(feature_names) if feature_names is not None else list(FEATURE_NAMES)
    if len(x_vec) != len(names) or len(ref_medians) != len(names) or len(ref_mads) != len(names):
        return []

    attributions: list[dict[str, Any]] = []
    for idx, feat_name in enumerate(names):
        val = float(x_vec[idx])
        med = float(ref_medians[idx])
        mad = float(ref_mads[idx])
        if not (math.isfinite(val) and math.isfinite(med) and math.isfinite(mad)):
            continue
        denom = 1.4826 * mad if mad > 1e-6 else max(abs(med) * 0.1, 1.0)
        z = abs(val - med) / denom
        attributions.append({
            "feature": feat_name,
            "value": round(val, 4),
            "baseline_median": round(med, 4),
            "robust_zscore": round(z, 2),
        })
    attributions.sort(key=lambda item: item["robust_zscore"], reverse=True)
    return attributions[:top_k]


class IsolationForestDetector:
    def __init__(
        self,
        n_estimators: int = 100,
        contamination: float = CONTAMINATION_ASSUMPTION,
        random_state: int = RANDOM_SEED,
        use_managed_artifact: bool = True,
        model_path: str | Path | None = None,
    ) -> None:
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.use_managed_artifact = use_managed_artifact
        self.model_path = Path(model_path) if model_path else DEFAULT_ARTIFACT_PATH
        self.model: IsolationForest | None = None
        self.segment_models: dict[str, IsolationForest] = {}
        self.calibration_raw: dict[str, np.ndarray] = {}
        self.peer_scorer: PeerRobustScorer | None = None
        self.loaded_version: str = MODEL_VERSION
        self.schema_version: str = FEATURE_SCHEMA_VERSION
        self.feature_names: list[str] = list(FEATURE_NAMES)
        self.model_hash: str = ""
        self._is_fitted = False
        self.artifact_loaded = False
        self._ref_medians: np.ndarray | None = None
        self._ref_mads: np.ndarray | None = None
        self.last_transaction_scores: dict[str, float] = {}
        self.last_behavioural_profile: dict[str, Any] = {}

    def fit(self, X: np.ndarray) -> "IsolationForestDetector":
        if len(X) < 5:
            return self

        if X.ndim == 2 and X.shape[1] == len(FEATURE_NAMES_V2):
            self.schema_version = FEATURE_SCHEMA_VERSION_V2
            self.feature_names = list(FEATURE_NAMES_V2)
        elif X.ndim == 2 and X.shape[1] == len(FEATURE_NAMES):
            self.schema_version = FEATURE_SCHEMA_VERSION
            self.feature_names = list(FEATURE_NAMES)

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        self.model.fit(X)
        self._is_fitted = True
        self._ref_medians = np.median(X, axis=0)
        self._ref_mads = np.median(np.abs(X - self._ref_medians), axis=0)

        model_sig = f"IF_{self.n_estimators}_{self.contamination}_{self.random_state}_{len(X)}"
        self.model_hash = hashlib.sha256(model_sig.encode("utf-8")).hexdigest()
        return self

    def save_model(self, file_path: str) -> str:
        import pickle
        p = Path(file_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("wb") as f:
            pickle.dump({
                "model": self.model,
                "hash": self.model_hash,
                "version": self.loaded_version,
                "feature_schema_version": self.schema_version,
                "feature_names": self.feature_names,
                "ref_medians": self._ref_medians,
                "ref_mads": self._ref_mads,
            }, f)
        return self.model_hash

    def load_model(self, file_path: str | Path) -> "IsolationForestDetector":
        import pickle
        p = Path(file_path)
        if not p.exists():
            raise FileNotFoundError(f"Model artifact not found: {file_path}")

        raw_bytes = p.read_bytes()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        meta_path = p.with_name(f"{p.stem}_meta.json")
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                expected_sha = meta.get("file_sha256")
                if expected_sha and expected_sha != actual_sha:
                    raise ValueError(f"Model artifact SHA-256 mismatch for {p.name}: expected {expected_sha}, got {actual_sha}")
            except ValueError:
                raise
            except Exception:
                pass

        data = pickle.loads(raw_bytes)
        art_schema = str(data.get("feature_schema_version") or FEATURE_SCHEMA_VERSION)
        if art_schema not in (FEATURE_SCHEMA_VERSION, FEATURE_SCHEMA_VERSION_V2):
            raise ValueError(f"Unsupported artifact feature_schema_version: {art_schema}")

        expected_feats = FEATURE_NAMES_V2 if art_schema == FEATURE_SCHEMA_VERSION_V2 else FEATURE_NAMES
        if list(data.get("feature_names") or expected_feats) != list(expected_feats):
            raise ValueError(f"Artifact feature_names mismatch for schema {art_schema}")

        self.schema_version = art_schema
        self.feature_names = list(expected_feats)
        self.loaded_version = str(data.get("model_version") or data.get("version") or MODEL_VERSION)
        self.model_hash = str(data.get("hash") or actual_sha)

        if "segment_models" in data and isinstance(data["segment_models"], dict):
            self.segment_models = data["segment_models"]
            self.model = self.segment_models.get("GLOBAL") or next(iter(self.segment_models.values()), None)
            self.calibration_raw = data.get("calibration_raw") or {}
            peer_payload = data.get("peer_scorer")
            self.peer_scorer = PeerRobustScorer.from_dict(peer_payload) if isinstance(peer_payload, dict) else None
            self._ref_medians = None
            self._ref_mads = None
        else:
            self.segment_models = {}
            self.calibration_raw = {}
            self.peer_scorer = None
            self.model = data["model"]
            self._ref_medians = data.get("ref_medians")
            self._ref_mads = data.get("ref_mads")

        self._is_fitted = self.model is not None or bool(self.segment_models)
        self.artifact_loaded = self._is_fitted
        return self

    def analyze_transactions(
        self,
        transactions: list[dict[str, Any]],
        as_of_time: str | None = None,
        reference_transactions: list[dict[str, Any]] | None = None,
        has_historical_baseline: bool | None = None,
        alert_window_txn_ids: set[str] | None = None,
        owned_account_ids: set[str] | None = None,
        customer_context: dict[str, Any] | None = None,
    ) -> DetectorExecutionResult:
        start_time = time.perf_counter()
        txn_scores: dict[str, float] = {}
        self.last_transaction_scores = txn_scores

        if not transactions:
            return DetectorExecutionResult(
                detector_name="isolation_forest",
                detector_version=self.loaded_version,
                status=DetectorStatus.INSUFFICIENT_DATA,
                raw_score=None,
                normalized_score=0.0,
                weight=0.25,
                score_contribution=0.0,
                findings=[],
                execution_time_ms=0.0,
                caveats=["No transactions available to compute behavioral features."],
            )

        if not self._is_fitted and not reference_transactions and self.use_managed_artifact and self.model_path.exists():
            try:
                self.load_model(self.model_path)
            except Exception as exc:
                self.artifact_loaded = False
                return DetectorExecutionResult(
                    detector_name="isolation_forest",
                    detector_version=self.loaded_version,
                    status=DetectorStatus.FAILED,
                    error_message=f"Model artifact verification failed: {exc}",
                    execution_time_ms=round((time.perf_counter() - start_time) * 1000, 2),
                )

        X, feat_dicts, txn_ids, val_meta = build_validated_feature_matrix(
            transactions,
            as_of_time=as_of_time,
            owned_account_ids=owned_account_ids,
            schema_version=self.schema_version,
        )

        caveats: list[str] = []
        if val_meta["skipped_invalid_timestamp"]:
            caveats.append(f"Excluded {val_meta['skipped_invalid_timestamp']} transaction(s) with missing or invalid timestamps.")
        if val_meta["skipped_duplicates"]:
            caveats.append(f"Suppressed {val_meta['skipped_duplicates']} duplicate transaction(s).")
        if val_meta["skipped_non_settled"]:
            caveats.append(f"Excluded {val_meta['skipped_non_settled']} pending/reversed/failed transaction(s).")
        if val_meta.get("skipped_unsupported_fx"):
            caveats.append(f"Excluded {val_meta['skipped_unsupported_fx']} transaction(s) with unsupported FX currency.")

        if len(X) == 0:
            return DetectorExecutionResult(
                detector_name="isolation_forest",
                detector_version=self.loaded_version,
                status=DetectorStatus.INSUFFICIENT_DATA,
                raw_score=None,
                normalized_score=0.0,
                weight=0.25,
                score_contribution=0.0,
                findings=[],
                execution_time_ms=round((time.perf_counter() - start_time) * 1000, 2),
                caveats=caveats or ["No valid settled transactions remained for feature extraction."],
            )

        cohort_name = resolve_customer_cohort(customer_context=customer_context, feature_dicts=feat_dicts)
        active_indices = [
            i for i, tid in enumerate(txn_ids)
            if not alert_window_txn_ids or tid in alert_window_txn_ids
        ]
        if not active_indices:
            active_indices = list(range(len(txn_ids)))

        active_model = self.segment_models.get(cohort_name) or self.model

        strictly_prior_counts = val_meta.get("strictly_prior_counts")
        if not isinstance(strictly_prior_counts, list) or len(strictly_prior_counts) != len(X):
            strictly_prior_counts = list(range(len(X)))

        has_sufficient_prior_history = not (
            len(X) < 5
            or has_historical_baseline is False
            or all(strictly_prior_counts[idx] < 5 for idx in active_indices)
            or (
                alert_window_txn_ids is not None
                and has_historical_baseline is None
                and min(strictly_prior_counts[idx] for idx in active_indices) < 5
            )
        )
        if not has_sufficient_prior_history:
            cold_norm = 0.08
            cold_raw = 0.0
            cold_findings: list[DetectionFinding] = []
            if self.artifact_loaded and active_model is not None:
                raw_cs = active_model.decision_function(X)
                active_raws = [float(raw_cs[i]) for i in active_indices]
                cold_raw = float(min(active_raws)) if active_raws else 0.0
                _cal = self.calibration_raw.get(cohort_name)
                cal_arr = _cal if _cal is not None else self.calibration_raw.get("GLOBAL")
                if self.segment_models and cal_arr is not None:
                    scores_cs = [calibrate_ecdf_score(float(raw_cs[i]), cal_arr) * 0.40 for i in active_indices]
                    cold_norm = round(min(max(max(scores_cs, default=0.08), 0.05), 0.30), 4)
                    for i in active_indices:
                        s_i = round(min(calibrate_ecdf_score(float(raw_cs[i]), cal_arr) * 0.40, 0.30), 4)
                        txn_scores[txn_ids[i]] = s_i
                else:
                    cold_norm = round(min(max(sigmoid_normalize(cold_raw) * 0.45, 0.05), 0.30), 4)
                    for i in active_indices:
                        rs = float(raw_cs[i])
                        txn_scores[txn_ids[i]] = round(min(sigmoid_normalize(rs) * 0.45, 0.30), 4)
                        if has_historical_baseline is False and len(X) >= 5 and rs < -0.18 and len(cold_findings) < 3:
                            cold_findings.append(
                                DetectionFinding(
                                    finding_id=f"FIND_IF_{uuid4().hex[:8]}",
                                    run_id="",
                                    detector_id="isolation_forest",
                                    detector_version=self.loaded_version,
                                    finding_code="BEHAVIORAL_OUTLIER",
                                    typology="Cold-Start Population Anomaly",
                                    severity=Severity.LOW,
                                    score=txn_scores[txn_ids[i]],
                                    raw_score=round(rs, 4),
                                    confidence_or_quality=0.50,
                                    reason=(
                                        f"Cold-start transaction {txn_ids[i]} scored against population baseline "
                                        f"(no personal historical baseline; conservative cold-start weighting applied)."
                                    ),
                                    reason_code="COLD_START_POPULATION_ANOMALY",
                                    evidence_txns=[txn_ids[i]],
                                    evidence_entities=[],
                                    computed_features=dict(feat_dicts[i]),
                                    safe_evidence_summary=f"Cold-start population outlier on {txn_ids[i]} (low confidence).",
                                )
                            )
            return DetectorExecutionResult(
                detector_name="isolation_forest",
                detector_version=self.loaded_version,
                status=DetectorStatus.PARTIAL,
                raw_score=round(cold_raw, 4),
                normalized_score=cold_norm,
                weight=0.25,
                score_contribution=round(cold_norm * 0.25, 4),
                findings=cold_findings,
                execution_time_ms=round((time.perf_counter() - start_time) * 1000, 2),
                caveats=[
                    (
                        f"Cold-start customer (fewer than 5 valid txns: {len(X)}; has_historical_baseline={has_historical_baseline}): "
                        if len(X) < 5
                        else f"Cold-start customer (txns={len(X)}, has_historical_baseline={has_historical_baseline}): "
                    )
                    + f"scored against cohort '{cohort_name}' baseline (artifact={self.artifact_loaded}) with reduced confidence."
                ] + caveats,
            )

        if not self._is_fitted:
            if reference_transactions and len(reference_transactions) >= 5:
                X_ref, _, _, _ = build_validated_feature_matrix(
                    reference_transactions, as_of_time=as_of_time, owned_account_ids=owned_account_ids, schema_version=self.schema_version
                )
                self.fit(X_ref)
            else:
                self.fit(X)
            active_model = self.model

        if not self._is_fitted or active_model is None:
            return DetectorExecutionResult(
                detector_name="isolation_forest",
                detector_version=self.loaded_version,
                status=DetectorStatus.FAILED,
                error_message="Isolation Forest model could not be fitted.",
                execution_time_ms=round((time.perf_counter() - start_time) * 1000, 2),
            )

        raw_scores = active_model.decision_function(X)
        preds = active_model.predict(X)
        _cal = self.calibration_raw.get(cohort_name)
        cal_arr = _cal if _cal is not None else self.calibration_raw.get("GLOBAL")

        ref_medians = (
            self._ref_medians
            if self._ref_medians is not None and len(self._ref_medians) == len(self.feature_names)
            else np.median(X, axis=0)
        )
        ref_mads = (
            self._ref_mads
            if self._ref_mads is not None and len(self._ref_mads) == len(self.feature_names)
            else np.median(np.abs(X - ref_medians), axis=0)
        )

        findings: list[DetectionFinding] = []
        normalized_scores: list[float] = []
        active_raw_vals: list[float] = []

        for idx in active_indices:
            raw_s = float(raw_scores[idx])
            pred = int(preds[idx])
            txn_id = txn_ids[idx]
            f_dict = feat_dicts[idx]
            active_raw_vals.append(raw_s)

            if self.segment_models and cal_arr is not None:
                if_norm = calibrate_ecdf_score(raw_s, cal_arr)
                peer_score, peer_drivers = (
                    self.peer_scorer.score_row(X[idx], cohort_name)
                    if self.peer_scorer is not None
                    else (0.0, [])
                )
                norm_s = round(0.60 * if_norm + 0.40 * peer_score, 4)
                # Require at least 5 valid, deduplicated, strictly earlier transactions (t_dt < target_ts)
                is_mature_point = strictly_prior_counts[idx] >= 5
                # Require genuine extreme cohort+IF anomaly (eliminates single rent spike false outliers)
                is_outlier = is_mature_point and ((pred == -1 and norm_s >= 0.64) or (norm_s >= 0.68))
                top_drivers = peer_drivers or compute_feature_attributions(
                    X[idx], ref_medians, ref_mads, top_k=3, feature_names=self.feature_names
                )
            else:
                norm_s = round(sigmoid_normalize(raw_s), 4)
                is_mature_point = strictly_prior_counts[idx] >= 5
                is_outlier = is_mature_point and ((pred == -1) or (norm_s >= 0.65))
                top_drivers = compute_feature_attributions(
                    X[idx], ref_medians, ref_mads, top_k=3, feature_names=self.feature_names
                )

            normalized_scores.append(norm_s)
            txn_scores[txn_id] = round(norm_s, 4)

            if is_outlier:
                # Never auto-escalate unsupervised ML alone to CRITICAL (AUD-ML-003)
                if norm_s >= 0.85 and pred == -1:
                    severity = Severity.HIGH
                elif norm_s >= 0.70 or pred == -1:
                    severity = Severity.MEDIUM
                else:
                    severity = Severity.LOW

                driver_summary = ", ".join(
                    f"{d['feature']}={d['value']} (z={d['robust_zscore']})"
                    for d in top_drivers
                )
                enriched_features = dict(f_dict)
                enriched_features["top_contributing_features"] = top_drivers
                enriched_features["cohort"] = cohort_name

                findings.append(
                    DetectionFinding(
                        finding_id=f"FIND_IF_{uuid4().hex[:8]}",
                        run_id="",
                        detector_id="isolation_forest",
                        detector_version=self.loaded_version,
                        finding_code="BEHAVIORAL_OUTLIER",
                        typology="Behavioral Transaction Anomaly",
                        severity=severity,
                        score=round(norm_s, 4),
                        raw_score=round(raw_s, 4),
                        confidence_or_quality=0.85,
                        reason=(
                            f"Transaction {txn_id} deviates from cohort '{cohort_name}' behavioral baseline "
                            f"(Z-score: {f_dict.get('amount_mad_zscore')}, 24h count: {int(f_dict.get('rolling_count_24h', 0))}, "
                            f"velocity: {f_dict.get('velocity_txns_per_day')} txn/day; top drivers: {driver_summary})."
                        ),
                        reason_code="BEHAVIORAL_ANOMALY_DETECTED",
                        evidence_txns=[txn_id],
                        evidence_entities=[],
                        computed_features=enriched_features,
                        safe_evidence_summary=(
                            f"Behavioral anomaly identified on transaction {txn_id} with INR-eq amount "
                            f"{f_dict.get('amount', 0):,.2f} ({cohort_name}; {driver_summary})."
                        ),
                    )
                )

        overall_norm = float(max(normalized_scores)) if normalized_scores else 0.0
        overall_raw = float(min(active_raw_vals)) if active_raw_vals else 0.0

        behav_profile: dict[str, Any] = {}
        if active_indices:
            best_pos = max(range(len(active_indices)), key=lambda i: normalized_scores[i]) if normalized_scores else len(active_indices) - 1
            best_tid = txn_ids[active_indices[best_pos]]
            txn_by_id = {str(t.get("txn_id") or ""): t for t in transactions if isinstance(t, dict)}
            best_txn = txn_by_id.get(best_tid)
            if best_txn is not None:
                profiler = CustomerBehaviorProfiler(peer_scorer=self.peer_scorer)
                behav_profile = profiler.profile_transaction(
                    best_txn,
                    transactions,
                    as_of_time=as_of_time,
                    owned_account_ids=owned_account_ids,
                    customer_context=customer_context,
                )
        self.last_behavioural_profile = behav_profile

        weight = 0.25
        score_contrib = round(overall_norm * weight, 4)
        elapsed = (time.perf_counter() - start_time) * 1000

        caveats.extend([
            "Score reflects unsupervised cohort outlierness with per-feature robust Z-attribution and must be evaluated alongside deterministic AML rules.",
            f"Cohort: {cohort_name}, Feature schema: {self.schema_version}, artifact_loaded: {self.artifact_loaded}, model_hash: {self.model_hash[:12] or 'inline'}, model seed: {self.random_state}.",
        ])

        return DetectorExecutionResult(
            detector_name="isolation_forest",
            detector_version=self.loaded_version,
            status=DetectorStatus.COMPLETE,
            raw_score=round(overall_raw, 4),
            normalized_score=round(overall_norm, 4),
            weight=weight,
            score_contribution=score_contrib,
            findings=findings,
            execution_time_ms=round(elapsed, 2),
            caveats=caveats,
            metadata={"behavioural_profile": behav_profile} if behav_profile else {},
        )
