from __future__ import annotations

import math
from typing import Any

import numpy as np

from ml.features import FEATURE_NAMES_V2

COHORT_INDIVIDUAL_LOW = "INDIVIDUAL_RETAIL"
COHORT_MICRO_UPI = "MICRO_UPI_MERCHANT"
COHORT_SME_COMMERCIAL = "SME_CORPORATE_PG"
COHORT_CROSS_BORDER = "CROSS_BORDER_TRADE"

ALL_COHORTS = (
    COHORT_INDIVIDUAL_LOW,
    COHORT_MICRO_UPI,
    COHORT_SME_COMMERCIAL,
    COHORT_CROSS_BORDER,
)


def resolve_customer_cohort(
    customer_context: dict[str, Any] | None = None,
    feature_dicts: list[dict[str, float]] | None = None,
) -> str:
    """
    Deterministically routes an entity/window into its behavioral peer segment
    using only legitimate customer attributes (customer_type, occupation, income)
    and observed structural channel characteristics — NEVER alert_type or pattern.
    """
    ctx = customer_context or {}
    occ = str(ctx.get("occupation") or ctx.get("customer_profile") or "").lower()
    ctype = str(ctx.get("customer_type") or "").strip().upper()
    income = float(ctx.get("declared_income") or ctx.get("monthly_income") or 0.0)

    if any(k in occ for k in ("import", "export", "trader", "forex", "remittance")):
        return COHORT_CROSS_BORDER

    if ctype in ("BUSINESS", "CORPORATE", "SME") or any(
        k in occ for k in (
            "payment gateway", "marketplace", "aggregator", "merchant",
            "retail", "wholesale", "company", "corporate", "business", "enterprise", "payroll",
        )
    ):
        # Micro retail / high-frequency UPI shops stay in COHORT_MICRO_UPI when ticket size is small
        if feature_dicts:
            med_amt = float(np.median([f.get("amount", 0.0) for f in feature_dicts]))
            med_vel = float(np.median([f.get("rolling_count_30d", 0.0) for f in feature_dicts]))
            if med_amt <= 5000.0 and med_vel >= 10.0:
                return COHORT_MICRO_UPI
        return COHORT_SME_COMMERCIAL

    if feature_dicts:
        med_amt = float(np.median([f.get("amount", 0.0) for f in feature_dicts]))
        med_vel = float(np.median([f.get("rolling_count_30d", 0.0) for f in feature_dicts]))
        if med_amt <= 4000.0 and med_vel >= 12.0:
            return COHORT_MICRO_UPI

    if income >= 500000.0:
        return COHORT_SME_COMMERCIAL

    return COHORT_INDIVIDUAL_LOW


class PeerRobustScorer:
    """
    Cohort-segmented non-parametric statistical scorer (median + floored MAD).
    Replaces pooled unsegmented reference medians that suffered MAD=0 collapse.
    """

    def __init__(self, feature_names: list[str] | None = None) -> None:
        self.feature_names = list(feature_names or FEATURE_NAMES_V2)
        self.cohort_stats: dict[str, dict[str, np.ndarray]] = {}
        self.global_stats: dict[str, np.ndarray] = {}
        # Use non-redundant behavioral dimensions (exclude raw duplicated ratio when zscore is present)
        # so one scalar rent/bonus amount cannot monopolize the entire anomaly budget without multi-feature shifts
        self.scored_indices = [
            idx for idx, name in enumerate(self.feature_names)
            if name not in ("hour_sin", "hour_cos", "day_of_week", "amount_to_median_ratio", "rolling_amount_30d_log_inr")
        ]

    def fit(self, X_by_cohort: dict[str, np.ndarray]) -> "PeerRobustScorer":
        all_rows = [arr for arr in X_by_cohort.values() if len(arr) > 0]
        if not all_rows:
            return self
        X_all = np.vstack(all_rows)
        self.global_stats = self._compute_stats(X_all)
        for cohort, X_c in X_by_cohort.items():
            if len(X_c) >= 10:
                self.cohort_stats[cohort] = self._compute_stats(X_c)
            else:
                self.cohort_stats[cohort] = self.global_stats
        return self

    @staticmethod
    def _compute_stats(X: np.ndarray) -> dict[str, np.ndarray]:
        med = np.median(X, axis=0)
        mad = np.median(np.abs(X - med), axis=0)
        p95 = np.percentile(X, 95, axis=0)
        p99 = np.percentile(X, 99, axis=0)
        # Strict non-zero scale floor prevents zero-denominator explosion on sparse indicators
        floor = np.maximum(np.abs(med) * 0.25, 0.25)
        eff_scale = np.maximum(1.4826 * mad, floor)
        return {
            "median": med,
            "mad": mad,
            "scale": eff_scale,
            "p95": p95,
            "p99": p99,
        }

    def score_row(self, x_vec: np.ndarray, cohort: str) -> tuple[float, list[dict[str, Any]]]:
        stats = self.cohort_stats.get(cohort) or self.global_stats
        if not stats:
            return 0.0, []

        med = stats["median"]
        scale = stats["scale"]
        z_vals: list[tuple[str, float, float, float]] = []

        for idx in self.scored_indices:
            fname = self.feature_names[idx]
            val = float(x_vec[idx])
            m = float(med[idx])
            sc = float(scale[idx])
            # Directional: only high positive excess on risk dimensions (amount/velocity/burst/cash/new_cp/dormancy)
            # counts strongly toward behavioral anomaly, preventing low-value micro-UPI from appearing anomalous
            if fname in ("amount_log_inr", "amount_to_median_ratio", "rolling_count_24h", "velocity_ratio_24h_to_30d",
                         "rolling_count_7d", "amount_7d_to_30d_ratio", "new_counterparties_ratio_30d",
                         "velocity_txns_per_day", "cash_txn_ratio_30d", "dormancy_gap_days", "burst_concentration_ratio"):
                diff = max(val - m, 0.0)
            else:
                diff = abs(val - m)
            z = min(diff / sc, 8.0)
            z_vals.append((fname, val, m, round(z, 2)))

        z_vals.sort(key=lambda item: item[3], reverse=True)
        top_drivers = [
            {
                "feature": f,
                "value": round(v, 4),
                "baseline_median": round(m, 4),
                "robust_zscore": z,
            }
            for f, v, m, z in z_vals[:3]
        ]

        # Root-mean-square over top-5 independent behavioral dimensions -> single-dimension jump alone cannot breach 0.55
        top5 = [z for _, _, _, z in z_vals[:5]]
        rms_z = math.sqrt(sum(z * z for z in top5) / max(len(top5), 1))
        # Calibrated midpoint at RMS Z = 3.4 (normal single-axis shifts stay <= 0.45)
        score = 1.0 / (1.0 + math.exp(-(rms_z - 3.4) * 0.95))
        return round(float(score), 4), top_drivers

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_names": self.feature_names,
            "cohort_stats": {
                k: {sk: sv.tolist() for sk, sv in v.items()}
                for k, v in self.cohort_stats.items()
            },
            "global_stats": {sk: sv.tolist() for sk, sv in self.global_stats.items()},
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "PeerRobustScorer":
        obj = cls(feature_names=payload.get("feature_names"))
        obj.cohort_stats = {
            k: {sk: np.array(sv, dtype=np.float64) for sk, sv in v.items()}
            for k, v in (payload.get("cohort_stats") or {}).items()
        }
        obj.global_stats = {
            sk: np.array(sv, dtype=np.float64)
            for sk, sv in (payload.get("global_stats") or {}).items()
        }
        return obj
