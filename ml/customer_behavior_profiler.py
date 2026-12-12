from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import math
from typing import Any

import numpy as np

from detection.fx_rates import convert_to_inr
from detection.jurisdiction_risk import is_foreign_country
from graph.graph_builder import (
    EXCLUDED_NON_SETTLED_STATUSES,
    REVERSAL_TXN_TYPES,
    parse_timestamp_strict,
)
from ml.peer_scorer import PeerRobustScorer, resolve_customer_cohort

PROFILER_VERSION = "cbp-v1.0"
MIN_PERSONAL_TXNS = 5
STRONG_PERSONAL_TXNS = 15
SHRINKAGE_K = 10.0
MAD_FLOOR_INR = 1000.0
MAD_REL_FLOOR = 0.20
DORMANT_GAP_DAYS = 45.0


def _to_inr(txn: dict[str, Any]) -> tuple[float, bool]:
    amt = txn.get("amount")
    if amt is None:
        return 0.0, False
    try:
        amt_f = float(amt)
    except (TypeError, ValueError):
        return 0.0, False
    if not math.isfinite(amt_f) or amt_f <= 0.0:
        return 0.0, False
    curr = str(txn.get("currency") or "INR").strip().upper()
    val, ok = convert_to_inr(amt_f, curr)
    if ok and val is not None and math.isfinite(float(val)) and float(val) > 0.0:
        return float(val), True
    return 0.0, False


def _resolve_direction(
    txn: dict[str, Any],
    owned_account_ids: set[str] | None,
) -> str:
    if owned_account_ids:
        fa = str(txn.get("from_account_id") or "").strip()
        ta = str(txn.get("to_account_id") or "").strip()
        if fa or ta:
            fin = bool(fa and fa in owned_account_ids)
            tin = bool(ta and ta in owned_account_ids)
            if fin and tin:
                return "internal_transfer"
            if tin and not fin:
                return "inflow"
            if fin and not tin:
                return "outflow"
            return "unknown"
    ttype = str(txn.get("txn_type") or "").strip().lower()
    if ttype in ("credit", "deposit", "cash_deposit", "inflow"):
        return "inflow"
    if ttype in ("debit", "withdrawal", "cash_withdrawal", "outflow"):
        return "outflow"
    return "unknown"


def _normalize_beneficiary(
    txn: dict[str, Any],
    direction: str,
    owned_account_ids: set[str] | None,
    ownership_aliases: dict[str, str] | None = None,
) -> str | None:
    if direction == "internal_transfer":
        return None
    raw_id = ""
    if direction == "outflow":
        raw_id = str(
            txn.get("beneficiary_customer_id")
            or txn.get("to_customer_id")
            or txn.get("to_account_id")
            or txn.get("counterparty")
            or ""
        ).strip()
    elif direction == "inflow":
        raw_id = str(
            txn.get("originator_customer_id")
            or txn.get("from_customer_id")
            or txn.get("from_account_id")
            or txn.get("counterparty")
            or ""
        ).strip()
    else:
        raw_id = str(
            txn.get("counterparty")
            or txn.get("to_account_id")
            or txn.get("from_account_id")
            or ""
        ).strip()

    if not raw_id:
        return None
    if owned_account_ids and raw_id in owned_account_ids:
        return None
    if ownership_aliases and raw_id in ownership_aliases:
        return ownership_aliases[raw_id]
    return raw_id.upper()


def _resolve_country(txn: dict[str, Any], direction: str) -> str | None:
    if direction == "outflow":
        raw = txn.get("destination_country") or txn.get("country")
    elif direction == "inflow":
        raw = txn.get("origin_country") or txn.get("country")
    else:
        raw = txn.get("destination_country") or txn.get("origin_country") or txn.get("country")
    c = str(raw or "").strip().upper()
    if not c or c in ("UNKNOWN", "NONE", "N/A", "NULL"):
        return None
    return c


def _resolve_channel(txn: dict[str, Any]) -> str | None:
    raw = txn.get("channel") or txn.get("transaction_type") or txn.get("txn_type")
    c = str(raw or "").strip().upper()
    if not c or c in ("UNKNOWN", "NONE", "N/A", "NULL"):
        return None
    return c


def _total_variation_distance(dist_a: Counter[str], dist_b: Counter[str]) -> float:
    tot_a = sum(dist_a.values())
    tot_b = sum(dist_b.values())
    if tot_a == 0 or tot_b == 0:
        return 0.0
    keys = set(dist_a.keys()) | set(dist_b.keys())
    return 0.5 * sum(abs(dist_a[k] / tot_a - dist_b[k] / tot_b) for k in keys)


def _hhi(counts: Counter[str]) -> float:
    tot = sum(counts.values())
    if tot == 0:
        return 0.0
    return sum((c / tot) ** 2 for c in counts.values())


def _circular_hour_stats(hours: list[float]) -> tuple[float | None, float | None, float]:
    """Returns (mean_hour_0_24, circular_std_rad, mean_resultant_length_R)."""
    if not hours:
        return None, None, 0.0
    angles = [2.0 * math.pi * (h % 24.0) / 24.0 for h in hours]
    s = sum(math.sin(a) for a in angles) / len(angles)
    c = sum(math.cos(a) for a in angles) / len(angles)
    r = math.hypot(s, c)
    mean_ang = math.atan2(s, c) % (2.0 * math.pi)
    mean_hr = (mean_ang * 24.0) / (2.0 * math.pi)
    circ_std = math.sqrt(max(-2.0 * math.log(max(r, 1e-6)), 0.0))
    return round(mean_hr, 2), round(circ_std, 4), round(r, 4)


def _circular_hour_diff(h1: float, h2: float) -> float:
    d = abs((h1 % 24.0) - (h2 % 24.0))
    return min(d, 24.0 - d)


def _clean_prior_transactions(
    transactions: list[dict[str, Any]],
    target_txn: dict[str, Any],
    as_of_dt: datetime | None,
) -> tuple[list[tuple[datetime, dict[str, Any], float]], datetime | None, int]:
    """
    Deduplicates by txn_id, excludes non-settled/reversal/invalid transactions,
    and strictly enforces t_dt < target_ts and t_dt <= as_of_dt.
    """
    target_id = str(target_txn.get("txn_id") or "").strip()
    target_ts = parse_timestamp_strict(target_txn.get("timestamp"))
    effective_upper = target_ts
    if as_of_dt is not None and (effective_upper is None or as_of_dt < effective_upper):
        effective_upper = as_of_dt

    seen_ids: set[str] = set()
    cleaned: list[tuple[datetime, dict[str, Any], float]] = []
    excluded_count = 0

    for idx, txn in enumerate(transactions):
        if not isinstance(txn, dict):
            excluded_count += 1
            continue
        tid = str(txn.get("txn_id") or "").strip()
        if target_id and tid == target_id:
            continue
        if tid:
            if tid in seen_ids:
                excluded_count += 1
                continue
            seen_ids.add(tid)

        status = str(txn.get("status") or "SETTLED").strip().upper()
        ttype = str(txn.get("txn_type") or "").strip().upper()
        if status in EXCLUDED_NON_SETTLED_STATUSES or ttype in REVERSAL_TXN_TYPES:
            excluded_count += 1
            continue

        dt = parse_timestamp_strict(txn.get("timestamp"))
        if dt is None:
            excluded_count += 1
            continue
        if effective_upper is not None and dt >= effective_upper:
            continue
        if as_of_dt is not None and dt > as_of_dt:
            continue

        amt_inr, ok_fx = _to_inr(txn)
        if not ok_fx:
            excluded_count += 1
            continue

        cleaned.append((dt, txn, amt_inr))

    cleaned.sort(key=lambda item: (item[0], str(item[1].get("txn_id") or "")))
    return cleaned, target_ts, excluded_count


class CustomerBehaviorProfiler:
    """
    Point-in-time Customer Behavioural Intelligence profiler.
    Computes multi-dimensional personal baselines, empirical-Bayes shrinkage toward
    peer-cohort priors for sparse histories, categorical novelty (beneficiary,
    country, channel), circular temporal patterns, and fast-vs-slow drift.
    """

    def __init__(
        self,
        peer_scorer: PeerRobustScorer | None = None,
        min_personal_txns: int = MIN_PERSONAL_TXNS,
        strong_personal_txns: int = STRONG_PERSONAL_TXNS,
        shrinkage_k: float = SHRINKAGE_K,
    ) -> None:
        self.peer_scorer = peer_scorer
        self.min_personal_txns = min_personal_txns
        self.strong_personal_txns = strong_personal_txns
        self.shrinkage_k = shrinkage_k

    def profile_transaction(
        self,
        target_txn: dict[str, Any],
        transactions: list[dict[str, Any]],
        *,
        as_of_time: str | datetime | None = None,
        owned_account_ids: set[str] | None = None,
        customer_context: dict[str, Any] | None = None,
        ownership_aliases: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        as_of_dt = parse_timestamp_strict(as_of_time)
        prior_items, target_ts, excluded_count = _clean_prior_transactions(
            transactions, target_txn, as_of_dt
        )
        n_prior = len(prior_items)
        target_amt_inr, target_amt_ok = _to_inr(target_txn)
        target_dir = _resolve_direction(target_txn, owned_account_ids)
        target_cp = _normalize_beneficiary(target_txn, target_dir, owned_account_ids, ownership_aliases)
        target_country = _resolve_country(target_txn, target_dir)
        target_channel = _resolve_channel(target_txn)

        cohort = resolve_customer_cohort(customer_context)
        cohort_stats = None
        if self.peer_scorer is not None:
            cohort_stats = self.peer_scorer.cohort_stats.get(cohort) or self.peer_scorer.global_stats or None

        span_days = 0.0
        if n_prior >= 2:
            span_days = max((prior_items[-1][0] - prior_items[0][0]).total_seconds() / 86400.0, 0.0)

        personal_weight = n_prior / (n_prior + self.shrinkage_k) if n_prior > 0 else 0.0
        if n_prior >= self.strong_personal_txns and span_days >= 21.0:
            evidence_source = "PERSONAL"
        elif n_prior >= self.min_personal_txns:
            evidence_source = "SHRUNK" if cohort_stats is not None else "PERSONAL"
        elif cohort_stats is not None:
            evidence_source = "SHRUNK" if n_prior > 0 else "COHORT_ONLY"
        else:
            evidence_source = "INSUFFICIENT_DATA"

        history_confidence = round(min(1.0, (n_prior / float(self.strong_personal_txns)) * (0.5 + 0.5 * min(span_days / 21.0, 1.0))), 4)
        history_quality = {
            "status": (
                "SUFFICIENT" if (n_prior >= self.min_personal_txns and span_days >= 21.0)
                else ("SPARSE" if n_prior > 0 else "NO_HISTORY")
            ),
            "prior_transaction_count": n_prior,
            "history_span_days": round(span_days, 2),
            "excluded_invalid_or_non_settled": excluded_count,
            "evidence_source": evidence_source,
            "personal_weight": round(personal_weight, 4),
            "cohort": cohort,
            "confidence": history_confidence,
        }

        # ── 1. Personal Amount Behaviour ──────────────────────────────────────
        prior_amounts = np.array([item[2] for item in prior_items], dtype=np.float64)
        amount_deviation = self._compute_amount_deviation(
            target_amt_inr=target_amt_inr,
            target_amt_ok=target_amt_ok,
            prior_amounts=prior_amounts,
            personal_weight=personal_weight,
            cohort_stats=cohort_stats,
            evidence_source=evidence_source,
            history_confidence=history_confidence,
        )

        # ── 2. Personal Transaction Frequency & Burst ─────────────────────────
        frequency_deviation = self._compute_frequency_deviation(
            target_ts=target_ts,
            prior_items=prior_items,
            span_days=span_days,
            personal_weight=personal_weight,
            cohort_stats=cohort_stats,
            evidence_source=evidence_source,
            history_confidence=history_confidence,
        )

        # ── 3. Beneficiary Familiarity & Concentration ────────────────────────
        beneficiary_novelty, beneficiary_concentration, prior_cp_counts = self._compute_beneficiary_profile(
            target_cp=target_cp,
            target_dir=target_dir,
            prior_items=prior_items,
            owned_account_ids=owned_account_ids,
            ownership_aliases=ownership_aliases,
            history_confidence=history_confidence,
        )

        # ── 4. Geographic Familiarity ─────────────────────────────────────────
        country_novelty, prior_country_counts = self._compute_country_profile(
            target_country=target_country,
            target_dir=target_dir,
            prior_items=prior_items,
            owned_account_ids=owned_account_ids,
            history_confidence=history_confidence,
        )

        # ── 5. Channel & Temporal Behaviour (Circular Hour + Dormancy) ────────
        channel_novelty, temporal_deviation, dormancy_change = self._compute_channel_temporal_dormancy(
            target_channel=target_channel,
            target_ts=target_ts,
            prior_items=prior_items,
            history_confidence=history_confidence,
        )

        # ── 6. Fast-vs-Slow Behavioural Drift (14-30d vs 90d) ─────────────────
        drift_signal = self._compute_drift_signal(
            target_ts=target_ts,
            prior_items=prior_items,
            owned_account_ids=owned_account_ids,
            ownership_aliases=ownership_aliases,
        )

        # ── 7. Interaction Tags & Overall Confidence ──────────────────────────
        interaction_tags = self._derive_interaction_tags(
            amount_deviation=amount_deviation,
            frequency_deviation=frequency_deviation,
            beneficiary_novelty=beneficiary_novelty,
            country_novelty=country_novelty,
            channel_novelty=channel_novelty,
            dormancy_change=dormancy_change,
            drift_signal=drift_signal,
            target_country=target_country,
        )

        overall_conf = round(
            max(history_confidence, 0.25 if cohort_stats is not None else 0.0),
            4,
        )

        supporting_stats = {
            "profiler_version": PROFILER_VERSION,
            "cohort": cohort,
            "prior_count": n_prior,
            "span_days": round(span_days, 2),
            "personal_median_inr": amount_deviation.get("historical_baseline"),
            "personal_p95_inr": amount_deviation.get("p95_inr"),
            "personal_p99_inr": amount_deviation.get("p99_inr"),
            "known_beneficiary_count": len(prior_cp_counts),
            "known_country_count": len(prior_country_counts),
            "top_beneficiary_share": beneficiary_concentration.get("observed_value"),
        }

        return {
            "profiler_version": PROFILER_VERSION,
            "target_txn_id": str(target_txn.get("txn_id") or ""),
            "as_of_time": as_of_dt.isoformat() if as_of_dt else (target_ts.isoformat() if target_ts else None),
            "amount_deviation": amount_deviation,
            "frequency_deviation": frequency_deviation,
            "beneficiary_novelty": beneficiary_novelty,
            "beneficiary_concentration": beneficiary_concentration,
            "country_novelty": country_novelty,
            "channel_novelty": channel_novelty,
            "temporal_deviation": temporal_deviation,
            "dormancy_change": dormancy_change,
            "drift_signal": drift_signal,
            "history_quality": history_quality,
            "confidence": overall_conf,
            "supporting_statistics": supporting_stats,
            "interaction_tags": interaction_tags,
        }

    def _compute_amount_deviation(
        self,
        *,
        target_amt_inr: float,
        target_amt_ok: bool,
        prior_amounts: np.ndarray,
        personal_weight: float,
        cohort_stats: dict[str, np.ndarray] | None,
        evidence_source: str,
        history_confidence: float,
    ) -> dict[str, Any]:
        if not target_amt_ok:
            return {
                "level": "INSUFFICIENT_DATA",
                "observed_value": None,
                "historical_baseline": None,
                "sample_count": int(len(prior_amounts)),
                "comparison_window": "all_prior",
                "deviation_magnitude": 0.0,
                "confidence": 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": "Target transaction amount or FX conversion is missing/invalid.",
            }

        n = int(len(prior_amounts))
        cohort_med_inr = None
        if cohort_stats is not None and self.peer_scorer is not None:
            try:
                idx_log = self.peer_scorer.feature_names.index("amount_log_inr")
                cohort_med_inr = max(math.expm1(float(cohort_stats["median"][idx_log])), 1.0)
            except (ValueError, IndexError):
                cohort_med_inr = None

        if n == 0 and cohort_med_inr is None:
            return {
                "level": "INSUFFICIENT_DATA",
                "observed_value": round(target_amt_inr, 2),
                "historical_baseline": None,
                "sample_count": 0,
                "comparison_window": "all_prior",
                "deviation_magnitude": 0.0,
                "confidence": 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": "No prior personal transactions and no cohort baseline available.",
            }

        if n > 0:
            p_med = float(np.median(prior_amounts))
            p_mad = float(np.median(np.abs(prior_amounts - p_med)))
            p95 = float(np.percentile(prior_amounts, 95))
            p99 = float(np.percentile(prior_amounts, 99))
            p25 = float(np.percentile(prior_amounts, 25))
            p75 = float(np.percentile(prior_amounts, 75))
            if cohort_med_inr is not None and n < self.strong_personal_txns:
                log_blend = personal_weight * math.log1p(p_med) + (1.0 - personal_weight) * math.log1p(cohort_med_inr)
                eff_med = math.expm1(log_blend)
            else:
                eff_med = p_med
            eff_scale = max(1.4826 * p_mad, MAD_REL_FLOOR * eff_med, MAD_FLOOR_INR)
        else:
            eff_med = float(cohort_med_inr)
            p_mad = 0.0
            p95 = eff_med * 3.0
            p99 = eff_med * 5.0
            p25 = eff_med * 0.5
            p75 = eff_med * 1.5
            eff_scale = max(0.5 * eff_med, MAD_FLOOR_INR)

        robust_z = (target_amt_inr - eff_med) / max(eff_scale, 1.0)
        ratio = target_amt_inr / max(eff_med, 1.0)
        mag = round(max(0.0, robust_z), 2)

        if mag >= 5.0 or (n >= self.min_personal_txns and target_amt_inr > p99 * 1.25 and ratio >= 3.0):
            level = "HIGH"
        elif mag >= 2.5 or ratio >= 2.5:
            level = "MODERATE"
        else:
            level = "LOW"

        conf = round(max(history_confidence, 0.30 if cohort_med_inr is not None else 0.0), 4)
        return {
            "level": level,
            "observed_value": round(target_amt_inr, 2),
            "historical_baseline": round(eff_med, 2),
            "mad_inr": round(p_mad, 2),
            "p95_inr": round(p95, 2),
            "p99_inr": round(p99, 2),
            "typical_range_iqr": [round(p25, 2), round(p75, 2)],
            "ratio_to_baseline": round(ratio, 2),
            "sample_count": n,
            "comparison_window": "all_prior",
            "deviation_magnitude": mag,
            "confidence": conf,
            "evidence_source": evidence_source,
            "explanation": (
                f"Observed INR {target_amt_inr:,.0f} vs {evidence_source.lower()} baseline INR {eff_med:,.0f} "
                f"(ratio {ratio:.2f}x, robust z={robust_z:.2f}, n={n})."
            ),
        }

    def _compute_frequency_deviation(
        self,
        *,
        target_ts: datetime | None,
        prior_items: list[tuple[datetime, dict[str, Any], float]],
        span_days: float,
        personal_weight: float,
        cohort_stats: dict[str, np.ndarray] | None,
        evidence_source: str,
        history_confidence: float,
    ) -> dict[str, Any]:
        n = len(prior_items)
        if target_ts is None or (n < 2 and cohort_stats is None):
            return {
                "level": "INSUFFICIENT_DATA",
                "observed_value": None,
                "historical_baseline": None,
                "sample_count": n,
                "comparison_window": "24h_and_7d_vs_prior",
                "deviation_magnitude": 0.0,
                "confidence": 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": "Insufficient timestamped history to compute personal velocity.",
            }

        c24 = sum(1 for dt, _, _ in prior_items if (target_ts - timedelta(hours=24)) <= dt < target_ts) + 1
        c7 = sum(1 for dt, _, _ in prior_items if (target_ts - timedelta(days=7)) <= dt < target_ts) + 1

        eff_span = max(span_days, 1.0)
        personal_daily_rate = n / eff_span if n > 0 else 0.0
        cohort_daily_rate = None
        if cohort_stats is not None and self.peer_scorer is not None:
            try:
                idx_vel = self.peer_scorer.feature_names.index("velocity_txns_per_day")
                cohort_daily_rate = max(float(cohort_stats["median"][idx_vel]), 0.05)
            except (ValueError, IndexError):
                cohort_daily_rate = None

        if n >= self.min_personal_txns and span_days >= 7.0:
            if cohort_daily_rate is not None and n < self.strong_personal_txns:
                base_daily = personal_weight * personal_daily_rate + (1.0 - personal_weight) * cohort_daily_rate
            else:
                base_daily = personal_daily_rate
        elif cohort_daily_rate is not None:
            base_daily = personal_weight * personal_daily_rate + (1.0 - personal_weight) * cohort_daily_rate
        else:
            base_daily = personal_daily_rate

        # Avoid high minimum denominator hiding low-frequency customer bursts
        expected_7d = max(base_daily * 7.0, 0.25)
        expected_24h = max(base_daily, 0.10)
        burst_ratio_7d = c7 / expected_7d
        burst_ratio_24h = c24 / expected_24h

        # Inter-transaction interval median and MAD (in hours)
        intervals_h = [
            max((prior_items[i][0] - prior_items[i - 1][0]).total_seconds() / 3600.0, 0.0)
            for i in range(1, n)
        ]
        iti_med = float(np.median(intervals_h)) if intervals_h else None
        iti_mad = float(np.median(np.abs(np.array(intervals_h) - iti_med))) if intervals_h and iti_med is not None else None

        mag = round(max(burst_ratio_24h - 1.0, burst_ratio_7d - 1.0, 0.0), 2)
        if (c24 >= 4 and burst_ratio_24h >= 4.0) or (c7 >= 6 and burst_ratio_7d >= 3.5):
            level = "HIGH"
        elif (c24 >= 3 and burst_ratio_24h >= 2.5) or (c7 >= 4 and burst_ratio_7d >= 2.2):
            level = "MODERATE"
        else:
            level = "LOW"

        return {
            "level": level,
            "observed_value": round(float(c7), 2),
            "observed_24h_count": c24,
            "observed_7d_count": c7,
            "historical_baseline": round(expected_7d, 2),
            "baseline_daily_rate": round(base_daily, 4),
            "inter_transaction_interval_median_hours": round(iti_med, 2) if iti_med is not None else None,
            "inter_transaction_interval_mad_hours": round(iti_mad, 2) if iti_mad is not None else None,
            "burst_ratio_24h": round(burst_ratio_24h, 2),
            "burst_ratio_7d": round(burst_ratio_7d, 2),
            "sample_count": n,
            "comparison_window": "24h_and_7d_vs_prior",
            "deviation_magnitude": mag,
            "confidence": round(max(history_confidence, 0.25 if cohort_daily_rate is not None else 0.0), 4),
            "evidence_source": evidence_source,
            "explanation": (
                f"Observed {c24} txn(s) in 24h / {c7} in 7d vs expected {expected_7d:.2f} per 7d "
                f"(baseline {base_daily:.3f}/day, burst ratio 7d={burst_ratio_7d:.2f}x)."
            ),
        }

    def _compute_beneficiary_profile(
        self,
        *,
        target_cp: str | None,
        target_dir: str,
        prior_items: list[tuple[datetime, dict[str, Any], float]],
        owned_account_ids: set[str] | None,
        ownership_aliases: dict[str, str] | None,
        history_confidence: float,
    ) -> tuple[dict[str, Any], dict[str, Any], Counter[str]]:
        cp_counts: Counter[str] = Counter()
        for _, txn, _ in prior_items:
            d = _resolve_direction(txn, owned_account_ids)
            cp = _normalize_beneficiary(txn, d, owned_account_ids, ownership_aliases)
            if cp:
                cp_counts[cp] += 1

        tot_cp = sum(cp_counts.values())
        hhi_val = round(_hhi(cp_counts), 4)
        top_share = round(max(cp_counts.values()) / tot_cp, 4) if tot_cp > 0 else 0.0

        conc_block = {
            "level": "INSUFFICIENT_DATA" if tot_cp < self.min_personal_txns else ("HIGH" if top_share >= 0.75 else ("MODERATE" if top_share >= 0.50 else "LOW")),
            "observed_value": top_share,
            "historical_baseline": hhi_val,
            "unique_beneficiaries": len(cp_counts),
            "sample_count": tot_cp,
            "comparison_window": "all_prior",
            "deviation_magnitude": top_share,
            "confidence": history_confidence,
            "evidence_source": "PERSONAL" if tot_cp >= self.min_personal_txns else "INSUFFICIENT_DATA",
            "explanation": f"Top beneficiary share={top_share:.2%}, HHI={hhi_val:.3f} across {len(cp_counts)} counterparties.",
        }

        if target_dir == "internal_transfer":
            return (
                {
                    "level": "LOW",
                    "observed_value": "OWN_ACCOUNT_INTERNAL",
                    "historical_baseline": len(cp_counts),
                    "is_first_time": False,
                    "prior_frequency": tot_cp,
                    "sample_count": tot_cp,
                    "comparison_window": "all_prior",
                    "deviation_magnitude": 0.0,
                    "confidence": history_confidence,
                    "evidence_source": "PERSONAL",
                    "explanation": "Internal transfer between verified customer-owned accounts.",
                },
                conc_block,
                cp_counts,
            )

        if not target_cp or tot_cp < self.min_personal_txns:
            return (
                {
                    "level": "INSUFFICIENT_DATA",
                    "observed_value": target_cp or "UNKNOWN",
                    "historical_baseline": len(cp_counts),
                    "is_first_time": None if not target_cp else (cp_counts[target_cp] == 0),
                    "prior_frequency": cp_counts[target_cp] if target_cp else 0,
                    "sample_count": tot_cp,
                    "comparison_window": "all_prior",
                    "deviation_magnitude": 0.0,
                    "confidence": history_confidence if target_cp else 0.0,
                    "evidence_source": "INSUFFICIENT_DATA",
                    "explanation": (
                        "Target counterparty is missing." if not target_cp
                        else f"Insufficient prior counterparty history (n={tot_cp} < {self.min_personal_txns})."
                    ),
                },
                conc_block,
                cp_counts,
            )

        seen_freq = cp_counts.get(target_cp, 0)
        is_new = seen_freq == 0
        novelty_mag = 1.0 if is_new else round(max(0.0, 1.0 - (seen_freq / tot_cp) * 2.0), 4)
        level = "HIGH" if is_new else ("MODERATE" if seen_freq == 1 and tot_cp >= 10 else "LOW")
        return (
            {
                "level": level,
                "observed_value": target_cp,
                "historical_baseline": len(cp_counts),
                "is_first_time": is_new,
                "prior_frequency": seen_freq,
                "prior_share": round(seen_freq / tot_cp, 4),
                "sample_count": tot_cp,
                "comparison_window": "all_prior",
                "deviation_magnitude": novelty_mag,
                "confidence": history_confidence,
                "evidence_source": "PERSONAL",
                "explanation": (
                    f"First-time counterparty '{target_cp}' (never seen in {tot_cp} prior transactions)."
                    if is_new
                    else f"Familiar counterparty '{target_cp}' seen {seen_freq}/{tot_cp} times previously."
                ),
            },
            conc_block,
            cp_counts,
        )

    def _compute_country_profile(
        self,
        *,
        target_country: str | None,
        target_dir: str,
        prior_items: list[tuple[datetime, dict[str, Any], float]],
        owned_account_ids: set[str] | None,
        history_confidence: float,
    ) -> tuple[dict[str, Any], Counter[str]]:
        country_counts: Counter[str] = Counter()
        for _, txn, _ in prior_items:
            d = _resolve_direction(txn, owned_account_ids)
            c = _resolve_country(txn, d)
            if c:
                country_counts[c] += 1

        tot = sum(country_counts.values())
        if not target_country or tot < self.min_personal_txns:
            return (
                {
                    "level": "INSUFFICIENT_DATA",
                    "observed_value": target_country or "UNKNOWN",
                    "historical_baseline": dict(country_counts.most_common(5)),
                    "is_new_country": None,
                    "is_cross_border": is_foreign_country(target_country) if target_country else None,
                    "direction": target_dir,
                    "sample_count": tot,
                    "comparison_window": "all_prior",
                    "deviation_magnitude": 0.0,
                    "confidence": history_confidence if target_country else 0.0,
                    "evidence_source": "INSUFFICIENT_DATA",
                    "explanation": (
                        "Transaction country is missing." if not target_country
                        else f"Insufficient prior geographic history (n={tot} < {self.min_personal_txns})."
                    ),
                },
                country_counts,
            )

        seen_freq = country_counts.get(target_country, 0)
        is_new = seen_freq == 0
        foreign = is_foreign_country(target_country)
        cross_border_prior_rate = sum(v for k, v in country_counts.items() if is_foreign_country(k)) / tot
        if is_new and foreign:
            level = "HIGH"
            mag = 1.0
        elif is_new:
            level = "MODERATE"
            mag = 0.6
        elif foreign and seen_freq >= 2:
            level = "LOW"
            mag = 0.0
        else:
            level = "LOW"
            mag = 0.0

        return (
            {
                "level": level,
                "observed_value": target_country,
                "historical_baseline": dict(country_counts.most_common(5)),
                "is_new_country": is_new,
                "is_cross_border": foreign,
                "prior_country_frequency": seen_freq,
                "personal_cross_border_rate": round(cross_border_prior_rate, 4),
                "direction": target_dir,
                "sample_count": tot,
                "comparison_window": "all_prior",
                "deviation_magnitude": mag,
                "confidence": history_confidence,
                "evidence_source": "PERSONAL",
                "explanation": (
                    f"New {'foreign ' if foreign else ''}country '{target_country}' ({target_dir}) not observed in {tot} prior transactions."
                    if is_new
                    else f"Familiar country '{target_country}' ({target_dir}, seen {seen_freq}/{tot} prior txns; cross-border baseline {cross_border_prior_rate:.1%})."
                ),
            },
            country_counts,
        )

    def _compute_channel_temporal_dormancy(
        self,
        *,
        target_channel: str | None,
        target_ts: datetime | None,
        prior_items: list[tuple[datetime, dict[str, Any], float]],
        history_confidence: float,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        ch_counts: Counter[str] = Counter()
        hours: list[float] = []
        for dt, txn, _ in prior_items:
            ch = _resolve_channel(txn)
            if ch:
                ch_counts[ch] += 1
            hours.append(dt.hour + dt.minute / 60.0)

        tot_ch = sum(ch_counts.values())
        if not target_channel or tot_ch < self.min_personal_txns:
            channel_novelty = {
                "level": "INSUFFICIENT_DATA",
                "observed_value": target_channel or "UNKNOWN",
                "historical_baseline": dict(ch_counts.most_common(5)),
                "is_new_channel": None,
                "sample_count": tot_ch,
                "comparison_window": "all_prior",
                "deviation_magnitude": 0.0,
                "confidence": history_confidence if target_channel else 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": "Insufficient prior channel history.",
            }
        else:
            seen_ch = ch_counts.get(target_channel, 0)
            is_new_ch = seen_ch == 0
            channel_novelty = {
                "level": "MODERATE" if is_new_ch else "LOW",
                "observed_value": target_channel,
                "historical_baseline": dict(ch_counts.most_common(5)),
                "is_new_channel": is_new_ch,
                "prior_frequency": seen_ch,
                "sample_count": tot_ch,
                "comparison_window": "all_prior",
                "deviation_magnitude": 1.0 if is_new_ch else 0.0,
                "confidence": history_confidence,
                "evidence_source": "PERSONAL",
                "explanation": (
                    f"New channel '{target_channel}' not used in {tot_ch} prior transactions."
                    if is_new_ch
                    else f"Familiar channel '{target_channel}' used {seen_ch}/{tot_ch} times."
                ),
            }

        # Circular temporal deviation
        if target_ts is None or len(hours) < self.min_personal_txns:
            temporal_deviation = {
                "level": "INSUFFICIENT_DATA",
                "observed_value": round(target_ts.hour + target_ts.minute / 60.0, 2) if target_ts else None,
                "historical_baseline": None,
                "sample_count": len(hours),
                "comparison_window": "all_prior",
                "deviation_magnitude": 0.0,
                "confidence": 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": "Insufficient prior timing history.",
            }
        else:
            mean_hr, circ_std, r_len = _circular_hour_stats(hours)
            obs_hr = target_ts.hour + target_ts.minute / 60.0
            hr_diff = _circular_hour_diff(obs_hr, mean_hr or obs_hr)
            # Only flag temporal anomaly if customer actually has consistent timing (r_len >= 0.40)
            is_off_hour = r_len >= 0.40 and hr_diff >= 6.0
            temporal_deviation = {
                "level": "MODERATE" if is_off_hour else "LOW",
                "observed_value": round(obs_hr, 2),
                "historical_baseline": mean_hr,
                "circular_concentration_R": r_len,
                "circular_std_rad": circ_std,
                "hour_difference": round(hr_diff, 2),
                "sample_count": len(hours),
                "comparison_window": "all_prior",
                "deviation_magnitude": round(hr_diff / 12.0, 4),
                "confidence": history_confidence,
                "evidence_source": "PERSONAL",
                "explanation": (
                    f"Transaction at {obs_hr:05.2f}h vs circular mean {mean_hr:05.2f}h "
                    f"(diff {hr_diff:.1f}h, concentration R={r_len:.2f})."
                ),
            }

        # Dormancy gap
        if target_ts is None or not prior_items:
            dormancy_change = {
                "level": "INSUFFICIENT_DATA",
                "observed_value": None,
                "historical_baseline": None,
                "sample_count": len(prior_items),
                "comparison_window": "latest_prior_gap",
                "deviation_magnitude": 0.0,
                "confidence": 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": "No prior transaction timestamp to measure dormancy gap.",
            }
        else:
            gap_days = max((target_ts - prior_items[-1][0]).total_seconds() / 86400.0, 0.0)
            recent_7d = sum(1 for dt, _, _ in prior_items if (target_ts - timedelta(days=7)) <= dt < target_ts)
            if gap_days >= 90.0:
                d_level = "HIGH"
            elif gap_days >= DORMANT_GAP_DAYS:
                d_level = "MODERATE"
            else:
                d_level = "LOW"
            dormancy_change = {
                "level": d_level,
                "observed_value": round(gap_days, 2),
                "historical_baseline": DORMANT_GAP_DAYS,
                "recent_7d_prior_count": recent_7d,
                "sample_count": len(prior_items),
                "comparison_window": "latest_prior_gap",
                "deviation_magnitude": round(gap_days / DORMANT_GAP_DAYS, 2),
                "confidence": history_confidence,
                "evidence_source": "PERSONAL",
                "explanation": f"Gap since last settled transaction: {gap_days:.1f} days (threshold={DORMANT_GAP_DAYS:.0f}d).",
            }

        return channel_novelty, temporal_deviation, dormancy_change

    def _compute_drift_signal(
        self,
        *,
        target_ts: datetime | None,
        prior_items: list[tuple[datetime, dict[str, Any], float]],
        owned_account_ids: set[str] | None,
        ownership_aliases: dict[str, str] | None,
    ) -> dict[str, Any]:
        if target_ts is None:
            return {
                "level": "INSUFFICIENT_DATA",
                "observed_value": None,
                "historical_baseline": None,
                "sample_count": len(prior_items),
                "comparison_window": "recent_21d_vs_prior_21_90d",
                "deviation_magnitude": 0.0,
                "confidence": 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": "Missing target timestamp for drift comparison.",
            }

        recent_cutoff = target_ts - timedelta(days=21)
        slow_cutoff = target_ts - timedelta(days=90)
        recent = [item for item in prior_items if recent_cutoff <= item[0] < target_ts]
        slow = [item for item in prior_items if slow_cutoff <= item[0] < recent_cutoff]

        # Single unusual transaction must NOT become a sustained drift finding
        if len(recent) < 3 or len(slow) < self.min_personal_txns:
            return {
                "level": "INSUFFICIENT_DATA",
                "observed_value": len(recent),
                "historical_baseline": len(slow),
                "sample_count": len(recent) + len(slow),
                "comparison_window": "recent_21d_vs_prior_21_90d",
                "deviation_magnitude": 0.0,
                "confidence": 0.0,
                "evidence_source": "INSUFFICIENT_DATA",
                "explanation": (
                    f"Sustained drift requires >=3 recent (got {len(recent)}) and "
                    f">={self.min_personal_txns} baseline (got {len(slow)}) transactions."
                ),
            }

        recent_med = float(np.median([x[2] for x in recent]))
        slow_med = float(np.median([x[2] for x in slow]))
        amt_shift_ratio = recent_med / max(slow_med, 1.0)

        recent_rate = len(recent) / 21.0
        slow_span = max((recent_cutoff - slow[0][0]).total_seconds() / 86400.0, 21.0)
        slow_rate = len(slow) / slow_span
        freq_shift_ratio = recent_rate / max(slow_rate, 0.05)

        rec_cp: Counter[str] = Counter()
        slow_cp: Counter[str] = Counter()
        rec_ctry: Counter[str] = Counter()
        slow_ctry: Counter[str] = Counter()
        rec_ch: Counter[str] = Counter()
        slow_ch: Counter[str] = Counter()
        for _, txn, _ in recent:
            d = _resolve_direction(txn, owned_account_ids)
            cp = _normalize_beneficiary(txn, d, owned_account_ids, ownership_aliases)
            c = _resolve_country(txn, d)
            ch = _resolve_channel(txn)
            if cp:
                rec_cp[cp] += 1
            if c:
                rec_ctry[c] += 1
            if ch:
                rec_ch[ch] += 1
        for _, txn, _ in slow:
            d = _resolve_direction(txn, owned_account_ids)
            cp = _normalize_beneficiary(txn, d, owned_account_ids, ownership_aliases)
            c = _resolve_country(txn, d)
            ch = _resolve_channel(txn)
            if cp:
                slow_cp[cp] += 1
            if c:
                slow_ctry[c] += 1
            if ch:
                slow_ch[ch] += 1

        cp_tvd = _total_variation_distance(rec_cp, slow_cp)
        ctry_tvd = _total_variation_distance(rec_ctry, slow_ctry)
        ch_tvd = _total_variation_distance(rec_ch, slow_ch)
        hhi_shift = abs(_hhi(rec_cp) - _hhi(slow_cp))

        drift_score = max(
            (amt_shift_ratio - 1.0) if amt_shift_ratio > 2.0 else 0.0,
            (freq_shift_ratio - 1.0) if freq_shift_ratio > 2.0 else 0.0,
            cp_tvd * 2.0,
            ctry_tvd * 2.5,
            ch_tvd * 1.5,
        )
        if amt_shift_ratio >= 3.0 or freq_shift_ratio >= 3.0 or ctry_tvd >= 0.50:
            level = "HIGH"
        elif amt_shift_ratio >= 2.0 or freq_shift_ratio >= 2.0 or cp_tvd >= 0.60 or ctry_tvd >= 0.25:
            level = "MODERATE"
        else:
            level = "LOW"

        return {
            "level": level,
            "observed_value": round(recent_med, 2),
            "historical_baseline": round(slow_med, 2),
            "amount_shift_ratio": round(amt_shift_ratio, 2),
            "frequency_shift_ratio": round(freq_shift_ratio, 2),
            "beneficiary_tvd": round(cp_tvd, 4),
            "beneficiary_hhi_shift": round(hhi_shift, 4),
            "country_tvd": round(ctry_tvd, 4),
            "channel_tvd": round(ch_tvd, 4),
            "sample_count": len(recent) + len(slow),
            "comparison_window": "recent_21d_vs_prior_21_90d",
            "deviation_magnitude": round(drift_score, 2),
            "confidence": round(min(1.0, (len(recent) / 6.0) * (len(slow) / 15.0)), 4),
            "evidence_source": "PERSONAL",
            "explanation": (
                f"Recent 21d (n={len(recent)}, med INR {recent_med:,.0f}) vs prior 21-90d (n={len(slow)}, med INR {slow_med:,.0f}): "
                f"amt_shift={amt_shift_ratio:.2f}x, freq_shift={freq_shift_ratio:.2f}x, ctry_tvd={ctry_tvd:.2f}, cp_tvd={cp_tvd:.2f}."
            ),
        }

    @staticmethod
    def _derive_interaction_tags(
        *,
        amount_deviation: dict[str, Any],
        frequency_deviation: dict[str, Any],
        beneficiary_novelty: dict[str, Any],
        country_novelty: dict[str, Any],
        channel_novelty: dict[str, Any],
        dormancy_change: dict[str, Any],
        drift_signal: dict[str, Any],
        target_country: str | None,
    ) -> list[str]:
        tags: list[str] = []
        amt_hi = amount_deviation.get("level") in ("HIGH", "MODERATE")
        freq_hi = frequency_deviation.get("level") in ("HIGH", "MODERATE")
        cp_new = beneficiary_novelty.get("is_first_time") is True
        cp_fam = beneficiary_novelty.get("is_first_time") is False
        ctry_new = country_novelty.get("is_new_country") is True
        ch_new = channel_novelty.get("is_new_channel") is True
        dorm_hi = dormancy_change.get("level") in ("HIGH", "MODERATE")

        if amt_hi and cp_fam and not ctry_new:
            tags.append("UNUSUAL_AMOUNT_TO_FAMILIAR_BENEFICIARY")
        if not amt_hi and cp_new:
            tags.append("NORMAL_AMOUNT_TO_UNFAMILIAR_BENEFICIARY")
        if cp_new and ctry_new:
            tags.append("NEW_BENEFICIARY_AND_NEW_COUNTRY")
        if amt_hi and cp_new and ctry_new:
            tags.append("HIGH_VALUE_NEW_CORRIDOR_BENEFICIARY")
        if freq_hi:
            tags.append("SUDDEN_TRANSACTION_BURST")
        if dorm_hi and (amt_hi or freq_hi or cp_new):
            tags.append("DORMANT_REACTIVATION_ANOMALY")
        if ch_new and amt_hi:
            tags.append("NEW_CHANNEL_HIGH_VALUE")
        if drift_signal.get("level") in ("HIGH", "MODERATE"):
            tags.append("SUSTAINED_BEHAVIOURAL_DRIFT")
        if cp_fam and target_country and not ctry_new and not amt_hi and not freq_hi:
            tags.append("WITHIN_PERSONAL_BASELINE")
        return tags
