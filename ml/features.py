from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np

from detection.fx_rates import convert_to_inr
from detection.jurisdiction_risk import is_foreign_country
from graph.graph_builder import EXCLUDED_NON_SETTLED_STATUSES, REVERSAL_TXN_TYPES, parse_timestamp_strict

FEATURE_SCHEMA_VERSION = "2026.3"
FEATURE_SCHEMA_VERSION_V2 = "2026.4"

FEATURE_NAMES = [
    "amount",
    "amount_to_median_ratio",
    "amount_mad_zscore",
    "rolling_count_24h",
    "rolling_amount_24h",
    "rolling_count_7d",
    "rolling_amount_7d",
    "rolling_count_30d",
    "rolling_amount_30d",
    "unique_counterparties_30d",
    "new_counterparties_ratio_30d",
    "velocity_txns_per_day",
    "hour_sin",
    "hour_cos",
    "day_of_week",
    "inflow_outflow_ratio",
    "is_cross_border",
    "cash_txn_ratio_30d",
    "channel_diversity_30d",
    "dormancy_gap_days",
]

FEATURE_NAMES_V2 = [
    "amount_log_inr",
    "amount_to_median_ratio",
    "amount_mad_zscore",
    "rolling_count_24h",
    "velocity_ratio_24h_to_30d",
    "rolling_count_7d",
    "amount_7d_to_30d_ratio",
    "rolling_count_30d",
    "rolling_amount_30d_log_inr",
    "unique_counterparties_30d",
    "new_counterparties_ratio_30d",
    "velocity_txns_per_day",
    "hour_sin",
    "hour_cos",
    "day_of_week",
    "inflow_outflow_ratio",
    "is_cross_border",
    "cash_txn_ratio_30d",
    "channel_diversity_30d",
    "dormancy_gap_days",
    "burst_concentration_ratio",
]


def _parse_iso(ts: str | datetime | None) -> datetime | None:
    """Strictly parses ISO timestamp without fabricating datetime.now()."""
    return parse_timestamp_strict(ts)


def _amount_in_inr(txn: dict[str, Any]) -> tuple[float, bool]:
    amt = txn.get("amount") or 0.0
    curr = str(txn.get("currency") or "INR").strip().upper()
    amt_inr, ok = convert_to_inr(amt, curr)
    if ok and amt_inr is not None:
        return float(amt_inr), True
    return 0.0, False


def _direction_for_accounts(txn: dict[str, Any], owned_account_ids: set[str] | None) -> str:
    if not owned_account_ids:
        ttype = str(txn.get("txn_type") or "").strip().lower()
        return "inflow" if ttype == "credit" else ("outflow" if ttype == "debit" else "unknown")
    fa = str(txn.get("from_account_id") or "").strip()
    ta = str(txn.get("to_account_id") or "").strip()
    acc_id = str(txn.get("account_id") or "").strip()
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
    if acc_id in owned_account_ids:
        return "inflow" if ttype == "credit" else ("outflow" if ttype == "debit" else "unknown")
    return "unknown"


def _counterparty_for_accounts(txn: dict[str, Any], owned_account_ids: set[str] | None) -> str:
    if owned_account_ids:
        direction = _direction_for_accounts(txn, owned_account_ids)
        fa = str(txn.get("from_account_id") or "").strip()
        ta = str(txn.get("to_account_id") or "").strip()
        if direction == "inflow" and fa and fa not in owned_account_ids:
            return fa
        if direction == "outflow" and ta and ta not in owned_account_ids:
            return ta
    return str(txn.get("counterparty") or txn.get("to_account_id") or txn.get("from_account_id") or "").strip()


def compute_transaction_feature_dict(
    target_txn: dict[str, Any],
    historical_txns: list[dict[str, Any]],
    as_of_time: str | datetime | None = None,
    owned_account_ids: set[str] | None = None,
) -> dict[str, float]:
    """
    Extracts deterministic FX-normalized and ownership-aware features for a transaction
    strictly against its prior transaction history up to as_of_time.
    """
    target_ts = _parse_iso(target_txn.get("timestamp"))
    if target_ts is None:
        raise ValueError(f"Transaction {target_txn.get('txn_id')} has missing or invalid timestamp")

    as_of_dt = _parse_iso(as_of_time) if as_of_time else target_ts
    effective_upper = min(target_ts, as_of_dt) if as_of_dt else target_ts
    target_amount_inr, target_fx_ok = _amount_in_inr(target_txn)

    # Filter strictly to valid-timestamp transactions occurring BEFORE target transaction
    strictly_prior: list[tuple[datetime, dict[str, Any], float]] = []
    seen_prior_ids: set[str] = set()
    for t in historical_txns:
        if not isinstance(t, dict):
            continue
        tid = str(t.get("txn_id") or "").strip()
        if tid and tid in seen_prior_ids:
            continue
        if tid:
            seen_prior_ids.add(tid)
        status_u = str(t.get("status") or "SETTLED").strip().upper()
        trans_type_u = str(t.get("transaction_type") or "").strip().upper()
        if status_u in EXCLUDED_NON_SETTLED_STATUSES or trans_type_u in REVERSAL_TXN_TYPES:
            continue
        t_dt = _parse_iso(t.get("timestamp"))
        if t_dt is None:
            continue
        if t_dt < effective_upper:
            p_inr, p_fx_ok = _amount_in_inr(t)
            if p_fx_ok:
                strictly_prior.append((t_dt, t, p_inr))

    prior_amounts = [amt_i for _, _, amt_i in strictly_prior] if strictly_prior else []
    if prior_amounts and target_fx_ok:
        median_amount = float(np.median(prior_amounts))
        mad = float(np.median(np.abs(np.array(prior_amounts) - median_amount)))
        # Prevent MAD collapse on uniform small payments (minimum 20% of median or INR 1,000)
        mad = max(mad, 0.20 * median_amount, 1000.0)
        amount_to_median_ratio = target_amount_inr / (median_amount + 1e-4)
        amount_mad_zscore = (target_amount_inr - median_amount) / (1.4826 * mad + 1e-4)
    else:
        amount_to_median_ratio = 1.0
        amount_mad_zscore = 0.0

    window_24h = target_ts - timedelta(hours=24)
    window_7d = target_ts - timedelta(days=7)
    window_30d = target_ts - timedelta(days=30)

    txns_24h = [(t, a) for dt, t, a in strictly_prior if dt >= window_24h]
    txns_7d = [(t, a) for dt, t, a in strictly_prior if dt >= window_7d]
    txns_30d = [(t, a) for dt, t, a in strictly_prior if dt >= window_30d]

    rolling_count_24h = float(len(txns_24h))
    rolling_amount_24h = float(sum(a for _, a in txns_24h))
    rolling_count_7d = float(len(txns_7d))
    rolling_amount_7d = float(sum(a for _, a in txns_7d))
    rolling_count_30d = float(len(txns_30d))
    rolling_amount_30d = float(sum(a for _, a in txns_30d))

    cps_30d = [
        cp for t, _ in txns_30d
        if (cp := _counterparty_for_accounts(t, owned_account_ids))
    ]
    unique_cps_30d = float(len(set(cps_30d)))

    prior_txns = [t for dt, t, _ in strictly_prior if dt < window_30d]
    prior_cps = {
        cp for t in prior_txns
        if (cp := _counterparty_for_accounts(t, owned_account_ids))
    }
    new_cps_count = sum(1 for cp in set(cps_30d) if cp not in prior_cps)
    new_cps_ratio = (new_cps_count / unique_cps_30d) if unique_cps_30d > 0 else 0.0

    velocity_txns_per_day = rolling_count_7d / 7.0
    rate_30d_per_day = rolling_count_30d / 30.0
    velocity_ratio_24h_to_30d = (
        rolling_count_24h / max(rate_30d_per_day, 1.0)
        if rolling_count_30d >= 3
        else min(rolling_count_24h, 2.0)
    )
    amount_7d_to_30d_ratio = (
        (rolling_amount_7d / rolling_amount_30d)
        if rolling_amount_30d > 0.0
        else 0.0
    )
    burst_concentration_ratio = (
        (rolling_amount_24h + target_amount_inr) / max(rolling_amount_30d + target_amount_inr, 1.0)
    )

    hour = target_ts.hour + target_ts.minute / 60.0
    hour_sin = math.sin(2 * math.pi * hour / 24.0)
    hour_cos = math.cos(2 * math.pi * hour / 24.0)
    day_of_week = float(target_ts.weekday())

    credits_30d = sum(a for t, a in txns_30d if _direction_for_accounts(t, owned_account_ids) == "inflow")
    debits_30d = sum(a for t, a in txns_30d if _direction_for_accounts(t, owned_account_ids) == "outflow")
    if debits_30d > 0:
        inflow_outflow_ratio = min(credits_30d / debits_30d, 10.0)
    elif credits_30d > 0:
        inflow_outflow_ratio = 2.0
    else:
        inflow_outflow_ratio = 0.0

    is_cross_border = 1.0 if (
        is_foreign_country(target_txn.get("destination_country") or target_txn.get("country"))
        or is_foreign_country(target_txn.get("origin_country"))
    ) else 0.0

    cash_30d = sum(
        1 for t, _ in txns_30d
        if "CASH" in str(t.get("channel") or "").upper() or "CASH" in str(t.get("transaction_type") or "").upper()
    )
    cash_txn_ratio_30d = (cash_30d / len(txns_30d)) if txns_30d else 0.0

    channels_30d = {str(t.get("channel") or "ONLINE").upper() for t, _ in txns_30d}
    channel_diversity_30d = float(len(channels_30d))

    if strictly_prior:
        latest_prior_dt = max(dt for dt, _, _ in strictly_prior)
        dormancy_gap_days = max((target_ts - latest_prior_dt).total_seconds() / 86400.0, 0.0)
    else:
        dormancy_gap_days = 0.0

    return {
        "amount": round(target_amount_inr, 2),
        "amount_log_inr": round(math.log1p(max(target_amount_inr, 0.0)), 4),
        "amount_to_median_ratio": round(min(amount_to_median_ratio, 100.0), 4),
        "amount_mad_zscore": round(max(min(amount_mad_zscore, 50.0), -20.0), 4),
        "rolling_count_24h": rolling_count_24h,
        "rolling_amount_24h": round(rolling_amount_24h, 2),
        "velocity_ratio_24h_to_30d": round(min(velocity_ratio_24h_to_30d, 20.0), 4),
        "rolling_count_7d": rolling_count_7d,
        "rolling_amount_7d": round(rolling_amount_7d, 2),
        "amount_7d_to_30d_ratio": round(min(max(amount_7d_to_30d_ratio, 0.0), 1.0), 4),
        "rolling_count_30d": rolling_count_30d,
        "rolling_amount_30d": round(rolling_amount_30d, 2),
        "rolling_amount_30d_log_inr": round(math.log1p(max(rolling_amount_30d, 0.0)), 4),
        "unique_counterparties_30d": unique_cps_30d,
        "new_counterparties_ratio_30d": round(new_cps_ratio, 4),
        "velocity_txns_per_day": round(velocity_txns_per_day, 4),
        "hour_sin": round(hour_sin, 4),
        "hour_cos": round(hour_cos, 4),
        "day_of_week": day_of_week,
        "inflow_outflow_ratio": round(inflow_outflow_ratio, 4),
        "is_cross_border": is_cross_border,
        "cash_txn_ratio_30d": round(cash_txn_ratio_30d, 4),
        "channel_diversity_30d": channel_diversity_30d,
        "dormancy_gap_days": round(dormancy_gap_days, 2),
        "burst_concentration_ratio": round(min(max(burst_concentration_ratio, 0.0), 1.0), 4),
        "fx_supported": 1.0 if target_fx_ok else 0.0,
    }


def extract_transaction_features(
    target_txn: dict[str, Any],
    historical_txns: list[dict[str, Any]],
    as_of_time: str | datetime | None = None,
    owned_account_ids: set[str] | None = None,
) -> tuple[np.ndarray, dict[str, float]]:
    """v1 (20-feature) compatible extraction backed by FX-normalized and ownership-aware computation."""
    features_dict = compute_transaction_feature_dict(
        target_txn, historical_txns, as_of_time=as_of_time, owned_account_ids=owned_account_ids
    )
    vec = np.array([features_dict[name] for name in FEATURE_NAMES], dtype=np.float64)
    return vec, features_dict


def extract_transaction_features_v2(
    target_txn: dict[str, Any],
    historical_txns: list[dict[str, Any]],
    as_of_time: str | datetime | None = None,
    owned_account_ids: set[str] | None = None,
) -> tuple[np.ndarray, dict[str, float]]:
    """v2 (2026.4) scale-invariant 21-feature vector with FX normalization & ownership awareness."""
    features_dict = compute_transaction_feature_dict(
        target_txn, historical_txns, as_of_time=as_of_time, owned_account_ids=owned_account_ids
    )
    vec = np.array([features_dict[name] for name in FEATURE_NAMES_V2], dtype=np.float64)
    return vec, features_dict


def build_validated_feature_matrix(
    transactions: list[dict[str, Any]],
    as_of_time: str | datetime | None = None,
    owned_account_ids: set[str] | None = None,
    schema_version: str = FEATURE_SCHEMA_VERSION,
) -> tuple[np.ndarray, list[dict[str, float]], list[str], dict[str, Any]]:
    """
    Deduplicates and validates transactions (excluding missing/invalid timestamps,
    non-positive amounts, and non-settled reversals/pending items) before building
    the chronological feature matrix.
    """
    feature_list = FEATURE_NAMES_V2 if schema_version == FEATURE_SCHEMA_VERSION_V2 else FEATURE_NAMES
    extractor = extract_transaction_features_v2 if schema_version == FEATURE_SCHEMA_VERSION_V2 else extract_transaction_features

    seen_ids: set[str] = set()
    valid_items: list[tuple[datetime, dict[str, Any]]] = []
    skipped_invalid_ts = 0
    skipped_duplicates = 0
    skipped_non_settled = 0
    skipped_unsupported_fx = 0

    as_of_dt = _parse_iso(as_of_time) if as_of_time else None

    for txn in transactions:
        if not isinstance(txn, dict):
            continue
        tid = str(txn.get("txn_id") or txn.get("id") or "").strip()
        if tid and tid in seen_ids:
            skipped_duplicates += 1
            continue
        if tid:
            seen_ids.add(tid)

        status_u = str(txn.get("status") or "SETTLED").strip().upper()
        trans_type_u = str(txn.get("transaction_type") or "").strip().upper()
        if status_u in EXCLUDED_NON_SETTLED_STATUSES or trans_type_u in REVERSAL_TXN_TYPES:
            skipped_non_settled += 1
            continue

        dt = _parse_iso(txn.get("timestamp"))
        if dt is None:
            skipped_invalid_ts += 1
            continue
        if as_of_dt is not None and dt > as_of_dt:
            continue

        try:
            amt = float(txn.get("amount") or 0.0)
        except Exception:
            continue
        if not math.isfinite(amt) or amt <= 0.0:
            continue

        _, fx_ok = _amount_in_inr(txn)
        if not fx_ok:
            skipped_unsupported_fx += 1
            continue

        valid_items.append((dt, txn))

    valid_items.sort(key=lambda pair: (pair[0], str(pair[1].get("txn_id") or "")))
    sorted_txns = [pair[1] for pair in valid_items]

    # Exact strictly-prior count for each sorted transaction (t_dt < target_dt, deduplicated & settled)
    strictly_prior_counts: list[int] = []
    distinct_ts_prefix = 0
    for idx, (dt_i, _) in enumerate(valid_items):
        if idx == 0 or dt_i > valid_items[idx - 1][0]:
            distinct_ts_prefix = idx
        strictly_prior_counts.append(distinct_ts_prefix)

    matrix: list[np.ndarray] = []
    dict_list: list[dict[str, float]] = []
    txn_ids: list[str] = []

    for idx, txn in enumerate(sorted_txns):
        history = sorted_txns[:idx]
        vec, feat_dict = extractor(txn, history, as_of_time=as_of_time, owned_account_ids=owned_account_ids)
        matrix.append(vec)
        dict_list.append(feat_dict)
        txn_ids.append(str(txn.get("txn_id") or f"TXN_{idx}"))

    meta = {
        "valid_count": len(sorted_txns),
        "skipped_invalid_timestamp": skipped_invalid_ts,
        "skipped_duplicates": skipped_duplicates,
        "skipped_non_settled": skipped_non_settled,
        "skipped_unsupported_fx": skipped_unsupported_fx,
        "schema_version": schema_version,
        "strictly_prior_counts": strictly_prior_counts,
    }

    if not matrix:
        return np.empty((0, len(feature_list)), dtype=np.float64), [], [], meta

    return np.vstack(matrix), dict_list, txn_ids, meta


def build_dataset_feature_matrix(
    transactions: list[dict[str, Any]],
    as_of_time: str | datetime | None = None,
) -> tuple[np.ndarray, list[dict[str, float]], list[str]]:
    """Backward-compatible 3-tuple wrapper around build_validated_feature_matrix."""
    X, dict_list, txn_ids, _ = build_validated_feature_matrix(transactions, as_of_time=as_of_time)
    return X, dict_list, txn_ids
