from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from graph.graph_builder import parse_timestamp_strict
from detection.purpose_normalizer import normalize_purpose
from .contracts import AnalysisSnapshot


def canonical_json(obj: Any) -> str:
    """Produces deterministic canonical JSON string: sorted keys, no whitespace, standard float formatting."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def compute_sha256(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def create_analysis_snapshot(
    alert_payload: dict[str, Any],
    enrichment: dict[str, Any] | None = None,
    as_of_time: str | None = None,
) -> AnalysisSnapshot:
    """
    Builds a frozen, deterministic analysis snapshot representing all available
    verified database knowledge at the time of analysis.
    - NEVER replaces missing or invalid timestamps with current time (`as_of`).
    - Deduplicates transactions by `txn_id`.
    - Excludes untrusted caller-supplied `alert_type` / `pattern` from the detection snapshot.
    """
    as_of = as_of_time or datetime.now(timezone.utc).isoformat()
    customer_id = str(alert_payload.get("customer_id") or "")
    enrichment = enrichment or alert_payload.get("enrichment") or {}

    raw_txns = (
        enrichment.get("transactions")
        or enrichment.get("alert_window_transactions")
        or alert_payload.get("raw_transactions")
        or []
    )

    canonical_txns: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    duplicate_count = 0
    missing_timestamp_count = 0
    currencies: set[str] = set()

    for txn in raw_txns:
        if not isinstance(txn, dict):
            continue
        tid = str(txn.get("txn_id") or txn.get("id") or "").strip()
        if tid and tid in seen_ids:
            duplicate_count += 1
            continue
        if tid:
            seen_ids.add(tid)

        raw_ts = txn.get("timestamp")
        parsed_ts = parse_timestamp_strict(raw_ts)
        if parsed_ts is None:
            missing_timestamp_count += 1
            ts_str: str | None = None
        else:
            ts_str = parsed_ts.isoformat()

        curr = str(txn.get("currency") or "INR").strip().upper()
        currencies.add(curr)

        canonical_txns.append({
            "txn_id": tid,
            "account_id": str(txn.get("account_id") or "").strip(),
            "from_account_id": str(txn.get("from_account_id") or "").strip() or None,
            "to_account_id": str(txn.get("to_account_id") or "").strip() or None,
            "amount": round(float(txn.get("amount") or 0.0), 2),
            "currency": curr,
            "txn_type": str(txn.get("txn_type") or "debit").lower(),
            "transaction_type": str(txn.get("transaction_type") or "TRANSFER").upper(),
            "status": str(txn.get("status") or "SETTLED").upper(),
            "channel": str(txn.get("channel") or "ONLINE").upper(),
            "country": str(txn.get("country") or "").upper(),
            "origin_country": str(txn.get("origin_country") or "").upper() or None,
            "destination_country": str(txn.get("destination_country") or "").upper() or None,
            "timestamp": ts_str,
            "counterparty": str(txn.get("counterparty") or "").strip() or None,
            "purpose": str(txn.get("purpose") or "").strip() or None,
            "purpose_code": normalize_purpose(txn.get("purpose"), txn.get("purpose_code")),
            "reference_id": str(txn.get("reference_id") or "").strip() or None,
            "reversal_reference_id": str(txn.get("reversal_reference_id") or "").strip() or None,
            "metadata_json": txn.get("metadata_json") if isinstance(txn.get("metadata_json"), dict) else {},
        })

    # Sort deterministically: valid timestamps first, None timestamps last, then txn_id
    canonical_txns.sort(key=lambda t: (t["timestamp"] is None, t["timestamp"] or "", t["txn_id"]))

    txn_meta = alert_payload.get("transactions") or {}
    time_window_days = int(txn_meta.get("time_window_days") or enrichment.get("lookback_days") or 365)

    customer_profile = enrichment.get("customer_profile") or {
        "customer_id": customer_id,
        "occupation": alert_payload.get("customer_profile"),
    }

    data_quality = {
        "duplicate_count": duplicate_count,
        "missing_timestamp_count": missing_timestamp_count,
        "currencies_observed": sorted(currencies),
        "currency_mismatch_without_fx": len(currencies) > 1,
    }

    payload_for_hashing = {
        "customer_id": customer_id,
        "as_of_time": as_of,
        "time_window_days": time_window_days,
        "customer_profile": customer_profile,
        "transactions": canonical_txns,
    }

    canonical_repr = canonical_json(payload_for_hashing)
    snapshot_hash = compute_sha256(canonical_repr)

    valid_ts_txns = [t for t in canonical_txns if t["timestamp"] is not None]
    start_time = valid_ts_txns[0]["timestamp"] if valid_ts_txns else None
    end_time = valid_ts_txns[-1]["timestamp"] if valid_ts_txns else None

    return AnalysisSnapshot(
        snapshot_id=f"SNAP_{uuid4().hex[:12]}",
        as_of_time=as_of,
        customer_id=customer_id,
        time_window_days=time_window_days,
        start_time=start_time,
        end_time=end_time,
        transaction_count=len(canonical_txns),
        transactions=canonical_txns,
        customer_profile=customer_profile,
        data_quality=data_quality,
        snapshot_hash=snapshot_hash,
    )
