from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from typing import Any

import networkx as nx

from detection.purpose_normalizer import normalize_purpose

EXCLUDED_NON_SETTLED_STATUSES = {"PENDING", "REVERSED", "FAILED", "CANCELLED", "VOID", "REJECTED"}
REVERSAL_TXN_TYPES = {"REVERSAL", "REFUND", "CHARGEBACK"}
INVALID_ENTITY_TOKENS = {"", "NONE", "NULL", "UNKNOWN", "N/A", "NA", "UNSPECIFIED"}


def parse_timestamp_strict(val: Any) -> datetime | None:
    """
    Strictly parses ISO-8601 or datetime values into timezone-aware UTC datetime.
    NEVER fabricates datetime.now() on missing or invalid input.
    """
    if val is None:
        return None
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc)

    raw = str(val).strip()
    if not raw or raw.upper() in INVALID_ENTITY_TOKENS:
        return None
    # Require at least a date-like YYYY-MM-DD prefix
    if len(raw) < 10:
        return None
    try:
        normalized = raw.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _clean_entity(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s.upper() in INVALID_ENTITY_TOKENS:
        return None
    return s


def _normalize_country(val: Any) -> str:
    s = str(val or "").strip().upper()
    if not s or s in INVALID_ENTITY_TOKENS:
        return ""
    if s in ("INDIA", "IND"):
        return "IN"
    if s in ("UNITED ARAB EMIRATES", "DUBAI", "ABU DHABI", "UAE", "AE"):
        return "AE"
    if s in ("UNITED STATES", "USA"):
        return "US"
    if s in ("UNITED KINGDOM", "UK"):
        return "GB"
    return s


@dataclass
class ValidatedTransactionGraph:
    graph: nx.MultiDiGraph
    settled_transactions: list[dict[str, Any]]
    excluded_transactions: list[dict[str, Any]] = field(default_factory=list)
    data_completeness: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    was_truncated: bool = False


def build_validated_transaction_graph(
    transactions: list[dict[str, Any]],
    accounts: list[dict[str, Any]] | None = None,
    max_transactions: int = 5000,
) -> ValidatedTransactionGraph:
    """
    Constructs a verified NetworkX MultiDiGraph from transaction records.
    - Never fabricates fake counterparties (e.g. CP_xxxx) or fake timestamps.
    - Deduplicates by txn_id.
    - Separates settled flows from pending/reversed/failed/incomplete transactions.
    - Preserves multiple transactions between the same endpoints as parallel edges.
    """
    G = nx.MultiDiGraph()

    known_accounts: dict[str, dict[str, Any]] = {}
    for acc in accounts or []:
        aid = _clean_entity(acc.get("account_id"))
        if aid:
            known_accounts[aid] = acc
            G.add_node(
                aid,
                node_type="ACCOUNT",
                account_id=aid,
                customer_id=acc.get("customer_id"),
                account_type=acc.get("account_type"),
                country=_normalize_country(acc.get("country")) or "UNSPECIFIED",
                currency=str(acc.get("currency") or "INR").upper(),
                account_status=str(acc.get("account_status") or "ACTIVE").upper(),
                is_internal_account=True,
            )

    seen_txn_ids: set[str] = set()
    duplicate_txn_ids: list[str] = []
    invalid_timestamp_txns: list[str] = []
    invalid_amount_txns: list[str] = []
    missing_identity_txns: list[str] = []
    pending_txns: list[str] = []
    reversed_txns: list[str] = []
    failed_txns: list[str] = []
    self_loop_txns: list[str] = []
    missing_currency_txns: list[str] = []
    currencies_seen: set[str] = set()

    parsed_valid: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    reversal_targets: set[str] = set()

    # Pass 1: identify reversal targets referenced by reversal_reference_id
    for txn in transactions:
        if not isinstance(txn, dict):
            continue
        rev_ref = _clean_entity(txn.get("reversal_reference_id"))
        status_u = str(txn.get("status") or "SETTLED").strip().upper()
        ttype_u = str(txn.get("transaction_type") or txn.get("txn_type") or "").strip().upper()
        if rev_ref and (status_u == "REVERSED" or ttype_u in REVERSAL_TXN_TYPES):
            reversal_targets.add(rev_ref)

    # Pass 2: validate each transaction
    for idx, txn in enumerate(transactions):
        if not isinstance(txn, dict):
            continue

        txn_id = _clean_entity(txn.get("txn_id") or txn.get("id"))
        if not txn_id:
            excluded.append({"reason": "MISSING_TXN_ID", "index": idx})
            continue

        if txn_id in seen_txn_ids:
            duplicate_txn_ids.append(txn_id)
            excluded.append({"txn_id": txn_id, "reason": "DUPLICATE_TXN_ID"})
            continue
        seen_txn_ids.add(txn_id)

        ts_dt = parse_timestamp_strict(txn.get("timestamp"))
        if ts_dt is None:
            invalid_timestamp_txns.append(txn_id)
            excluded.append({"txn_id": txn_id, "reason": "MISSING_OR_INVALID_TIMESTAMP"})
            continue

        try:
            amount = float(txn.get("amount"))
            if not math.isfinite(amount) or amount <= 0.0:
                raise ValueError("non-positive amount")
        except Exception:
            invalid_amount_txns.append(txn_id)
            excluded.append({"txn_id": txn_id, "reason": "INVALID_OR_NON_POSITIVE_AMOUNT"})
            continue

        raw_currency = _clean_entity(txn.get("currency"))
        if raw_currency:
            currency = raw_currency.upper()
        else:
            currency = "UNSPECIFIED"
            missing_currency_txns.append(txn_id)
        currencies_seen.add(currency)

        status_u = str(txn.get("status") or "SETTLED").strip().upper()
        ttype_raw = str(txn.get("txn_type") or "").strip().lower()
        trans_type_u = str(txn.get("transaction_type") or "").strip().upper()
        ref_id = _clean_entity(txn.get("reference_id"))

        if status_u == "PENDING":
            pending_txns.append(txn_id)
            excluded.append({"txn_id": txn_id, "reason": "PENDING_STATUS"})
            continue
        if status_u == "REVERSED" or trans_type_u in REVERSAL_TXN_TYPES or txn_id in reversal_targets or (ref_id and ref_id in reversal_targets):
            reversed_txns.append(txn_id)
            excluded.append({"txn_id": txn_id, "reason": "REVERSED_OR_REFUNDED"})
            continue
        if status_u in EXCLUDED_NON_SETTLED_STATUSES:
            failed_txns.append(txn_id)
            excluded.append({"txn_id": txn_id, "reason": f"NON_SETTLED_STATUS:{status_u}"})
            continue

        # Determine verified sender (u) and receiver (v)
        from_acc = _clean_entity(txn.get("from_account_id"))
        to_acc = _clean_entity(txn.get("to_account_id"))
        account_id = _clean_entity(txn.get("account_id"))
        counterparty = _clean_entity(txn.get("counterparty"))

        sender: str | None = None
        receiver: str | None = None

        if from_acc and to_acc:
            sender, receiver = from_acc, to_acc
        elif from_acc and counterparty and not to_acc:
            sender, receiver = from_acc, counterparty
        elif to_acc and counterparty and not from_acc:
            sender, receiver = counterparty, to_acc
        elif account_id and counterparty:
            if ttype_raw == "credit" or trans_type_u in ("CREDIT", "EXTERNAL_DEPOSIT"):
                sender, receiver = counterparty, account_id
            elif ttype_raw == "debit" or trans_type_u in ("DEBIT", "EXTERNAL_WITHDRAWAL", "INTERNAL_TRANSFER", "DOMESTIC_TRANSFER", "INTERNATIONAL_TRANSFER", "TRANSFER"):
                sender, receiver = account_id, counterparty
            else:
                missing_identity_txns.append(txn_id)
                excluded.append({"txn_id": txn_id, "reason": f"AMBIGUOUS_DIRECTION:{ttype_raw or trans_type_u}"})
                continue
        else:
            missing_identity_txns.append(txn_id)
            excluded.append({"txn_id": txn_id, "reason": "MISSING_SENDER_OR_RECEIVER"})
            continue

        if sender == receiver:
            self_loop_txns.append(txn_id)

        country = _normalize_country(txn.get("country"))
        origin_country = _normalize_country(txn.get("origin_country") or (country if ttype_raw == "credit" else "")) or "UNSPECIFIED"
        destination_country = _normalize_country(txn.get("destination_country") or (country if ttype_raw != "credit" else "")) or "UNSPECIFIED"
        effective_country = country or (destination_country if destination_country != "UNSPECIFIED" else "") or origin_country

        parsed_valid.append({
            "txn_id": txn_id,
            "account_id": account_id or sender,
            "from_account_id": from_acc,
            "to_account_id": to_acc,
            "source": sender,
            "target": receiver,
            "counterparty": counterparty,
            "amount": round(amount, 2),
            "currency": currency,
            "timestamp_dt": ts_dt,
            "timestamp": ts_dt.isoformat(),
            "txn_type": ttype_raw or ("credit" if receiver == account_id else "debit"),
            "transaction_type": trans_type_u or ("EXTERNAL_DEPOSIT" if ttype_raw == "credit" else "EXTERNAL_WITHDRAWAL"),
            "channel": str(txn.get("channel") or "ONLINE").upper(),
            "status": status_u,
            "country": effective_country,
            "origin_country": origin_country,
            "destination_country": destination_country,
            "reference_id": ref_id,
            "reversal_reference_id": _clean_entity(txn.get("reversal_reference_id")),
            "source_system": str(txn.get("source_system") or "CORE_BANKING"),
            "purpose": txn.get("purpose"),
            "purpose_code": normalize_purpose(txn.get("purpose"), txn.get("purpose_code")),
            "metadata_json": dict(txn.get("metadata_json")) if isinstance(txn.get("metadata_json"), dict) else {},
        })

    # Chronological deterministic sort before truncation
    parsed_valid.sort(key=lambda item: (item["timestamp_dt"], item["txn_id"]))

    was_truncated = False
    if len(parsed_valid) > max_transactions:
        was_truncated = True
        parsed_valid = parsed_valid[-max_transactions:]

    for item in parsed_valid:
        u = item["source"]
        v = item["target"]

        for node_id in (u, v):
            if node_id not in G:
                is_acc = node_id in known_accounts or node_id.startswith("ACC_") or node_id == item["account_id"]
                G.add_node(
                    node_id,
                    node_type="ACCOUNT" if is_acc else "EXTERNAL_COUNTERPARTY",
                    account_id=node_id if is_acc else None,
                    is_internal_account=node_id in known_accounts,
                    country=item["origin_country"] if node_id == u else item["destination_country"],
                )

        G.add_edge(
            u,
            v,
            key=item["txn_id"],
            txn_id=item["txn_id"],
            source=u,
            target=v,
            amount=item["amount"],
            currency=item["currency"],
            timestamp=item["timestamp_dt"],
            timestamp_iso=item["timestamp"],
            txn_type=item["txn_type"],
            transaction_type=item["transaction_type"],
            channel=item["channel"],
            status=item["status"],
            country=item["country"],
            origin_country=item["origin_country"],
            destination_country=item["destination_country"],
            reference_id=item["reference_id"],
            purpose=item["purpose"],
            purpose_code=item["purpose_code"],
            metadata_json=item["metadata_json"],
        )

    real_currencies = sorted(c for c in currencies_seen if c != "UNSPECIFIED")
    currency_mismatch = len(real_currencies) > 1 or ("UNSPECIFIED" in currencies_seen and len(real_currencies) >= 1)

    limitations: list[str] = []
    if duplicate_txn_ids:
        limitations.append(f"Suppressed {len(duplicate_txn_ids)} duplicate transaction record(s) by txn_id.")
    if invalid_timestamp_txns:
        limitations.append(f"Excluded {len(invalid_timestamp_txns)} transaction(s) with missing or invalid timestamps from temporal graph analysis.")
    if invalid_amount_txns:
        limitations.append(f"Excluded {len(invalid_amount_txns)} transaction(s) with invalid or non-positive amounts.")
    if missing_identity_txns:
        limitations.append(f"Excluded {len(missing_identity_txns)} transaction(s) lacking verified sender/receiver identity; no synthetic counterparty nodes were created.")
    if pending_txns:
        limitations.append(f"Excluded {len(pending_txns)} pending transaction(s) from settled money-flow paths.")
    if reversed_txns:
        limitations.append(f"Excluded {len(reversed_txns)} reversed/refunded transaction(s) from settled money-flow paths.")
    if failed_txns:
        limitations.append(f"Excluded {len(failed_txns)} failed/cancelled transaction(s).")
    if currency_mismatch:
        limitations.append(
            f"Multiple or unspecified currencies observed ({', '.join(sorted(currencies_seen))}) without FX conversion rates; flows are isolated per currency and not aggregated cross-currency."
        )
    if was_truncated:
        limitations.append(f"Transaction input exceeded {max_transactions} safety limit; analyzed most recent {max_transactions} settled records.")

    completeness = {
        "total_input_records": len(transactions),
        "valid_settled_edges": len(parsed_valid),
        "excluded_count": len(excluded),
        "duplicate_count": len(duplicate_txn_ids),
        "invalid_timestamp_count": len(invalid_timestamp_txns),
        "invalid_amount_count": len(invalid_amount_txns),
        "missing_identity_count": len(missing_identity_txns),
        "pending_count": len(pending_txns),
        "reversed_count": len(reversed_txns),
        "failed_count": len(failed_txns),
        "self_loop_count": len(self_loop_txns),
        "missing_currency_count": len(missing_currency_txns),
        "currencies_observed": sorted(currencies_seen),
        "currency_mismatch_without_fx": currency_mismatch,
        "node_count": G.number_of_nodes(),
        "edge_count": G.number_of_edges(),
        "was_truncated": was_truncated,
        "limitations": limitations,
    }

    return ValidatedTransactionGraph(
        graph=G,
        settled_transactions=parsed_valid,
        excluded_transactions=excluded,
        data_completeness=completeness,
        limitations=limitations,
        was_truncated=was_truncated,
    )
