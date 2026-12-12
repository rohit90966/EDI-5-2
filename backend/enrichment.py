from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import logging
from typing import Any

from sqlalchemy import or_
from sqlalchemy.orm import Session

from detection.fx_rates import convert_to_inr
from detection.jurisdiction_risk import is_foreign_country, normalize_country_code
from graph.graph_builder import EXCLUDED_NON_SETTLED_STATUSES, REVERSAL_TXN_TYPES, parse_timestamp_strict
from .database import (
    Account,
    AccountOwnership,
    AlertRecord,
    Customer,
    KycRecord,
    SessionLocal,
    Transaction,
)

logger = logging.getLogger("aml.enrichment")


class CustomerNotFoundError(LookupError):
    """Raised when a requested customer_id does not exist in PostgreSQL."""


def _to_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _month_key(value: datetime) -> str:
    return value.strftime("%Y-%m")


def _dec_money(value: Any) -> Decimal:
    try:
        return Decimal(str(value or 0)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, TypeError, ValueError):
        return Decimal("0.00")


def classify_customer_direction(txn: Any, owned_account_ids: set[str]) -> str:
    """
    Determines cashflow direction strictly from verified account ownership rather than
    raw `txn_type` strings (which fail when an inbound transfer is recorded as the
    sender's debit row).
    Returns one of: 'inflow', 'outflow', 'internal_transfer', 'unknown'.
    """
    if isinstance(txn, dict):
        from_acc = str(txn.get("from_account_id") or "").strip()
        to_acc = str(txn.get("to_account_id") or "").strip()
        acc_id = str(txn.get("account_id") or "").strip()
        ttype = str(txn.get("txn_type") or "").strip().lower()
    else:
        from_acc = str(getattr(txn, "from_account_id", None) or "").strip()
        to_acc = str(getattr(txn, "to_account_id", None) or "").strip()
        acc_id = str(getattr(txn, "account_id", None) or "").strip()
        ttype = str(getattr(txn, "txn_type", None) or "").strip().lower()

    if from_acc or to_acc:
        from_in = bool(from_acc and from_acc in owned_account_ids)
        to_in = bool(to_acc and to_acc in owned_account_ids)
        if from_in and to_in:
            return "internal_transfer"
        if to_in and not from_in:
            return "inflow"
        if from_in and not to_in:
            return "outflow"
        return "unknown"

    if acc_id in owned_account_ids:
        if ttype == "credit":
            return "inflow"
        if ttype == "debit":
            return "outflow"
    return "unknown"


def _resolve_directional_counterparty(txn: Transaction, owned_account_ids: set[str], direction: str) -> str:
    from_acc = (txn.from_account_id or "").strip()
    to_acc = (txn.to_account_id or "").strip()
    raw_cp = (txn.counterparty or "").strip()
    if direction == "inflow":
        if from_acc and from_acc not in owned_account_ids:
            return from_acc
        return raw_cp
    if direction == "outflow":
        if to_acc and to_acc not in owned_account_ids:
            return to_acc
        return raw_cp
    return raw_cp or to_acc or from_acc


def _txn_to_dict(t: Transaction, owned_account_ids: set[str] | None = None) -> dict[str, Any]:
    ts_dt = parse_timestamp_strict(t.timestamp)
    curr = str(t.currency or "INR").upper()
    amt_float = float(_dec_money(t.amount))
    amt_inr, fx_ok = convert_to_inr(amt_float, curr)
    direction = classify_customer_direction(t, owned_account_ids) if owned_account_ids is not None else "unknown"
    meta = dict(t.metadata_json) if isinstance(getattr(t, "metadata_json", None), dict) else {}
    return {
        "txn_id": t.txn_id,
        "account_id": t.account_id,
        "from_account_id": t.from_account_id,
        "to_account_id": t.to_account_id,
        "amount": amt_float,
        "amount_inr": float(_dec_money(amt_inr)) if fx_ok and amt_inr is not None else None,
        "fx_supported": bool(fx_ok),
        "currency": curr,
        "txn_type": str(t.txn_type or "debit").lower(),
        "customer_direction": direction,
        "transaction_type": str(t.transaction_type or "TRANSFER").upper(),
        "channel": str(t.channel or "ONLINE").upper(),
        "status": str(t.status or "SETTLED").upper(),
        "country": str(t.country or "").upper(),
        "origin_country": str(t.origin_country or "").upper() or None,
        "destination_country": str(t.destination_country or "").upper() or None,
        "counterparty": t.counterparty,
        "originator_customer_id": meta.get("originator_customer_id"),
        "beneficiary_customer_id": meta.get("beneficiary_customer_id"),
        "reference_id": t.reference_id,
        "reversal_reference_id": t.reversal_reference_id,
        "source_system": t.source_system,
        "purpose": getattr(t, "purpose", None),
        "metadata_json": meta,
        "timestamp": _to_iso(ts_dt) if ts_dt else None,
        "is_demo": bool(getattr(t, "is_demo", False)),
    }


def _kyc_to_dict(k: KycRecord | None) -> dict[str, Any] | None:
    if k is None:
        return None
    return {
        "kyc_id": k.kyc_id,
        "customer_id": k.customer_id,
        "verification_status": k.verification_status,
        "verification_date": _to_iso(k.verification_date) if k.verification_date else None,
        "identity_document_type": k.identity_document_type,
        "identity_document_reference": k.identity_document_reference,
        "address_verification_status": k.address_verification_status,
        "source_of_funds": k.source_of_funds,
        "source_of_wealth": k.source_of_wealth,
        "beneficial_ownership_information": k.beneficial_ownership_information,
        "risk_assessment": k.risk_assessment,
        "last_reviewed_at": _to_iso(k.last_reviewed_at) if k.last_reviewed_at else None,
    }


def build_customer_readiness(
    customer_id: str,
    session: Session | None = None,
) -> dict[str, Any]:
    """
    Inspects PostgreSQL for customer, KYC, accounts, transactions, and counterparty data
    without fabricating any missing information.
    """
    if session is None:
        with SessionLocal() as own_session:
            return build_customer_readiness(customer_id, session=own_session)

    customer = session.get(Customer, customer_id)
    if customer is None:
        raise CustomerNotFoundError(f"Customer '{customer_id}' does not exist in PostgreSQL.")

    kyc = (
        session.query(KycRecord)
        .filter(KycRecord.customer_id == customer.customer_id)
        .order_by(KycRecord.last_reviewed_at.desc(), KycRecord.updated_at.desc())
        .first()
    )
    ownerships = (
        session.query(AccountOwnership)
        .filter(AccountOwnership.customer_id == customer.customer_id)
        .all()
    )
    owned_acc_ids = {o.account_id for o in ownerships}
    accounts = (
        session.query(Account)
        .filter(
            or_(
                Account.customer_id == customer.customer_id,
                Account.account_id.in_(owned_acc_ids) if owned_acc_ids else False,
            )
        )
        .all()
    )
    account_ids = [a.account_id for a in accounts]

    txns: list[Transaction] = []
    if account_ids:
        txns = (
            session.query(Transaction)
            .filter(
                or_(
                    Transaction.account_id.in_(account_ids),
                    Transaction.from_account_id.in_(account_ids),
                    Transaction.to_account_id.in_(account_ids),
                )
            )
            .order_by(Transaction.timestamp.asc())
            .all()
        )

    valid_ts_count = 0
    invalid_ts_count = 0
    missing_cp_count = 0
    settled_count = 0
    pending_or_reversed_count = 0
    currencies: set[str] = set()

    for t in txns:
        if parse_timestamp_strict(t.timestamp) is not None:
            valid_ts_count += 1
        else:
            invalid_ts_count += 1
        cp = (t.counterparty or "").strip()
        if not cp and not (t.from_account_id and t.to_account_id):
            missing_cp_count += 1
        st = str(t.status or "SETTLED").upper()
        tt = str(t.transaction_type or "").upper()
        if st in EXCLUDED_NON_SETTLED_STATUSES or tt in REVERSAL_TXN_TYPES:
            pending_or_reversed_count += 1
        else:
            settled_count += 1
        currencies.add(str(t.currency or "INR").upper())

    missing_items: list[str] = []
    if kyc is None:
        missing_items.append("No KYC verification record found in kyc_records.")
    elif str(kyc.verification_status).upper() != "VERIFIED":
        missing_items.append(f"KYC verification status is '{kyc.verification_status}' (not VERIFIED).")
    if not accounts:
        missing_items.append("Customer has no linked bank accounts.")
    if not txns:
        missing_items.append("Customer accounts have zero transaction history.")
    elif settled_count == 0:
        missing_items.append("All recorded transactions are pending, reversed, failed, or invalid.")
    if invalid_ts_count > 0:
        missing_items.append(f"{invalid_ts_count} transaction(s) have missing/invalid timestamps.")
    if missing_cp_count > 0:
        missing_items.append(f"{missing_cp_count} transaction(s) lack verified counterparty/account endpoints.")
    if len(currencies) > 1:
        missing_items.append(f"Multiple currencies ({', '.join(sorted(currencies))}) without FX conversion rates.")

    kyc_available = kyc is not None
    accounts_available = len(accounts) > 0
    txns_available = len(txns) > 0 and settled_count > 0
    cp_available = len(txns) > 0 and missing_cp_count < len(txns)
    graph_ready = accounts_available and settled_count > 0 and valid_ts_count > 0 and cp_available

    return {
        "customer_id": customer.customer_id,
        "customer_record_available": True,
        "kyc_available": kyc_available,
        "kyc_verification_status": kyc.verification_status if kyc else "MISSING",
        "accounts_available": accounts_available,
        "account_count": len(accounts),
        "transaction_history_available": txns_available,
        "total_transactions": len(txns),
        "settled_transactions": settled_count,
        "pending_or_reversed_transactions": pending_or_reversed_count,
        "invalid_timestamp_transactions": invalid_ts_count,
        "counterparty_data_available": cp_available,
        "missing_counterparty_transactions": missing_cp_count,
        "currencies_observed": sorted(currencies),
        "graph_analysis_ready": graph_ready,
        "missing_items": missing_items,
        "customer": {
            "customer_id": customer.customer_id,
            "full_name": customer.full_name or customer.name,
            "date_of_birth": customer.date_of_birth,
            "occupation": customer.occupation,
            "customer_type": customer.customer_type or "INDIVIDUAL",
            "declared_income": float(customer.declared_income if customer.declared_income is not None else customer.monthly_income),
            "risk_rating": customer.risk_rating,
            "is_demo": bool(getattr(customer, "is_demo", False)),
        },
        "kyc": _kyc_to_dict(kyc),
        "accounts": [
            {
                "account_id": a.account_id,
                "account_type": a.account_type,
                "currency": a.currency,
                "country": a.country,
                "account_status": a.account_status,
                "current_balance": float(a.current_balance) if getattr(a, "current_balance", None) is not None else None,
                "opened_date": _to_iso(a.opened_date) if a.opened_date else None,
                "is_joint": bool(a.is_joint),
            }
            for a in accounts
        ],
    }


def build_investigation_context(
    customer_id: str,
    alert_id: str | None = None,
    lookback_days: int = 365,
    session: Session | None = None,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
) -> dict[str, Any]:
    """
    Database-first investigation context builder:
    Fetches Customer, KYC, Accounts, Joint Ownerships, Transactions, Alerts,
    and 3-hop ego-network directly from PostgreSQL without user-supplied overrides.
    """
    if session is None:
        with SessionLocal() as own_session:
            return build_investigation_context(
                customer_id=customer_id,
                alert_id=alert_id,
                lookback_days=lookback_days,
                session=own_session,
                window_start=window_start,
                window_end=window_end,
            )

    readiness = build_customer_readiness(customer_id, session=session)
    customer_obj = readiness["customer"]
    accounts_list = readiness["accounts"]
    account_ids = [a["account_id"] for a in accounts_list]

    alert_record: AlertRecord | None = None
    if alert_id:
        alert_record = session.get(AlertRecord, alert_id)

    if not account_ids:
        return {
            "customer_found": True,
            "customer_profile": {
                **customer_obj,
                "name": customer_obj["full_name"],
                "monthly_income": customer_obj["declared_income"],
            },
            "kyc": readiness["kyc"],
            "accounts": accounts_list,
            "readiness": readiness,
            "alert_metadata": {
                "alert_id": alert_id,
                "upstream_category": alert_record.upstream_category if alert_record else None,
                "upstream_description": alert_record.upstream_description if alert_record else None,
                "source_system": alert_record.source_system if alert_record else None,
            },
            "lookback_days": lookback_days,
            "historical_avg": 0.0,
            "observed_months_count": 0,
            "deviation_percent": None,
            "num_counterparties": 0,
            "unique_counterparties_count": 0,
            "prior_counterparties_count": 0,
            "new_counterparties_count": 0,
            "new_counterparties": [],
            "has_prior_relationship": False,
            "date_range": [None, None],
            "transactions": [],
            "network_transactions": [],
            "alert_window_transactions": [],
            "alert_window_transaction_count": 0,
            "alert_window_total_inflow": 0.0,
            "dominant_destination_country": "IN",
            "currencies_observed": [],
        }

    all_customer_txns_orm = (
        session.query(Transaction)
        .filter(
            or_(
                Transaction.account_id.in_(account_ids),
                Transaction.from_account_id.in_(account_ids),
                Transaction.to_account_id.in_(account_ids),
            )
        )
        .order_by(Transaction.timestamp.asc())
        .all()
    )

    valid_dt_pairs_all: list[tuple[datetime, Transaction]] = []
    for t in all_customer_txns_orm:
        dt = parse_timestamp_strict(t.timestamp)
        if dt is not None:
            valid_dt_pairs_all.append((dt, t))

    now_utc = datetime.now(timezone.utc)
    if window_end is not None and window_end.tzinfo is None:
        window_end = window_end.replace(tzinfo=timezone.utc)
    if window_start is not None and window_start.tzinfo is None:
        window_start = window_start.replace(tzinfo=timezone.utc)
    alert_ts = (
        parse_timestamp_strict(alert_record.alert_timestamp)
        if alert_record and alert_record.alert_timestamp
        else None
    )
    reference_end = (
        window_end
        or alert_ts
        or max((dt for dt, _ in valid_dt_pairs_all), default=now_utc)
    )
    if reference_end.tzinfo is None:
        reference_end = reference_end.replace(tzinfo=timezone.utc)
    # Point-in-time boundary: strictly exclude transactions after reference_end
    valid_dt_pairs = [(dt, t) for dt, t in valid_dt_pairs_all if dt <= reference_end]

    # Alert window vs pre-window historical baseline (strictly separated so window_start never erases prior history)
    alert_window_days = 7
    alert_start = window_start if window_start is not None else (reference_end - timedelta(days=alert_window_days))
    if alert_start > reference_end:
        alert_start = reference_end

    baseline_lookback_start = alert_start - timedelta(days=max(int(lookback_days), 1))
    effective_lookback_start = min(baseline_lookback_start, alert_start)

    txns_in_lookback = [t for dt, t in valid_dt_pairs if effective_lookback_start <= dt <= reference_end]
    # Retain invalid-ts / raw transactions in raw list so detectors can explicitly report completeness caveats
    invalid_ts_txns = [t for t in all_customer_txns_orm if parse_timestamp_strict(t.timestamp) is None]

    def _is_settled_txn(t: Transaction) -> bool:
        return (
            str(t.status or "SETTLED").upper() not in EXCLUDED_NON_SETTLED_STATUSES
            and str(t.transaction_type or "").upper() not in REVERSAL_TXN_TYPES
        )

    settled_lookback = [t for t in txns_in_lookback if _is_settled_txn(t)]
    owned_acc_set = set(account_ids)

    alert_window_txns = [
        t for t in settled_lookback
        if (dt := parse_timestamp_strict(t.timestamp)) is not None and alert_start <= dt <= reference_end
    ]

    # Strictly pre-investigation baseline adequacy: only settled transactions strictly
    # BEFORE alert_start (never counting investigation-window or future transactions).
    prior_settled_pairs = [
        (dt, t) for dt, t in valid_dt_pairs
        if baseline_lookback_start <= dt < alert_start and _is_settled_txn(t)
    ]
    prior_txn_count = len(prior_settled_pairs)
    prior_history_span_days = (
        int((max(dt for dt, _ in prior_settled_pairs) - min(dt for dt, _ in prior_settled_pairs)).days)
        if prior_txn_count >= 2
        else 0
    )
    observed_prior_months = len({_month_key(dt) for dt, _ in prior_settled_pairs})
    # Strict duration floor (>= 21 days) prevents 1-day cross-month boundary artifacts (e.g., Jan 31 + Feb 1)
    has_historical_baseline = (prior_txn_count >= 5) and (prior_history_span_days >= 21)

    # Monthly inbound deposit baseline strictly over PRE-WINDOW settled customer inflows (INR-normalized)
    unsupported_fx_currencies: set[str] = set()
    monthly_deposits_inr: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    for dt, txn in prior_settled_pairs:
        if classify_customer_direction(txn, owned_acc_set) == "inflow":
            curr = str(txn.currency or "INR").upper()
            amt_inr, fx_ok = convert_to_inr(txn.amount, curr)
            if fx_ok and amt_inr is not None:
                monthly_deposits_inr[_month_key(dt)] += _dec_money(amt_inr)
            else:
                unsupported_fx_currencies.add(curr)

    observed_months_count = len(monthly_deposits_inr) if monthly_deposits_inr else observed_prior_months
    historical_avg = (
        float((sum(monthly_deposits_inr.values(), Decimal("0.00")) / Decimal(max(len(monthly_deposits_inr), 1))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
        if monthly_deposits_inr
        else 0.0
    )

    # Isolate currencies and compute ownership-aware alert-window cashflows in INR
    currencies_observed = sorted({str(t.currency or "INR").upper() for t in settled_lookback})
    total_inflow_inr_dec = Decimal("0.00")
    total_outflow_inr_dec = Decimal("0.00")
    internal_transfer_inr_dec = Decimal("0.00")
    unknown_direction_inr_dec = Decimal("0.00")

    for t in alert_window_txns:
        curr = str(t.currency or "INR").upper()
        amt_inr, fx_ok = convert_to_inr(t.amount, curr)
        if not fx_ok or amt_inr is None:
            unsupported_fx_currencies.add(curr)
            continue
        amt_dec = _dec_money(amt_inr)
        direction = classify_customer_direction(t, owned_acc_set)
        if direction == "inflow":
            total_inflow_inr_dec += amt_dec
        elif direction == "outflow":
            total_outflow_inr_dec += amt_dec
        elif direction == "internal_transfer":
            internal_transfer_inr_dec += amt_dec
        else:
            unknown_direction_inr_dec += amt_dec

    total_inflow_alert_window = float(total_inflow_inr_dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    total_outflow_alert_window = float(total_outflow_inr_dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    internal_transfer_alert_window = float(internal_transfer_inr_dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))

    deviation_percent: float | None = None
    if historical_avg > 0:
        deviation_percent = round(((total_inflow_alert_window - historical_avg) / historical_avg) * 100, 1)

    counterparties = {
        cp for t in alert_window_txns
        if (cp := _resolve_directional_counterparty(t, owned_acc_set, classify_customer_direction(t, owned_acc_set)))
    }
    prior_counterparties = {
        cp for _, t in prior_settled_pairs
        if (cp := _resolve_directional_counterparty(t, owned_acc_set, classify_customer_direction(t, owned_acc_set)))
    }
    new_counterparties = sorted(counterparties - prior_counterparties)

    debit_countries = [
        normalize_country_code(t.destination_country or t.country)
        for t in alert_window_txns
        if classify_customer_direction(t, owned_acc_set) in ("outflow", "unknown") and (t.destination_country or t.country)
    ]
    hr_or_foreign = [c for c in debit_countries if is_foreign_country(c)]
    dominant_country = Counter(hr_or_foreign or debit_countries).most_common(1)[0][0] if (hr_or_foreign or debit_countries) else "IN"

    all_txns_payload = [_txn_to_dict(t, owned_acc_set) for t in (txns_in_lookback + invalid_ts_txns)]
    alert_txns_payload = [_txn_to_dict(t, owned_acc_set) for t in alert_window_txns]

    # 2-hop / multi-hop ego-network extraction (up to 3 hops along internal accounts, strictly <= reference_end)
    ego_entities: set[str] = set(account_ids)
    for t in txns_in_lookback:
        for ep in (t.from_account_id, t.to_account_id, t.counterparty):
            if ep and str(ep).strip():
                ego_entities.add(str(ep).strip())

    hop_txns: list[Transaction] = list(txns_in_lookback)
    visited_txns: set[str] = {t.txn_id for t in hop_txns}
    ego_network_truncated = False

    for _hop in range(3):
        if not ego_entities:
            break
        frontier = list(ego_entities)
        hop_filters = [
            Transaction.timestamp >= effective_lookback_start,
            Transaction.timestamp <= reference_end,
            or_(
                Transaction.account_id.in_(frontier),
                Transaction.from_account_id.in_(frontier),
                Transaction.to_account_id.in_(frontier),
                Transaction.counterparty.in_(frontier),
            ),
        ]
        next_batch = (
            session.query(Transaction)
            .filter(*hop_filters)
            .order_by(Transaction.timestamp.asc())
            .limit(1500)
            .all()
        )
        if len(next_batch) >= 1500:
            ego_network_truncated = True
        new_entities: set[str] = set()
        for t in next_batch:
            if t.txn_id not in visited_txns:
                visited_txns.add(t.txn_id)
                hop_txns.append(t)
                for ep in (t.account_id, t.from_account_id, t.to_account_id, t.counterparty):
                    if ep and str(ep).strip() and str(ep).strip() not in ego_entities:
                        new_entities.add(str(ep).strip())
        if not new_entities:
            break
        ego_entities |= new_entities

    # Fetch Account metadata for any internal accounts appearing in the ego-network, keeping customer_accounts separated
    network_acc_ids = {t.account_id for t in hop_txns if t.account_id} | {t.from_account_id for t in hop_txns if t.from_account_id} | {t.to_account_id for t in hop_txns if t.to_account_id}
    network_accounts = list(accounts_list)
    known_acc_set = set(account_ids)
    extra_acc_ids = [aid for aid in network_acc_ids if aid and aid not in known_acc_set]
    if extra_acc_ids:
        for a in session.query(Account).filter(Account.account_id.in_(extra_acc_ids)).all():
            network_accounts.append({
                "account_id": a.account_id,
                "customer_id": a.customer_id,
                "account_type": a.account_type,
                "currency": a.currency,
                "country": a.country,
                "account_status": a.account_status,
                "current_balance": float(a.current_balance) if getattr(a, "current_balance", None) is not None else None,
                "opened_date": _to_iso(a.opened_date) if a.opened_date else None,
                "is_joint": bool(a.is_joint),
            })

    network_txns_payload = [_txn_to_dict(t, owned_acc_set) for t in (hop_txns + invalid_ts_txns)]
    network_txns_payload.sort(key=lambda item: (item["timestamp"] is None, item["timestamp"] or "", item["txn_id"]))

    completeness_warnings: list[str] = list(readiness.get("missing_items") or [])
    if ego_network_truncated:
        completeness_warnings.append("3-hop ego-network extraction hit the 1,500-transaction hop limit and may be incomplete.")
    if unsupported_fx_currencies:
        completeness_warnings.append(
            f"Unsupported FX currency(ies) excluded from INR totals: {', '.join(sorted(unsupported_fx_currencies))}."
        )
    if not has_historical_baseline:
        completeness_warnings.append(
            f"Insufficient pre-window historical baseline (prior_txn_count={prior_txn_count}, span_days={prior_history_span_days}; requires >=5 txns over >=21 days)."
        )

    valid_alert_dts = [parse_timestamp_strict(t.timestamp) for t in alert_window_txns]
    valid_alert_dts = [dt for dt in valid_alert_dts if dt is not None]
    range_start = min(valid_alert_dts, default=alert_start)
    range_end = max(valid_alert_dts, default=reference_end)

    behavioural_profile: dict[str, Any] = {}
    target_for_profile = alert_txns_payload[-1] if alert_txns_payload else (all_txns_payload[-1] if all_txns_payload else None)
    if target_for_profile is not None:
        from ml.customer_behavior_profiler import CustomerBehaviorProfiler
        profiler = CustomerBehaviorProfiler()
        behavioural_profile = profiler.profile_transaction(
            target_for_profile,
            all_txns_payload,
            as_of_time=_to_iso(reference_end),
            owned_account_ids=account_ids,
            customer_context=customer_obj,
        )

    return {
        "customer_found": True,
        "customer_profile": {
            **customer_obj,
            "name": customer_obj["full_name"],
            "monthly_income": customer_obj["declared_income"],
        },
        "kyc": readiness["kyc"],
        "accounts": network_accounts,
        "customer_accounts": accounts_list,
        "network_accounts": network_accounts,
        "readiness": readiness,
        "alert_metadata": {
            "alert_id": alert_id,
            "upstream_category": alert_record.upstream_category if alert_record else None,
            "upstream_description": alert_record.upstream_description if alert_record else None,
            "source_system": alert_record.source_system if alert_record else None,
        },
        "lookback_days": lookback_days,
        "as_of_time": _to_iso(reference_end),
        "reference_end": _to_iso(reference_end),
        "alert_start": _to_iso(alert_start),
        "baseline_lookback_start": _to_iso(baseline_lookback_start),
        "historical_avg": historical_avg,
        "observed_months_count": observed_months_count,
        "observed_prior_months": observed_prior_months,
        "prior_txn_count": prior_txn_count,
        "prior_history_span_days": prior_history_span_days,
        "has_historical_baseline": has_historical_baseline,
        "deviation_percent": deviation_percent,
        "num_counterparties": len(counterparties),
        "unique_counterparties_count": len(counterparties),
        "prior_counterparties_count": len(prior_counterparties),
        "new_counterparties_count": len(new_counterparties),
        "new_counterparties": new_counterparties,
        "has_prior_relationship": len(prior_counterparties) > 0,
        "no_prior_relationship_found": len(new_counterparties) > 0,
        "no_prior_relationship_count": len(new_counterparties),
        "date_range": [_to_iso(range_start), _to_iso(range_end)],
        "transactions": all_txns_payload,
        "network_transactions": network_txns_payload,
        "alert_window_transactions": alert_txns_payload,
        "alert_window_transaction_count": len(alert_window_txns),
        "alert_window_total_inflow": total_inflow_alert_window,
        "alert_window_total_outflow": total_outflow_alert_window,
        "alert_window_internal_transfer": internal_transfer_alert_window,
        "dominant_destination_country": dominant_country,
        "currencies_observed": currencies_observed,
        "unsupported_fx_currencies": sorted(unsupported_fx_currencies),
        "ego_network_truncated": ego_network_truncated,
        "data_completeness_warnings": completeness_warnings,
        "behavioural_profile": behavioural_profile,
    }


def enrich_case(alert_json: dict[str, Any]) -> dict[str, Any]:
    """
    Backward-compatible enrichment entry point.
    When customer exists in PostgreSQL, returns database-first intelligence.
    When customer is missing, explicitly flags `customer_found=False` without fabricating KYC facts.
    """
    customer_id = str(alert_json.get("customer_id", "")).strip()
    lookback_days = int((alert_json.get("transactions") or {}).get("lookback_days") or 365)
    with SessionLocal() as session:
        try:
            return build_investigation_context(
                customer_id=customer_id,
                alert_id=alert_json.get("alert_id"),
                lookback_days=lookback_days,
                session=session,
            )
        except CustomerNotFoundError:
            return {
                "customer_found": False,
                "customer_profile": {
                    "customer_id": customer_id,
                    "name": None,
                    "occupation": None,
                    "monthly_income": None,
                    "risk_rating": "UNKNOWN",
                },
                "kyc": None,
                "accounts": [],
                "readiness": {
                    "customer_record_available": False,
                    "kyc_available": False,
                    "accounts_available": False,
                    "transaction_history_available": False,
                    "counterparty_data_available": False,
                    "graph_analysis_ready": False,
                    "missing_items": [f"Customer '{customer_id}' not found in PostgreSQL."],
                },
                "historical_avg": 0.0,
                "observed_months_count": 0,
                "deviation_percent": None,
                "num_counterparties": 0,
                "unique_counterparties_count": 0,
                "prior_counterparties_count": 0,
                "new_counterparties_count": 0,
                "new_counterparties": [],
                "has_prior_relationship": False,
                "no_prior_relationship_found": False,
                "no_prior_relationship_count": 0,
                "date_range": [None, None],
                "transactions": [],
                "network_transactions": [],
                "alert_window_transactions": [],
                "alert_window_transaction_count": 0,
                "alert_window_total_inflow": 0.0,
                "dominant_destination_country": "UNKNOWN",
                "currencies_observed": [],
            }
