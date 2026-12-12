from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import io
from typing import Any
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import or_

from graph.graph_builder import parse_timestamp_strict
from .database import (
    Account,
    AccountOwnership,
    Customer,
    CustomScenario,
    KycRecord,
    SessionLocal,
    Transaction,
    append_ledger_block,
    get_connection,
    utc_now,
)
from .schemas import (
    StudioAccountCreateRequest,
    StudioBulkTransactionRequest,
    StudioCsvImportRequest,
    StudioCustomerCreateRequest,
    StudioOwnershipCreateRequest,
    StudioScenarioCreateRequest,
    StudioTransactionCreateRequest,
    StudioTransactionUpdateRequest,
)

SUPPORTED_CURRENCIES = {
    "INR", "USD", "EUR", "GBP", "AED", "SGD", "CAD", "AUD", "CHF", "JPY", "CNY", "HKD",
}
VALID_TXN_STATUSES = {"SETTLED", "PENDING", "FAILED", "REVERSED"}

# Documented reference FX rates to INR for explicit cross-currency display summaries
FX_REFERENCE_TO_INR: dict[str, Decimal] = {
    "INR": Decimal("1.0"),
    "USD": Decimal("84.0"),
    "EUR": Decimal("91.0"),
    "GBP": Decimal("107.0"),
    "AED": Decimal("22.87"),
    "SGD": Decimal("63.0"),
    "CAD": Decimal("60.5"),
    "AUD": Decimal("54.8"),
    "CHF": Decimal("96.2"),
    "JPY": Decimal("0.55"),
    "CNY": Decimal("11.6"),
    "HKD": Decimal("10.8"),
}
FX_REFERENCE_TIMESTAMP = "2026-12-10T00:00:00Z"


def _d(val: Any) -> Decimal:
    try:
        return Decimal(str(val)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid monetary amount: {val}") from exc


def _norm_currency(val: str | None) -> str:
    curr = str(val or "INR").strip().upper()
    if curr not in SUPPORTED_CURRENCIES:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported currency '{curr}'. Supported: {sorted(SUPPORTED_CURRENCIES)}",
        )
    return curr


def _parse_optional_ts(val: str | None, *, default_now: bool = False) -> datetime | None:
    if val is None or str(val).strip() == "":
        return utc_now() if default_now else None
    parsed = parse_timestamp_strict(val)
    if parsed is None:
        raise HTTPException(status_code=422, detail=f"Invalid ISO-8601 timestamp: '{val}'")
    return parsed


def _record_studio_ledger(action_type: str, aggregate_type: str, aggregate_id: str, payload: dict[str, Any], actor_id: str) -> None:
    with get_connection() as conn:
        append_ledger_block(
            case_id=None,
            action_type=action_type,
            payload=payload,
            actor_id=actor_id,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            connection=conn,
        )


def resolve_time_window(
    time_window_label: str,
    lookback_days: int = 365,
    window_start: str | None = None,
    window_end: str | None = None,
) -> tuple[int, datetime | None, datetime | None]:
    now = utc_now()
    lbl = str(time_window_label or "30d").upper()
    if lbl == "1H":
        return 1, now - timedelta(hours=1), now
    if lbl == "24H":
        return 1, now - timedelta(hours=24), now
    if lbl == "7D":
        return 7, now - timedelta(days=7), now
    if lbl == "30D":
        return 30, now - timedelta(days=30), now
    if lbl == "CUSTOM":
        ws = _parse_optional_ts(window_start, default_now=False)
        we = _parse_optional_ts(window_end, default_now=False)
        if ws and we and ws > we:
            raise HTTPException(status_code=422, detail="Custom window_start cannot be after window_end.")
        eff_days = max(int(((we or now) - (ws or (now - timedelta(days=lookback_days)))).days), 1)
        return eff_days, ws, we
    return int(lookback_days), None, None


def create_studio_customer(req: StudioCustomerCreateRequest, actor_id: str) -> dict[str, Any]:
    cid = (req.customer_id or f"CUST_{uuid4().hex[:8].upper()}").strip()
    onboard_dt = _parse_optional_ts(req.onboarding_date, default_now=True)

    with SessionLocal() as session:
        if session.get(Customer, cid) is not None:
            raise HTTPException(status_code=409, detail=f"Customer ID '{cid}' already exists.")

        cust = Customer(
            customer_id=cid,
            name=req.full_name.strip(),
            full_name=req.full_name.strip(),
            date_of_birth=req.date_of_birth,
            occupation=req.occupation.strip(),
            customer_type=req.customer_type,
            country_of_residence=req.country_of_residence.strip().upper(),
            nationality=req.nationality.strip().upper(),
            monthly_income=float(req.declared_income),
            declared_income=float(req.declared_income),
            risk_rating=req.risk_rating,
            onboarding_date=onboard_dt,
            is_custom_scenario=True,
            is_demo=False,
        )
        session.add(cust)
        session.flush()

        kyc_dict: dict[str, Any] | None = None
        if req.kyc_verification_status != "MISSING":
            kyc_id = f"KYC_{cid}_{uuid4().hex[:4].upper()}"
            doc_ref = req.identity_document_reference or f"{req.identity_document_type or 'ID'}-XXXX-{uuid4().hex[:4].upper()}"
            kyc = KycRecord(
                kyc_id=kyc_id,
                customer_id=cid,
                verification_status=req.kyc_verification_status,
                verification_date=utc_now() if req.kyc_verification_status == "VERIFIED" else None,
                identity_document_type=req.identity_document_type,
                identity_document_reference=doc_ref,
                address_verification_status=req.address_verification_status,
                source_of_funds=req.source_of_funds,
                source_of_wealth=req.source_of_wealth,
                beneficial_ownership_information=req.beneficial_ownership_information,
                risk_assessment=f"Custom scenario onboarding risk={req.risk_rating}",
                last_reviewed_at=utc_now(),
                is_demo=False,
            )
            session.add(kyc)
            kyc_dict = {
                "kyc_id": kyc_id,
                "verification_status": req.kyc_verification_status,
                "identity_document_reference": doc_ref,
            }

        session.commit()

    _record_studio_ledger(
        "STUDIO_CUSTOMER_CREATED",
        "CUSTOMER",
        cid,
        {"customer_id": cid, "customer_type": req.customer_type, "kyc_status": req.kyc_verification_status},
        actor_id,
    )
    return {
        "customer_id": cid,
        "full_name": req.full_name.strip(),
        "customer_type": req.customer_type,
        "occupation": req.occupation.strip(),
        "country_of_residence": req.country_of_residence.strip().upper(),
        "nationality": req.nationality.strip().upper(),
        "declared_income": float(req.declared_income),
        "risk_rating": req.risk_rating,
        "kyc": kyc_dict,
    }


def create_studio_account(req: StudioAccountCreateRequest, actor_id: str) -> dict[str, Any]:
    aid = (req.account_id or f"ACC_{uuid4().hex[:8].upper()}").strip()
    curr = _norm_currency(req.currency)
    opened_dt = _parse_optional_ts(req.opened_date, default_now=True)

    with SessionLocal() as session:
        if session.get(Customer, req.customer_id) is None:
            raise HTTPException(status_code=404, detail=f"Customer '{req.customer_id}' does not exist.")
        if session.get(Account, aid) is not None:
            raise HTTPException(status_code=409, detail=f"Account ID '{aid}' already exists.")

        acc = Account(
            account_id=aid,
            customer_id=req.customer_id,
            account_type=req.account_type.strip().upper(),
            bank_name=req.bank_name.strip(),
            country=req.country.strip().upper(),
            currency=curr,
            opened_date=opened_dt,
            account_status=req.account_status,
            current_balance=req.current_balance,
            is_joint=req.is_joint,
            is_demo=False,
        )
        session.add(acc)
        session.flush()

        session.add(
            AccountOwnership(
                ownership_id=f"OWN_{aid}_{uuid4().hex[:6].upper()}",
                account_id=aid,
                customer_id=req.customer_id,
                ownership_role="PRIMARY_HOLDER",
                ownership_percentage=100.0 if not req.is_joint else 50.0,
                is_demo=False,
            )
        )
        session.commit()

    _record_studio_ledger(
        "STUDIO_ACCOUNT_CREATED",
        "ACCOUNT",
        aid,
        {"account_id": aid, "customer_id": req.customer_id, "currency": curr, "country": req.country.upper()},
        actor_id,
    )
    return {
        "account_id": aid,
        "customer_id": req.customer_id,
        "account_type": req.account_type.strip().upper(),
        "bank_name": req.bank_name.strip(),
        "country": req.country.strip().upper(),
        "currency": curr,
        "account_status": req.account_status,
        "is_joint": req.is_joint,
    }


def create_studio_ownership(req: StudioOwnershipCreateRequest, actor_id: str) -> dict[str, Any]:
    with SessionLocal() as session:
        acc = session.get(Account, req.account_id)
        if acc is None:
            raise HTTPException(status_code=404, detail=f"Account '{req.account_id}' not found.")
        if session.get(Customer, req.customer_id) is None:
            raise HTTPException(status_code=404, detail=f"Customer '{req.customer_id}' not found.")

        existing = (
            session.query(AccountOwnership)
            .filter(
                AccountOwnership.account_id == req.account_id,
                AccountOwnership.customer_id == req.customer_id,
            )
            .first()
        )
        if existing is not None:
            raise HTTPException(
                status_code=409,
                detail=f"Ownership relationship already exists for customer '{req.customer_id}' and account '{req.account_id}'.",
            )

        oid = f"OWN_{req.account_id}_{uuid4().hex[:6].upper()}"
        own = AccountOwnership(
            ownership_id=oid,
            account_id=req.account_id,
            customer_id=req.customer_id,
            ownership_role=req.ownership_role,
            ownership_percentage=req.ownership_percentage,
            is_demo=False,
        )
        acc.is_joint = acc.is_joint or (req.ownership_role in ("JOINT_HOLDER", "BENEFICIAL_OWNER"))
        session.add(own)
        session.commit()

    _record_studio_ledger(
        "STUDIO_OWNERSHIP_LINKED",
        "ACCOUNT",
        req.account_id,
        {"ownership_id": oid, "customer_id": req.customer_id, "role": req.ownership_role},
        actor_id,
    )
    return {
        "ownership_id": oid,
        "account_id": req.account_id,
        "customer_id": req.customer_id,
        "ownership_role": req.ownership_role,
        "ownership_percentage": req.ownership_percentage,
    }


def _prepare_transaction_row(session: Any, req: StudioTransactionCreateRequest) -> Transaction:
    tid = (req.txn_id or f"TXN_STU_{uuid4().hex[:10].upper()}").strip()
    if session.get(Transaction, tid) is not None:
        raise HTTPException(status_code=409, detail=f"Duplicate transaction ID '{tid}'.")

    amt_dec = _d(req.amount)
    if amt_dec <= Decimal("0"):
        raise HTTPException(status_code=422, detail="Transaction amount must be strictly positive.")

    curr = _norm_currency(req.currency)
    status_u = str(req.status or "SETTLED").strip().upper()
    if status_u not in VALID_TXN_STATUSES:
        raise HTTPException(status_code=422, detail=f"Invalid transaction status '{status_u}'.")

    ts_dt = _parse_optional_ts(req.timestamp, default_now=False)

    from_acc = req.from_account_id.strip() if req.from_account_id else None
    to_acc = req.to_account_id.strip() if req.to_account_id else None

    if not from_acc and not to_acc:
        raise HTTPException(status_code=422, detail="At least one of from_account_id or to_account_id must be specified.")
    if from_acc and to_acc and from_acc == to_acc:
        raise HTTPException(status_code=422, detail="Sender and receiver accounts cannot be identical.")

    if req.reference_id:
        dup_ref = (
            session.query(Transaction)
            .filter(Transaction.reference_id == req.reference_id.strip())
            .first()
        )
        if dup_ref is not None:
            raise HTTPException(status_code=409, detail=f"Duplicate transaction reference_id '{req.reference_id}'.")

    # Resolve owning internal account_id
    primary_acc_id = req.account_id.strip() if req.account_id else None
    from_db_acc = session.get(Account, from_acc) if from_acc else None
    to_db_acc = session.get(Account, to_acc) if to_acc else None

    if primary_acc_id:
        if session.get(Account, primary_acc_id) is None:
            raise HTTPException(status_code=404, detail=f"Account '{primary_acc_id}' does not exist.")
        if primary_acc_id not in {ep for ep in (from_acc, to_acc) if ep}:
            raise HTTPException(
                status_code=422,
                detail=f"Account '{primary_acc_id}' must match either from_account_id or to_account_id.",
            )
    elif from_db_acc is not None:
        primary_acc_id = from_db_acc.account_id
    elif to_db_acc is not None:
        primary_acc_id = to_db_acc.account_id
    else:
        raise HTTPException(
            status_code=422,
            detail="Neither sender nor receiver is an existing internal account in PostgreSQL.",
        )

    is_debit = primary_acc_id == from_acc
    txn_type = "debit" if is_debit else "credit"
    counterparty = to_acc if is_debit else from_acc

    merged_meta = dict(req.metadata_json) if isinstance(req.metadata_json, dict) else {}
    if req.sender_customer_id and req.sender_customer_id.strip():
        merged_meta["originator_customer_id"] = req.sender_customer_id.strip()
    if req.receiver_customer_id and req.receiver_customer_id.strip():
        merged_meta["beneficiary_customer_id"] = req.receiver_customer_id.strip()

    return Transaction(
        txn_id=tid,
        account_id=primary_acc_id,
        amount=float(amt_dec),
        txn_type=txn_type,
        country=req.destination_country.strip().upper() if is_debit else req.origin_country.strip().upper(),
        timestamp=ts_dt,
        counterparty=counterparty,
        from_account_id=from_acc,
        to_account_id=to_acc,
        currency=curr,
        transaction_type=req.transaction_type.strip().upper(),
        channel=req.channel.strip().upper(),
        status=status_u,
        origin_country=req.origin_country.strip().upper(),
        destination_country=req.destination_country.strip().upper(),
        reference_id=req.reference_id.strip() if req.reference_id else None,
        reversal_reference_id=req.reversal_reference_id.strip() if req.reversal_reference_id else None,
        source_system="SCENARIO_STUDIO",
        purpose=req.purpose,
        description=req.description,
        metadata_json=merged_meta or None,
        is_demo=False,
    )


def _txn_to_dict(t: Transaction) -> dict[str, Any]:
    return {
        "txn_id": t.txn_id,
        "account_id": t.account_id,
        "from_account_id": t.from_account_id,
        "to_account_id": t.to_account_id,
        "amount": float(_d(t.amount)),
        "currency": t.currency,
        "txn_type": t.txn_type,
        "transaction_type": t.transaction_type,
        "channel": t.channel,
        "status": t.status,
        "origin_country": t.origin_country,
        "destination_country": t.destination_country,
        "country": t.country,
        "timestamp": t.timestamp.isoformat() if t.timestamp else None,
        "counterparty": t.counterparty,
        "reference_id": t.reference_id,
        "reversal_reference_id": t.reversal_reference_id,
        "purpose": t.purpose,
        "description": t.description,
        "source_system": t.source_system,
        "metadata_json": t.metadata_json,
    }


def create_studio_transaction(req: StudioTransactionCreateRequest, actor_id: str) -> dict[str, Any]:
    with SessionLocal() as session:
        row = _prepare_transaction_row(session, req)
        session.add(row)
        session.commit()
        res = _txn_to_dict(row)

    _record_studio_ledger(
        "STUDIO_TRANSACTION_CREATED",
        "TRANSACTION",
        res["txn_id"],
        {"txn_id": res["txn_id"], "amount": res["amount"], "currency": res["currency"], "status": res["status"]},
        actor_id,
    )
    return res


def create_studio_transactions_bulk(req: StudioBulkTransactionRequest, actor_id: str) -> dict[str, Any]:
    created: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_refs: set[str] = set()

    with SessionLocal() as session:
        rows: list[Transaction] = []
        for item in req.transactions:
            if item.txn_id and item.txn_id.strip() in seen_ids:
                raise HTTPException(status_code=409, detail=f"Duplicate txn_id '{item.txn_id}' inside batch.")
            if item.reference_id and item.reference_id.strip() in seen_refs:
                raise HTTPException(status_code=409, detail=f"Duplicate reference_id '{item.reference_id}' inside batch.")
            row = _prepare_transaction_row(session, item)
            seen_ids.add(row.txn_id)
            if row.reference_id:
                seen_refs.add(row.reference_id)
            rows.append(row)
            session.add(row)
        session.commit()
        created = [_txn_to_dict(r) for r in rows]

    _record_studio_ledger(
        "STUDIO_BULK_TRANSACTIONS_CREATED",
        "TRANSACTION_BATCH",
        created[0]["txn_id"] if created else "EMPTY",
        {"count": len(created), "txn_ids": [c["txn_id"] for c in created[:20]]},
        actor_id,
    )
    return {"created_count": len(created), "transactions": created}


def update_studio_transaction(txn_id: str, req: StudioTransactionUpdateRequest, actor_id: str) -> dict[str, Any]:
    with SessionLocal() as session:
        row = session.get(Transaction, txn_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"Transaction '{txn_id}' not found.")

        before = _txn_to_dict(row)
        if req.amount is not None:
            amt_dec = _d(req.amount)
            if amt_dec <= Decimal("0"):
                raise HTTPException(status_code=422, detail="Transaction amount must be strictly positive.")
            row.amount = float(amt_dec)
        if req.currency is not None:
            row.currency = _norm_currency(req.currency)
        if req.origin_country is not None:
            row.origin_country = req.origin_country.strip().upper()
        if req.destination_country is not None:
            row.destination_country = req.destination_country.strip().upper()
        if req.origin_country is not None or req.destination_country is not None:
            if str(row.txn_type or "debit").lower() == "debit":
                row.country = str(row.destination_country or row.country or "IN").upper()
            else:
                row.country = str(row.origin_country or row.country or "IN").upper()
        if req.timestamp is not None:
            row.timestamp = _parse_optional_ts(req.timestamp, default_now=False)
        if req.transaction_type is not None:
            row.transaction_type = req.transaction_type.strip().upper()
        if req.channel is not None:
            row.channel = req.channel.strip().upper()
        if req.purpose is not None:
            row.purpose = req.purpose
        if req.reference_id is not None:
            ref_clean = req.reference_id.strip() if req.reference_id else None
            if ref_clean:
                dup_ref = (
                    session.query(Transaction)
                    .filter(Transaction.reference_id == ref_clean, Transaction.txn_id != txn_id)
                    .first()
                )
                if dup_ref is not None:
                    raise HTTPException(status_code=409, detail=f"Duplicate transaction reference_id '{ref_clean}'.")
            row.reference_id = ref_clean
        if req.status is not None:
            status_u = str(req.status).strip().upper()
            if status_u not in VALID_TXN_STATUSES:
                raise HTTPException(status_code=422, detail=f"Invalid transaction status '{status_u}'.")
            row.status = status_u
        if req.description is not None:
            row.description = req.description

        session.commit()
        after = _txn_to_dict(row)

    _record_studio_ledger(
        "STUDIO_TRANSACTION_UPDATED",
        "TRANSACTION",
        txn_id,
        {"before": before, "after": after},
        actor_id,
    )
    return after


def delete_studio_transaction(txn_id: str, actor_id: str) -> dict[str, Any]:
    with SessionLocal() as session:
        row = session.get(Transaction, txn_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"Transaction '{txn_id}' not found.")
        snapshot = _txn_to_dict(row)
        session.delete(row)
        session.commit()

    _record_studio_ledger(
        "STUDIO_TRANSACTION_DELETED",
        "TRANSACTION",
        txn_id,
        {"deleted_transaction": snapshot},
        actor_id,
    )
    return {"status": "deleted", "txn_id": txn_id, "deleted_record": snapshot}


def query_studio_transactions(
    *,
    customer_id: str | None = None,
    account_id: str | None = None,
    status: str | None = None,
    currency: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    search: str | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    with SessionLocal() as session:
        q = session.query(Transaction)
        if customer_id:
            owned_ids = [o.account_id for o in session.query(AccountOwnership).filter(AccountOwnership.customer_id == customer_id).all()]
            direct_ids = [a.account_id for a in session.query(Account).filter(Account.customer_id == customer_id).all()]
            acc_ids = list(set(owned_ids + direct_ids))
            if not acc_ids:
                return []
            q = q.filter(
                or_(
                    Transaction.account_id.in_(acc_ids),
                    Transaction.from_account_id.in_(acc_ids),
                    Transaction.to_account_id.in_(acc_ids),
                )
            )
        if account_id:
            q = q.filter(
                or_(
                    Transaction.account_id == account_id,
                    Transaction.from_account_id == account_id,
                    Transaction.to_account_id == account_id,
                )
            )
        if status:
            q = q.filter(Transaction.status == status.strip().upper())
        if currency:
            q = q.filter(Transaction.currency == currency.strip().upper())
        if date_from:
            dt_from = _parse_optional_ts(date_from, default_now=False)
            if dt_from:
                q = q.filter(Transaction.timestamp >= dt_from)
        if date_to:
            dt_to = _parse_optional_ts(date_to, default_now=False)
            if dt_to:
                q = q.filter(Transaction.timestamp <= dt_to)
        if search:
            pat = f"%{search.strip()}%"
            q = q.filter(
                or_(
                    Transaction.txn_id.ilike(pat),
                    Transaction.from_account_id.ilike(pat),
                    Transaction.to_account_id.ilike(pat),
                    Transaction.counterparty.ilike(pat),
                    Transaction.purpose.ilike(pat),
                    Transaction.reference_id.ilike(pat),
                )
            )
        rows = q.order_by(Transaction.timestamp.desc().nullslast()).limit(limit).all()
        return [_txn_to_dict(r) for r in rows]


def import_studio_transactions_csv(req: StudioCsvImportRequest, actor_id: str) -> dict[str, Any]:
    reader = csv.DictReader(io.StringIO(req.csv_content.strip()))
    if not reader.fieldnames:
        raise HTTPException(status_code=422, detail="CSV header row is missing or empty.")

    preview_rows: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    valid_reqs: list[StudioTransactionCreateRequest] = []

    for idx, raw in enumerate(reader, start=2):
        try:
            row_dict = {str(k).strip().lower(): (v.strip() if isinstance(v, str) else v) for k, v in raw.items() if k}
            amt_raw = row_dict.get("amount")
            if not amt_raw or _d(amt_raw) <= Decimal("0"):
                raise ValueError(f"Invalid positive amount '{amt_raw}'")
            from_acc = row_dict.get("from_account_id") or row_dict.get("sender_account") or None
            to_acc = row_dict.get("to_account_id") or row_dict.get("receiver_account") or None
            acc_id = row_dict.get("account_id") or req.default_account_id
            if not from_acc and not to_acc:
                raise ValueError("Missing both from_account_id and to_account_id")

            tx_req = StudioTransactionCreateRequest(
                txn_id=row_dict.get("txn_id") or None,
                account_id=acc_id,
                from_account_id=from_acc,
                to_account_id=to_acc,
                amount=float(_d(amt_raw)),
                currency=_norm_currency(row_dict.get("currency") or "INR"),
                origin_country=(row_dict.get("origin_country") or row_dict.get("source_country") or "IN").upper(),
                destination_country=(row_dict.get("destination_country") or "IN").upper(),
                timestamp=row_dict.get("timestamp") or None,
                transaction_type=(row_dict.get("transaction_type") or "TRANSFER").upper(),
                channel=(row_dict.get("channel") or "ONLINE").upper(),
                purpose=row_dict.get("purpose") or None,
                reference_id=row_dict.get("reference_id") or None,
                status=(row_dict.get("status") or "SETTLED").upper(),  # type: ignore[arg-type]
                description=row_dict.get("description") or None,
            )
            valid_reqs.append(tx_req)
            preview_rows.append({"row": idx, "status": "VALID", **tx_req.model_dump()})
        except HTTPException as he:
            errors.append({"row": idx, "error": he.detail})
            preview_rows.append({"row": idx, "status": "INVALID", "error": he.detail})
        except Exception as exc:
            errors.append({"row": idx, "error": str(exc)})
            preview_rows.append({"row": idx, "status": "INVALID", "error": str(exc)})

    if req.dry_run:
        return {
            "dry_run": True,
            "total_rows": len(preview_rows),
            "valid_count": len(valid_reqs),
            "error_count": len(errors),
            "errors": errors,
            "preview": preview_rows[:100],
        }

    if errors:
        raise HTTPException(
            status_code=422,
            detail={"message": "CSV contains validation errors; fix before importing.", "errors": errors[:20]},
        )

    committed = create_studio_transactions_bulk(StudioBulkTransactionRequest(transactions=valid_reqs), actor_id=actor_id)
    return {
        "dry_run": False,
        "total_rows": len(preview_rows),
        "valid_count": committed["created_count"],
        "error_count": 0,
        "errors": [],
        "transactions": committed["transactions"],
    }


def create_custom_scenario(req: StudioScenarioCreateRequest, actor_id: str) -> dict[str, Any]:
    with SessionLocal() as session:
        if session.get(Customer, req.customer_id) is None:
            raise HTTPException(status_code=404, detail=f"Customer '{req.customer_id}' not found.")
        eff_days, ws, we = resolve_time_window(req.time_window_label, req.lookback_days, req.window_start, req.window_end)
        sid = f"SCN_{uuid4().hex[:8].upper()}"
        rec = CustomScenario(
            scenario_id=sid,
            title=req.title.strip(),
            description=req.description,
            mode=req.mode,
            customer_id=req.customer_id,
            time_window_label=req.time_window_label,
            lookback_days=eff_days,
            window_start=ws,
            window_end=we,
            created_by=actor_id,
        )
        session.add(rec)
        session.commit()
        return {
            "scenario_id": sid,
            "title": rec.title,
            "description": rec.description,
            "mode": rec.mode,
            "customer_id": rec.customer_id,
            "time_window_label": rec.time_window_label,
            "lookback_days": rec.lookback_days,
            "window_start": rec.window_start.isoformat() if rec.window_start else None,
            "window_end": rec.window_end.isoformat() if rec.window_end else None,
            "created_by": rec.created_by,
            "created_at": rec.created_at.isoformat(),
        }


def list_custom_scenarios() -> list[dict[str, Any]]:
    with SessionLocal() as session:
        rows = session.query(CustomScenario).order_by(CustomScenario.created_at.desc()).all()
        return [
            {
                "scenario_id": r.scenario_id,
                "title": r.title,
                "description": r.description,
                "mode": r.mode,
                "customer_id": r.customer_id,
                "time_window_label": r.time_window_label,
                "lookback_days": r.lookback_days,
                "window_start": r.window_start.isoformat() if r.window_start else None,
                "window_end": r.window_end.isoformat() if r.window_end else None,
                "created_by": r.created_by,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]


def get_studio_scenario_templates() -> list[dict[str, Any]]:
    """Reusable positive and negative custom scenario templates for /studio/simulate."""
    def _hist(acc: str, n: int = 8, amt: float = 3500.0, cp: str = "GROCERY_MART", ctry: str = "IN", ch: str = "UPI", start_day: int = 1) -> list[dict[str, Any]]:
        return [
            {
                "txn_id": f"HIST_{acc}_{i}",
                "from_account_id": acc,
                "to_account_id": cp,
                "amount": amt + (i % 3) * 200.0,
                "currency": "INR",
                "txn_type": "debit",
                "channel": ch,
                "destination_country": ctry,
                "status": "SETTLED",
                "timestamp": f"2026-09-{start_day + i * 3:02d}T12:00:00+00:00",
            }
            for i in range(n)
        ]

    return [
        {
            "template_id": "TPL_STRUCTURING",
            "title": "Structuring / Smurfing Cash Deposits",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_STRUCT", "customer_type": "INDIVIDUAL", "occupation": "Self Employed", "declared_income": 45000},
                "accounts": [{"account_id": "ACC_SIM_1", "account_type": "savings"}],
                "transaction_history": _hist("ACC_SIM_1", 8) + [
                    {"txn_id": f"DEP_{k}", "from_account_id": f"CASH_{k}", "to_account_id": "ACC_SIM_1", "amount": 48500, "currency": "INR", "txn_type": "credit", "channel": "CASH_DEPOSIT", "transaction_type": "CASH_DEPOSIT", "destination_country": "IN", "status": "SETTLED", "timestamp": f"2026-10-0{k+1}T11:00:00+00:00"}
                    for k in range(5)
                ],
                "target_transaction": {"txn_id": "DEP_TARGET", "from_account_id": "CASH_6", "to_account_id": "ACC_SIM_1", "amount": 49200, "currency": "INR", "txn_type": "credit", "channel": "CASH_DEPOSIT", "transaction_type": "CASH_DEPOSIT", "destination_country": "IN", "status": "SETTLED", "timestamp": "2026-10-07T11:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_CIRCULAR_FLOW",
            "title": "Circular Flow (A -> B -> C -> A)",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_CIRC", "customer_type": "BUSINESS", "occupation": "Trading Shell", "declared_income": 200000},
                "accounts": [{"account_id": "ACC_A", "account_type": "current"}],
                "transaction_history": _hist("ACC_A", 6, 15000.0) + [
                    {"txn_id": "C_1", "from_account_id": "ACC_A", "to_account_id": "ACC_B", "amount": 250000, "currency": "INR", "txn_type": "debit", "channel": "RTGS", "status": "SETTLED", "timestamp": "2026-10-05T10:00:00+00:00"},
                    {"txn_id": "C_2", "from_account_id": "ACC_B", "to_account_id": "ACC_C", "amount": 245000, "currency": "INR", "txn_type": "debit", "channel": "RTGS", "status": "SETTLED", "timestamp": "2026-10-05T12:00:00+00:00"},
                ],
                "target_transaction": {"txn_id": "C_3", "from_account_id": "ACC_C", "to_account_id": "ACC_A", "amount": 240000, "currency": "INR", "txn_type": "credit", "channel": "RTGS", "status": "SETTLED", "timestamp": "2026-10-05T14:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_FAN_IN",
            "title": "Fan-In Mule Consolidation",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_FANIN", "customer_type": "INDIVIDUAL", "occupation": "Student", "declared_income": 20000},
                "accounts": [{"account_id": "ACC_MULE", "account_type": "savings"}],
                "transaction_history": _hist("ACC_MULE", 6, 1200.0) + [
                    {"txn_id": f"FI_{k}", "from_account_id": f"SRC_{k}", "to_account_id": "ACC_MULE", "amount": 45000, "currency": "INR", "txn_type": "credit", "channel": "IMPS", "status": "SETTLED", "timestamp": f"2026-10-05T1{k}:00:00+00:00"}
                    for k in range(6)
                ],
                "target_transaction": {"txn_id": "FI_OUT", "from_account_id": "ACC_MULE", "to_account_id": "KINGPIN_1", "amount": 260000, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "destination_country": "AE", "status": "SETTLED", "timestamp": "2026-10-06T10:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_FAN_OUT",
            "title": "Fan-Out Rapid Distribution",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_FANOUT", "customer_type": "BUSINESS", "occupation": "Agent", "declared_income": 150000},
                "accounts": [{"account_id": "ACC_DIST", "account_type": "current"}],
                "transaction_history": _hist("ACC_DIST", 6, 10000.0) + [
                    {"txn_id": "FO_IN", "from_account_id": "FUNNEL_1", "to_account_id": "ACC_DIST", "amount": 500000, "currency": "INR", "txn_type": "credit", "channel": "RTGS", "status": "SETTLED", "timestamp": "2026-10-06T09:00:00+00:00"},
                ] + [
                    {"txn_id": f"FO_{k}", "from_account_id": "ACC_DIST", "to_account_id": f"MULE_{k}", "amount": 55000, "currency": "INR", "txn_type": "debit", "channel": "IMPS", "status": "SETTLED", "timestamp": f"2026-10-06T1{k}:00:00+00:00"}
                    for k in range(6)
                ],
                "target_transaction": {"txn_id": "FO_7", "from_account_id": "ACC_DIST", "to_account_id": "MULE_7", "amount": 60000, "currency": "INR", "txn_type": "debit", "channel": "IMPS", "status": "SETTLED", "timestamp": "2026-10-06T17:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_LAYERING",
            "title": "Rapid Pass-Through Layering",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_LAYER", "customer_type": "BUSINESS", "occupation": "Consulting", "declared_income": 100000},
                "accounts": [{"account_id": "ACC_LAY", "account_type": "current"}],
                "transaction_history": _hist("ACC_LAY", 6, 8000.0) + [
                    {"txn_id": "LAY_IN", "from_account_id": "SHELL_SRC", "to_account_id": "ACC_LAY", "amount": 420000, "currency": "INR", "txn_type": "credit", "channel": "RTGS", "status": "SETTLED", "timestamp": "2026-10-06T10:00:00+00:00"},
                ],
                "target_transaction": {"txn_id": "LAY_OUT", "from_account_id": "ACC_LAY", "to_account_id": "OFFSHORE_DST", "amount": 405000, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "destination_country": "KY", "status": "SETTLED", "timestamp": "2026-10-06T11:30:00+00:00"},
            },
        },
        {
            "template_id": "TPL_DORMANCY",
            "title": "Dormant Account Sudden Activation",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_DORM", "customer_type": "INDIVIDUAL", "occupation": "Salaried Employee", "declared_income": 40000},
                "accounts": [{"account_id": "ACC_DORM", "account_type": "savings"}],
                "transaction_history": _hist("ACC_DORM", 6, 1500.0, start_day=1),
                "target_transaction": {"txn_id": "DORM_SURGE", "from_account_id": "ACC_DORM", "to_account_id": "NEW_OFFSHORE", "amount": 350000, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "destination_country": "AE", "status": "SETTLED", "timestamp": "2026-12-20T02:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_VELOCITY_BURST",
            "title": "Sudden Velocity Burst",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_VEL", "customer_type": "INDIVIDUAL", "occupation": "Salaried Employee", "declared_income": 60000},
                "accounts": [{"account_id": "ACC_VEL", "account_type": "savings"}],
                "transaction_history": _hist("ACC_VEL", 8, 2000.0) + [
                    {"txn_id": f"VB_{k}", "from_account_id": "ACC_VEL", "to_account_id": f"RECIP_{k}", "amount": 35000, "currency": "INR", "txn_type": "debit", "channel": "IMPS", "status": "SETTLED", "timestamp": f"2026-10-06T10:{k*5:02d}:00+00:00"}
                    for k in range(7)
                ],
                "target_transaction": {"txn_id": "VB_TARGET", "from_account_id": "ACC_VEL", "to_account_id": "RECIP_8", "amount": 42000, "currency": "INR", "txn_type": "debit", "channel": "IMPS", "status": "SETTLED", "timestamp": "2026-10-06T10:45:00+00:00"},
            },
        },
        {
            "template_id": "TPL_BENEFICIARY_NOVELTY",
            "title": "New Beneficiary & New High-Risk Corridor",
            "expected_suspicious": True,
            "payload": {
                "customer_profile": {"customer_id": "SIM_BNOV", "customer_type": "INDIVIDUAL", "occupation": "Salaried Employee", "declared_income": 55000},
                "accounts": [{"account_id": "ACC_BNOV", "account_type": "savings"}],
                "transaction_history": _hist("ACC_BNOV", 8, 3000.0, cp="DOMESTIC_SHOP", ctry="IN"),
                "target_transaction": {"txn_id": "BNOV_TARGET", "from_account_id": "ACC_BNOV", "to_account_id": "NEW_PANAMA_BEN", "amount": 250000, "currency": "INR", "txn_type": "debit", "channel": "WIRE", "destination_country": "PA", "status": "SETTLED", "timestamp": "2026-10-06T03:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_LEGIT_SALARY",
            "title": "Legitimate Salaried Customer",
            "expected_suspicious": False,
            "payload": {
                "customer_profile": {"customer_id": "SIM_SAL", "customer_type": "INDIVIDUAL", "occupation": "Salaried Employee", "declared_income": 85000},
                "accounts": [{"account_id": "ACC_SAL", "account_type": "savings"}],
                "transaction_history": [
                    {"txn_id": "SAL_1", "from_account_id": "EMPLOYER_1", "to_account_id": "ACC_SAL", "amount": 85000, "currency": "INR", "txn_type": "credit", "channel": "NEFT", "status": "SETTLED", "timestamp": "2026-09-01T10:00:00+00:00"},
                    {"txn_id": "SAL_2", "from_account_id": "EMPLOYER_1", "to_account_id": "ACC_SAL", "amount": 85000, "currency": "INR", "txn_type": "credit", "channel": "NEFT", "status": "SETTLED", "timestamp": "2026-10-01T10:00:00+00:00"},
                ] + _hist("ACC_SAL", 6, 2200.0),
                "target_transaction": {"txn_id": "SAL_SPEND", "from_account_id": "ACC_SAL", "to_account_id": "GROCERY_MART", "amount": 2400, "currency": "INR", "txn_type": "debit", "channel": "UPI", "status": "SETTLED", "timestamp": "2026-10-05T14:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_PROPERTY_PURCHASE",
            "title": "Legitimate Property Purchase (Loan Funded)",
            "expected_suspicious": False,
            "payload": {
                "customer_profile": {"customer_id": "SIM_PROP", "customer_type": "INDIVIDUAL", "occupation": "Senior Executive", "declared_income": 250000},
                "accounts": [{"account_id": "ACC_PROP", "account_type": "savings"}],
                "transaction_history": _hist("ACC_PROP", 8, 12000.0) + [
                    {"txn_id": "LOAN_IN", "from_account_id": "HDFC_HOME_LOAN", "to_account_id": "ACC_PROP", "amount": 500000, "currency": "INR", "txn_type": "credit", "channel": "RTGS", "purpose": "LOAN_DISBURSEMENT", "status": "SETTLED", "timestamp": "2026-10-04T11:00:00+00:00"},
                ],
                "target_transaction": {"txn_id": "PROP_OUT", "from_account_id": "ACC_PROP", "to_account_id": "BUILDER_ESCROW", "amount": 490000, "currency": "INR", "txn_type": "debit", "channel": "RTGS", "purpose": "PROPERTY_PURCHASE", "status": "SETTLED", "timestamp": "2026-10-06T15:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_MEDICAL_EMERGENCY",
            "title": "Legitimate Medical Emergency Surge",
            "expected_suspicious": False,
            "payload": {
                "customer_profile": {"customer_id": "SIM_MED", "customer_type": "INDIVIDUAL", "occupation": "Salaried Employee", "declared_income": 90000},
                "accounts": [{"account_id": "ACC_MED", "account_type": "savings"}],
                "transaction_history": _hist("ACC_MED", 8, 4000.0, cp="APOLLO_HOSPITAL", ch="ONLINE"),
                "target_transaction": {"txn_id": "MED_SURGE", "from_account_id": "ACC_MED", "to_account_id": "APOLLO_HOSPITAL", "amount": 180000, "currency": "INR", "txn_type": "debit", "channel": "ONLINE", "purpose": "MEDICAL", "status": "SETTLED", "timestamp": "2026-10-06T16:00:00+00:00"},
            },
        },
        {
            "template_id": "TPL_NORMAL_BUSINESS",
            "title": "Normal SME Business Operations",
            "expected_suspicious": False,
            "payload": {
                "customer_profile": {"customer_id": "SIM_BIZ", "customer_type": "BUSINESS", "occupation": "Wholesale Merchant", "declared_income": 450000},
                "accounts": [{"account_id": "ACC_BIZ", "account_type": "current"}],
                "transaction_history": _hist("ACC_BIZ", 8, 45000.0, cp="SUPPLIER_1", ch="NEFT"),
                "target_transaction": {"txn_id": "BIZ_INV", "from_account_id": "ACC_BIZ", "to_account_id": "SUPPLIER_1", "amount": 52000, "currency": "INR", "txn_type": "debit", "channel": "NEFT", "purpose": "VENDOR_INVOICE", "status": "SETTLED", "timestamp": "2026-10-06T12:00:00+00:00"},
            },
        },
    ]


def simulate_custom_studio_scenario(
    req: Any,
    detector_service: Any,
) -> dict[str, Any]:
    """
    Executes an ephemeral, DB-free custom AML simulation using the actual production
    MultiDetectorService + CustomerBehaviorProfiler + canonical evidence pack.
    """
    from detection.evidence_pack import build_canonical_non_sar_evidence_pack
    from graph.graph_builder import parse_timestamp_strict
    from ml.customer_behavior_profiler import CustomerBehaviorProfiler

    target_txn = dict(req.target_transaction or {})
    if not target_txn.get("txn_id"):
        target_txn["txn_id"] = f"SIM_TARGET_{uuid4().hex[:6]}"
    target_ts = parse_timestamp_strict(target_txn.get("timestamp"))
    if target_ts is None:
        raise HTTPException(status_code=422, detail="target_transaction.timestamp must be a valid ISO-8601 timestamp.")
    try:
        target_amt = float(target_txn.get("amount", 0.0))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="target_transaction.amount must be numeric.") from exc
    if target_amt <= 0:
        raise HTTPException(status_code=422, detail="target_transaction.amount must be strictly positive.")

    ref_ts = parse_timestamp_strict(req.reference_timestamp) if req.reference_timestamp else target_ts
    if req.reference_timestamp and ref_ts is None:
        raise HTTPException(status_code=422, detail="reference_timestamp must be a valid ISO-8601 timestamp.")
    assert ref_ts is not None

    history = [dict(t) for t in (req.transaction_history or [])]
    for idx, t in enumerate(history):
        if parse_timestamp_strict(t.get("timestamp")) is None:
            raise HTTPException(status_code=422, detail=f"transaction_history[{idx}].timestamp is invalid.")

    all_txns = history + [target_txn]
    all_txns = [
        t for t in all_txns
        if (parse_timestamp_strict(t.get("timestamp")) or ref_ts) <= ref_ts
    ]
    all_txns.sort(key=lambda t: (str(t.get("timestamp") or ""), str(t.get("txn_id") or "")))

    cust_prof = dict(req.customer_profile or {})
    cid = str(cust_prof.get("customer_id") or f"SIM_CUST_{uuid4().hex[:6]}")
    cust_prof.setdefault("customer_id", cid)
    cust_prof.setdefault("customer_type", "INDIVIDUAL")
    cust_prof.setdefault("occupation", "Salaried Employee")
    cust_prof.setdefault("declared_income", 60000.0)

    accts = [dict(a) for a in (req.accounts or [])]
    if not accts:
        inferred_acc = str(target_txn.get("account_id") or target_txn.get("from_account_id") or target_txn.get("to_account_id") or "SIM_ACC_1")
        accts = [{"account_id": inferred_acc, "account_type": "savings"}]
    owned_ids = {str(a["account_id"]) for a in accts if a.get("account_id")}

    ownership_aliases: dict[str, str] = {}
    for rel in (req.ownership_relationships or []):
        if rel.get("account_id") and rel.get("owner_id"):
            ownership_aliases[str(rel["account_id"])] = str(rel["owner_id"])

    aw_cutoff = ref_ts - timedelta(days=7)
    aw_txns = [t for t in all_txns if (parse_timestamp_strict(t.get("timestamp")) or ref_ts) >= aw_cutoff]
    prior_txns = [t for t in all_txns if (parse_timestamp_strict(t.get("timestamp")) or ref_ts) < aw_cutoff]
    span_days = 0.0
    if len(prior_txns) >= 2:
        dts = [parse_timestamp_strict(t.get("timestamp")) for t in prior_txns]
        dts = [d for d in dts if d is not None]
        if len(dts) >= 2:
            span_days = (max(dts) - min(dts)).total_seconds() / 86400.0
    has_hist = len(prior_txns) >= 5 and span_days >= 21.0

    profiler = CustomerBehaviorProfiler(peer_scorer=getattr(detector_service.anomaly_detector, "peer_scorer", None))
    behav_profile = profiler.profile_transaction(
        target_txn,
        all_txns,
        as_of_time=ref_ts.isoformat(),
        owned_account_ids=owned_ids,
        customer_context=cust_prof,
        ownership_aliases=ownership_aliases or None,
    )

    enrichment = {
        "customer_found": True,
        "customer_profile": cust_prof,
        "kyc": {"verification_status": "VERIFIED", "address_verification_status": "VERIFIED"},
        "customer_accounts": accts,
        "accounts": accts,
        "network_accounts": accts,
        "transactions": all_txns,
        "network_transactions": all_txns,
        "alert_window_transactions": aw_txns,
        "alert_window_transaction_count": len(aw_txns),
        "alert_window_total_inflow": sum(float(t.get("amount") or 0) for t in aw_txns if t.get("txn_type") == "credit"),
        "alert_window_total_outflow": sum(float(t.get("amount") or 0) for t in aw_txns if t.get("txn_type") == "debit"),
        "historical_avg": float(cust_prof.get("declared_income") or 60000.0),
        "observed_months_count": 3 if has_hist else 0,
        "has_historical_baseline": has_hist,
        "prior_txn_count": len(prior_txns),
        "prior_history_span_days": round(span_days, 2),
        "dominant_destination_country": str(target_txn.get("destination_country") or target_txn.get("country") or "IN"),
        "readiness": {"missing_items": []},
        "behavioural_profile": behav_profile,
    }
    alert_payload = {
        "alert_id": f"SIM_{uuid4().hex[:8].upper()}",
        "customer_id": cid,
        "customer_profile": cust_prof["occupation"],
        "customer_financials": {
            "declared_monthly_income": cust_prof["declared_income"],
            "avg_monthly_deposits_12m": cust_prof["declared_income"],
            "observed_months_count": enrichment["observed_months_count"],
        },
        "transactions": {
            "transaction_count": len(aw_txns),
            "total_amount": enrichment["alert_window_total_inflow"] + enrichment["alert_window_total_outflow"],
            "time_window_days": 7,
            "destination_country": enrichment["dominant_destination_country"],
            "lookback_days": req.lookback_days,
        },
    }

    run = detector_service.run_analysis(
        alert_payload=alert_payload,
        enrichment=enrichment,
        as_of_time=ref_ts.isoformat(),
        case_id=f"SIM_CASE_{uuid4().hex[:8]}",
        record_ledger=False,
    )
    run_dict = run.model_dump()
    evidence_pack = build_canonical_non_sar_evidence_pack(
        analysis_run=run_dict,
        enrichment=enrichment,
        readiness=enrichment["readiness"],
        accounts=accts,
    )
    det_res = run_dict.get("detector_results") or {}
    return {
        "rule_engine": det_res.get("rules_engine") or {},
        "isolation_forest": det_res.get("isolation_forest") or {},
        "peer_robust": {
            "cohort": (behav_profile.get("history_quality") or {}).get("cohort"),
            "findings": [f for f in (det_res.get("isolation_forest") or {}).get("findings", [])],
        },
        "graph_detector": det_res.get("graph_detector") or {},
        "behavioural_profile": run.behavioural_profile or behav_profile,
        "hybrid_aggregation": {
            "composite_score": run.composite_score,
            "risk_tier": run.risk_tier,
            "weights": {"rules_engine": 0.35, "isolation_forest": 0.25, "graph_detector": 0.40},
            "warnings": run.warnings,
        },
        "policy_decision": run.policy_decision.model_dump(),
        "evidence_pack": evidence_pack,
        "historical_baseline": {
            "prior_txn_count": len(prior_txns),
            "history_span_days": round(span_days, 2),
            "has_historical_baseline": has_hist,
            "confidence": behav_profile.get("confidence", 0.0),
        },
        "escalation_explanation": " ".join(run.policy_decision.rationale),
    }

