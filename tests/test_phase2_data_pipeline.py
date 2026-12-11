from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi import HTTPException

from backend.database import Account, AccountOwnership, Customer, SessionLocal, Transaction
from backend.enrichment import build_investigation_context, classify_customer_direction
from backend.schemas import StudioTransactionCreateRequest, StudioTransactionUpdateRequest
from backend.scenario_studio import create_studio_transaction, update_studio_transaction


def _cleanup_prefix(prefix: str) -> None:
    with SessionLocal() as s:
        s.query(Transaction).filter(Transaction.txn_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.query(AccountOwnership).filter(AccountOwnership.account_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.query(Account).filter(Account.account_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.query(Customer).filter(Customer.customer_id.like(f"{prefix}%")).delete(synchronize_session=False)
        s.commit()


def test_inter_customer_transfer_stored_as_sender_debit_counts_as_recipient_inflow() -> None:
    """Regression test for AUD-BUG-001: ownership-aware directional flow classification."""
    prefix = f"PH2_001_{uuid4().hex[:6]}_"
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    sender_cid, recip_cid = f"{prefix}CUST_S", f"{prefix}CUST_R"
    sender_acc, recip_acc = f"{prefix}ACC_S", f"{prefix}ACC_R"
    recip_acc_2 = f"{prefix}ACC_R2"
    try:
        with SessionLocal() as s:
            s.add_all([
                Customer(customer_id=sender_cid, full_name="Sender User", name="Sender User", occupation="Business", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Customer(customer_id=recip_cid, full_name="Recipient User", name="Recipient User", occupation="Business", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Account(account_id=sender_acc, customer_id=sender_cid, account_type="SAVINGS", opened_date=now - timedelta(days=90), current_balance=500000.0, is_demo=False),
                Account(account_id=recip_acc, customer_id=recip_cid, account_type="SAVINGS", opened_date=now - timedelta(days=90), current_balance=50000.0, is_demo=False),
                Account(account_id=recip_acc_2, customer_id=recip_cid, account_type="SAVINGS", opened_date=now - timedelta(days=90), current_balance=20000.0, is_demo=False),
                # Sender-side debit record (from_account_id -> to_account_id)
                Transaction(
                    txn_id=f"{prefix}TXN_1", account_id=sender_acc, from_account_id=sender_acc, to_account_id=recip_acc,
                    amount=400000.0, currency="INR", txn_type="debit", transaction_type="TRANSFER", channel="NEFT",
                    status="SETTLED", country="IN", counterparty=recip_acc, timestamp=now, is_demo=False,
                ),
                # Self internal transfer between recipient's two owned accounts (must NOT inflate external inflow)
                Transaction(
                    txn_id=f"{prefix}TXN_SELF", account_id=recip_acc, from_account_id=recip_acc, to_account_id=recip_acc_2,
                    amount=50000.0, currency="INR", txn_type="debit", transaction_type="TRANSFER", channel="NEFT",
                    status="SETTLED", country="IN", counterparty=recip_acc_2, timestamp=now + timedelta(hours=1), is_demo=False,
                ),
            ])
            s.commit()

        assert classify_customer_direction({"from_account_id": sender_acc, "to_account_id": recip_acc, "txn_type": "debit"}, {recip_acc, recip_acc_2}) == "inflow"
        assert classify_customer_direction({"from_account_id": recip_acc, "to_account_id": recip_acc_2, "txn_type": "debit"}, {recip_acc, recip_acc_2}) == "internal_transfer"

        ctx = build_investigation_context(recip_cid, lookback_days=365)
        assert ctx["alert_window_total_inflow"] == 400000.0
        assert ctx["alert_window_internal_transfer"] == 50000.0
        assert sender_acc in ctx["new_counterparties"]
    finally:
        _cleanup_prefix(prefix)


def test_custom_studio_window_start_preserves_prior_historical_baseline() -> None:
    """Regression test for AUD-BUG-002: explicit window_start must NOT zero out pre-window history."""
    prefix = f"PH2_002_{uuid4().hex[:6]}_"
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    cid, acc = f"{prefix}CUST", f"{prefix}ACC"
    try:
        with SessionLocal() as s:
            s.add(Customer(customer_id=cid, full_name="Baseline User", name="Baseline User", occupation="Retail", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False))
            s.add(Account(account_id=acc, customer_id=cid, account_type="SAVINGS", opened_date=t0 - timedelta(days=120), current_balance=80000.0, is_demo=False))
            # 6 settled prior transactions spanning 30 days strictly BEFORE window_start
            for i in range(6):
                s.add(Transaction(
                    txn_id=f"{prefix}PRIOR_{i}", account_id=acc, from_account_id=f"{prefix}EXT_{i%2}", to_account_id=acc,
                    amount=25000.0, currency="INR", txn_type="credit", transaction_type="TRANSFER", channel="NEFT",
                    status="SETTLED", country="IN", counterparty=f"{prefix}EXT_{i%2}", timestamp=t0 - timedelta(days=15 + i * 5), is_demo=False,
                ))
            # 1 alert-window txn inside [t0 - 7d, t0]
            s.add(Transaction(
                txn_id=f"{prefix}CUR_1", account_id=acc, from_account_id=f"{prefix}EXT_0", to_account_id=acc,
                amount=30000.0, currency="INR", txn_type="credit", transaction_type="TRANSFER", channel="NEFT",
                status="SETTLED", country="IN", counterparty=f"{prefix}EXT_0", timestamp=t0 - timedelta(days=1), is_demo=False,
            ))
            s.commit()

        ctx = build_investigation_context(cid, lookback_days=365, window_start=t0 - timedelta(days=7), window_end=t0)
        assert ctx["prior_txn_count"] == 6
        assert ctx["prior_history_span_days"] >= 21
        assert ctx["has_historical_baseline"] is True
        assert ctx["historical_avg"] > 0.0
    finally:
        _cleanup_prefix(prefix)


def test_cross_month_one_day_span_does_not_qualify_as_historical_baseline() -> None:
    """Checks strict >=21d duration rule so Jan 31 + Feb 1 cross-month 1-day artifact cannot trigger AML-010 surge."""
    prefix = f"PH2_CM_{uuid4().hex[:6]}_"
    t0 = datetime(2026, 2, 10, 12, 0, tzinfo=timezone.utc)
    cid, acc = f"{prefix}CUST", f"{prefix}ACC"
    try:
        with SessionLocal() as s:
            s.add(Customer(customer_id=cid, full_name="Short Span", name="Short Span", occupation="Business", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False))
            s.add(Account(account_id=acc, customer_id=cid, account_type="SAVINGS", opened_date=t0 - timedelta(days=30), current_balance=50000.0, is_demo=False))
            # 3 on Jan 31 + 3 on Feb 1 (2 calendar months, only 1 day span!)
            for idx, dt in enumerate([
                datetime(2026, 1, 31, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 1, 31, 14, 0, tzinfo=timezone.utc),
                datetime(2026, 1, 31, 18, 0, tzinfo=timezone.utc),
                datetime(2026, 2, 1, 9, 0, tzinfo=timezone.utc),
                datetime(2026, 2, 1, 11, 0, tzinfo=timezone.utc),
                datetime(2026, 2, 1, 15, 0, tzinfo=timezone.utc),
            ]):
                s.add(Transaction(
                    txn_id=f"{prefix}P_{idx}", account_id=acc, from_account_id=f"{prefix}EXT_0", to_account_id=acc,
                    amount=10000.0, currency="INR", txn_type="credit", transaction_type="TRANSFER", channel="NEFT",
                    status="SETTLED", country="IN", counterparty=f"{prefix}EXT_0", timestamp=dt, is_demo=False,
                ))
            s.add(Transaction(
                txn_id=f"{prefix}CUR", account_id=acc, from_account_id=f"{prefix}EXT_NEW", to_account_id=acc,
                amount=15000.0, currency="INR", txn_type="credit", transaction_type="TRANSFER", channel="NEFT",
                status="SETTLED", country="IN", counterparty=f"{prefix}EXT_NEW", timestamp=t0 - timedelta(days=1), is_demo=False,
            ))
            s.commit()

        ctx = build_investigation_context(cid, lookback_days=365, window_start=t0 - timedelta(days=7), window_end=t0)
        assert ctx["prior_txn_count"] == 6
        assert ctx["observed_prior_months"] == 2
        assert ctx["prior_history_span_days"] < 21
        assert ctx["has_historical_baseline"] is False
    finally:
        _cleanup_prefix(prefix)


def test_point_in_time_window_end_excludes_future_hop_transactions() -> None:
    """Regression test for AUD-BUG-003: future hop transactions > window_end must NEVER appear."""
    prefix = f"PH2_003_{uuid4().hex[:6]}_"
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    cid1, cid2 = f"{prefix}C1", f"{prefix}C2"
    a1, a2, a3 = f"{prefix}A1", f"{prefix}A2", f"{prefix}A3"
    try:
        with SessionLocal() as s:
            s.add_all([
                Customer(customer_id=cid1, full_name="Hop One", name="Hop One", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Customer(customer_id=cid2, full_name="Hop Two", name="Hop Two", occupation="Trader", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False),
                Account(account_id=a1, customer_id=cid1, account_type="SAVINGS", opened_date=t0 - timedelta(days=60), current_balance=500000.0, is_demo=False),
                Account(account_id=a2, customer_id=cid2, account_type="SAVINGS", opened_date=t0 - timedelta(days=60), current_balance=300000.0, is_demo=False),
                Account(account_id=a3, customer_id=cid2, account_type="CURRENT", opened_date=t0 - timedelta(days=60), current_balance=100000.0, is_demo=False),
                Transaction(txn_id=f"{prefix}PAST", account_id=a1, from_account_id=a1, to_account_id=a2, amount=100000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a2, timestamp=t0 - timedelta(days=1), is_demo=False),
                Transaction(txn_id=f"{prefix}FUTURE", account_id=a2, from_account_id=a2, to_account_id=a3, amount=99000.0, currency="INR", txn_type="debit", status="SETTLED", country="IN", counterparty=a3, timestamp=t0 + timedelta(days=15), is_demo=False),
            ])
            s.commit()

        ctx = build_investigation_context(cid1, lookback_days=365, window_end=t0)
        net_ids = {t["txn_id"] for t in ctx["network_transactions"]}
        assert f"{prefix}PAST" in net_ids
        assert f"{prefix}FUTURE" not in net_ids
        # Also verify AUD-BUG-006: customer_accounts separated from stranger network_accounts + balance populated
        assert [a["account_id"] for a in ctx["customer_accounts"]] == [a1]
        neighbor = next(a for a in ctx["network_accounts"] if a["account_id"] == a2)
        assert neighbor["current_balance"] == 300000.0
        assert neighbor["opened_date"] is not None
    finally:
        _cleanup_prefix(prefix)


def test_cross_currency_and_window_isolated_historical_baseline() -> None:
    """Regression test for AUD-BUG-005: prior monthly deposits convert USD/INR via FX and exclude alert spike."""
    prefix = f"PH2_005_{uuid4().hex[:6]}_"
    t0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    cid, acc = f"{prefix}CUST", f"{prefix}ACC"
    try:
        with SessionLocal() as s:
            s.add(Customer(customer_id=cid, full_name="FX User", name="FX User", occupation="Exporter", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False))
            s.add(Account(account_id=acc, customer_id=cid, account_type="CURRENT", opened_date=t0 - timedelta(days=90), current_balance=100000.0, is_demo=False))
            # Prior month: 1,000 USD (84,000 INR)
            s.add(Transaction(txn_id=f"{prefix}USD_PRIOR", account_id=acc, from_account_id=f"{prefix}BUYER", to_account_id=acc, amount=1000.0, currency="USD", txn_type="credit", status="SETTLED", country="US", counterparty=f"{prefix}BUYER", timestamp=t0 - timedelta(days=35), is_demo=False))
            # Alert window spike: 10,00,000 INR (must NOT inflate historical_avg)
            s.add(Transaction(txn_id=f"{prefix}SPIKE", account_id=acc, from_account_id=f"{prefix}BUYER", to_account_id=acc, amount=1000000.0, currency="INR", txn_type="credit", status="SETTLED", country="IN", counterparty=f"{prefix}BUYER", timestamp=t0 - timedelta(days=1), is_demo=False))
            s.commit()

        ctx = build_investigation_context(cid, lookback_days=365, window_end=t0)
        assert ctx["historical_avg"] == pytest.approx(84000.0, abs=0.01)
        assert ctx["alert_window_total_inflow"] == pytest.approx(1000000.0, abs=0.01)
    finally:
        _cleanup_prefix(prefix)


def test_studio_transaction_validation_and_update_sync() -> None:
    """Regression test for AUD-BUG-007: endpoint mismatch check, unique reference_id, and country sync on update."""
    prefix = f"PH2_007_{uuid4().hex[:6]}_"
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    cid, a1, a2 = f"{prefix}CUST", f"{prefix}A1", f"{prefix}A2"
    try:
        with SessionLocal() as s:
            s.add(Customer(customer_id=cid, full_name="Studio Val", name="Studio Val", occupation="Business", declared_income=100000.0, monthly_income=100000.0, risk_rating="LOW", is_demo=False))
            s.add_all([
                Account(account_id=a1, customer_id=cid, account_type="SAVINGS", opened_date=now, current_balance=50000.0, is_demo=False),
                Account(account_id=a2, customer_id=cid, account_type="SAVINGS", opened_date=now, current_balance=50000.0, is_demo=False),
            ])
            s.commit()

        with pytest.raises(HTTPException) as exc:
            create_studio_transaction(
                StudioTransactionCreateRequest(
                    txn_id=f"{prefix}BAD",
                    account_id=a2,
                    from_account_id=a1,
                    to_account_id=f"{prefix}EXT",
                    amount=5000.0,
                    currency="INR",
                    timestamp=now.isoformat(),
                ),
                actor_id="tester",
            )
        assert exc.value.status_code == 422

        created = create_studio_transaction(
            StudioTransactionCreateRequest(
                txn_id=f"{prefix}OK",
                from_account_id=a1,
                to_account_id=f"{prefix}EXT",
                amount=5000.0,
                currency="INR",
                destination_country="US",
                reference_id=f"{prefix}REF1",
                timestamp=now.isoformat(),
            ),
            actor_id="tester",
        )
        assert created["country"] == "US"

        updated = update_studio_transaction(
            f"{prefix}OK",
            StudioTransactionUpdateRequest(destination_country="SG"),
            actor_id="tester",
        )
        assert updated["destination_country"] == "SG"
        assert updated["country"] == "SG"
    finally:
        _cleanup_prefix(prefix)
