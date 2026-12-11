from __future__ import annotations

import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.exc import OperationalError

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from backend.database import (
    Account,
    AccountOwnership,
    AlertRecord,
    Customer,
    KycRecord,
    SessionLocal,
    Transaction,
    init_db,
)

RANDOM = random.Random(42)
NOW_UTC = datetime.now(timezone.utc)


def _random_ts(days_back: int = 365) -> datetime:
    return NOW_UTC - timedelta(
        days=RANDOM.randint(0, days_back),
        hours=RANDOM.randint(0, 23),
        minutes=RANDOM.randint(0, 59),
    )


def _normal_txn_amount() -> float:
    return round(RANDOM.uniform(1500, 45000), 2)


def _suspicious_credit_amount() -> float:
    return round(RANDOM.uniform(35000, 85000), 2)


def ensure_kyc_and_alerts_for_seeded_customers() -> None:
    """Safely adds KYC records, ownership records, and initial alerts if missing."""
    init_db()
    with SessionLocal() as session:
        existing_kyc = {k.customer_id for k in session.query(KycRecord).all()}
        kyc_specs = [
            ("KYC_1001", "CUST_1001", "VERIFIED", "PAN", "PAN-XXXX-4821", "VERIFIED", "Family Allowance / Education Stipend", "Parent Savings", "MEDIUM"),
            ("KYC_1002", "CUST_1002", "VERIFIED", "PAN", "PAN-XXXX-7193", "VERIFIED", "Salaried Employment - Tech Corp", "Employment Income", "LOW"),
            ("KYC_1003", "CUST_1003", "VERIFIED", "PAN", "PAN-XXXX-3309", "VERIFIED", "Retail Store Revenue", "Business Income", "LOW"),
            ("KYC_1004", "CUST_1004", "PENDING", "PASSPORT", "PASS-XXXX-9012", "VERIFIED", "Freelance Design Retainers", "Self-Employed Income", "LOW"),
        ]
        for kyc_id, cid, v_stat, doc_type, doc_ref, addr_stat, sof, sow, risk in kyc_specs:
            if cid not in existing_kyc and session.get(Customer, cid) is not None:
                session.add(
                    KycRecord(
                        kyc_id=kyc_id,
                        customer_id=cid,
                        verification_status=v_stat,
                        verification_date=NOW_UTC - timedelta(days=180) if v_stat == "VERIFIED" else None,
                        identity_document_type=doc_type,
                        identity_document_reference=doc_ref,
                        address_verification_status=addr_stat,
                        source_of_funds=sof,
                        source_of_wealth=sow,
                        beneficial_ownership_information={"self_owned": True, "ubos": []},
                        risk_assessment=f"Initial onboarding risk assessment: {risk}",
                        last_reviewed_at=NOW_UTC - timedelta(days=90),
                        is_demo=False,
                    )
                )

        existing_ownerships = {(o.account_id, o.customer_id) for o in session.query(AccountOwnership).all()}
        for acc in session.query(Account).all():
            if (acc.account_id, acc.customer_id) not in existing_ownerships:
                session.add(
                    AccountOwnership(
                        ownership_id=f"OWN_{acc.account_id}_{acc.customer_id}",
                        account_id=acc.account_id,
                        customer_id=acc.customer_id,
                        ownership_role="PRIMARY_HOLDER",
                        ownership_percentage=100.0,
                        is_demo=bool(acc.is_demo),
                    )
                )

        existing_alerts = {a.alert_id for a in session.query(AlertRecord).all()}
        alert_specs = [
            ("ALT_CORE_7821", "CUST_1001", "ACC_9001", "TXN_MONITOR_V2", "HIGH_VOLUME_OUTBOUND", "Automated monitoring flagged unusual outbound remittance velocity vs student profile", "OPEN", 365),
            ("ALT_CORE_1029", "CUST_1002", "ACC_9002", "TXN_MONITOR_V2", "PERIODIC_REVIEW", "Scheduled periodic review for salaried retail account", "OPEN", 365),
            ("ALT_CORE_2040", "CUST_1003", "ACC_9003", "TXN_MONITOR_V2", "MERCHANT_REVIEW", "Routine merchant account review", "OPEN", 365),
        ]
        for aid, cid, acc_id, src, cat, desc, st, lb in alert_specs:
            if aid not in existing_alerts and session.get(Customer, cid) is not None:
                session.add(
                    AlertRecord(
                        alert_id=aid,
                        customer_id=cid,
                        account_id=acc_id,
                        source_system=src,
                        upstream_category=cat,
                        upstream_description=desc,
                        status=st,
                        alert_timestamp=NOW_UTC - timedelta(hours=4),
                        lookback_days=lb,
                        is_demo=False,
                    )
                )

        session.commit()


def seed() -> None:
    init_db()

    customers = [
        Customer(customer_id="CUST_1001", name="Arjun Malhotra", full_name="Arjun Malhotra", occupation="Student", customer_type="INDIVIDUAL", monthly_income=120000.0, declared_income=120000.0, risk_rating="MEDIUM"),
        Customer(customer_id="CUST_1002", name="Neha Kulkarni", full_name="Neha Kulkarni", occupation="Software Engineer", customer_type="INDIVIDUAL", monthly_income=175000.0, declared_income=175000.0, risk_rating="LOW"),
        Customer(customer_id="CUST_1003", name="Rahul Sharma", full_name="Rahul Sharma", occupation="Retail Business Owner", customer_type="INDIVIDUAL", monthly_income=95000.0, declared_income=95000.0, risk_rating="LOW"),
        Customer(customer_id="CUST_1004", name="Priya Menon", full_name="Priya Menon", occupation="Freelance Designer", customer_type="INDIVIDUAL", monthly_income=70000.0, declared_income=70000.0, risk_rating="LOW"),
    ]

    accounts = [
        Account(account_id="ACC_9001", customer_id="CUST_1001", account_type="current", currency="INR", country="IN", opened_date=NOW_UTC - timedelta(days=980)),
        Account(account_id="ACC_9002", customer_id="CUST_1002", account_type="savings", currency="INR", country="IN", opened_date=NOW_UTC - timedelta(days=820)),
        Account(account_id="ACC_9003", customer_id="CUST_1003", account_type="current", currency="INR", country="IN", opened_date=NOW_UTC - timedelta(days=740)),
        Account(account_id="ACC_9004", customer_id="CUST_1004", account_type="savings", currency="INR", country="IN", opened_date=NOW_UTC - timedelta(days=670)),
    ]

    counterparties_local = ["ABC Traders", "Sunrise Retail", "Metro Supplies", "BlueRock LLC", "Om Sai Services"]
    counterparties_foreign = ["Gulf Exports FZE", "Desert Link Holdings", "Al Noor Trading", "Emirates Flow LLC"]

    transactions: list[Transaction] = []

    txn_counter = 1
    for account_id in ["ACC_9002", "ACC_9003", "ACC_9004"]:
        for _ in range(10):
            txn_type = "credit" if RANDOM.random() < 0.55 else "debit"
            country = "IN" if RANDOM.random() < 0.95 else RANDOM.choice(["SG", "GB"])
            cp = RANDOM.choice(counterparties_local)
            is_credit = txn_type == "credit"
            transactions.append(
                Transaction(
                    txn_id=f"TXN_{txn_counter:05d}",
                    account_id=account_id,
                    from_account_id=None if is_credit else account_id,
                    to_account_id=account_id if is_credit else None,
                    amount=_normal_txn_amount(),
                    currency="INR",
                    txn_type=txn_type,
                    transaction_type="EXTERNAL_DEPOSIT" if is_credit else "EXTERNAL_WITHDRAWAL",
                    channel="NEFT",
                    status="SETTLED",
                    country=country,
                    origin_country=country if is_credit else "IN",
                    destination_country="IN" if is_credit else country,
                    counterparty=cp,
                    timestamp=_random_ts(360),
                    source_system="CORE_BANKING",
                )
            )
            txn_counter += 1

    alert_window_start = NOW_UTC - timedelta(days=3)
    for i in range(28):
        in_ts = alert_window_start + timedelta(hours=i * 2)
        out_ts = in_ts + timedelta(minutes=35)

        in_amount = _suspicious_credit_amount()
        transactions.append(
            Transaction(
                txn_id=f"TXN_{txn_counter:05d}",
                account_id="ACC_9001",
                from_account_id=None,
                to_account_id="ACC_9001",
                amount=in_amount,
                currency="INR",
                txn_type="credit",
                transaction_type="EXTERNAL_DEPOSIT",
                channel="IMPS",
                status="SETTLED",
                country="IN",
                origin_country="IN",
                destination_country="IN",
                counterparty=RANDOM.choice(counterparties_local),
                timestamp=in_ts,
                source_system="CORE_BANKING",
            )
        )
        txn_counter += 1

        transactions.append(
            Transaction(
                txn_id=f"TXN_{txn_counter:05d}",
                account_id="ACC_9001",
                from_account_id="ACC_9001",
                to_account_id=None,
                amount=round(in_amount * RANDOM.uniform(0.94, 0.995), 2),
                currency="INR",
                txn_type="debit",
                transaction_type="INTERNATIONAL_TRANSFER",
                channel="SWIFT",
                status="SETTLED",
                country="UAE",
                origin_country="IN",
                destination_country="UAE",
                counterparty=RANDOM.choice(counterparties_foreign),
                timestamp=out_ts,
                source_system="CORE_BANKING",
            )
        )
        txn_counter += 1

    for _ in range(8):
        transactions.append(
            Transaction(
                txn_id=f"TXN_{txn_counter:05d}",
                account_id="ACC_9001",
                from_account_id=None,
                to_account_id="ACC_9001",
                amount=round(RANDOM.uniform(8000, 18000), 2),
                currency="INR",
                txn_type="credit",
                transaction_type="EXTERNAL_DEPOSIT",
                channel="NEFT",
                status="SETTLED",
                country="IN",
                origin_country="IN",
                destination_country="IN",
                counterparty=RANDOM.choice(counterparties_local),
                timestamp=_random_ts(300),
                source_system="CORE_BANKING",
            )
        )
        txn_counter += 1

    with SessionLocal() as session:
        session.query(Transaction).filter(Transaction.is_demo == False).delete()  # noqa: E712
        session.query(AccountOwnership).filter(AccountOwnership.is_demo == False).delete()  # noqa: E712
        session.query(AlertRecord).filter(AlertRecord.is_demo == False).delete()  # noqa: E712
        session.query(KycRecord).filter(KycRecord.is_demo == False).delete()  # noqa: E712
        session.query(Account).filter(Account.is_demo == False).delete()  # noqa: E712
        session.query(Customer).filter(Customer.is_demo == False).delete()  # noqa: E712

        session.add_all(customers)
        session.add_all(accounts)
        session.add_all(transactions)
        session.commit()

    ensure_kyc_and_alerts_for_seeded_customers()
    print(f"Seeded {len(customers)} customers, {len(accounts)} accounts, {len(transactions)} transactions, plus KYC & alerts.")


if __name__ == "__main__":
    try:
        seed()
    except OperationalError as exc:
        raise SystemExit(
            "Failed to connect to PostgreSQL. Set DATABASE_URL to a valid database, "
            "for example: postgresql://postgres:postgres@localhost:5432/sar_audit"
        ) from exc
