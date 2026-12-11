from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import logging
import os
from typing import Any, Iterator
from uuid import UUID

import psycopg2
from psycopg2 import sql
from psycopg2.extras import Json, RealDictCursor
from dotenv import load_dotenv
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from audit.ledger import append_ledger_block

load_dotenv()

logger = logging.getLogger("aml.database")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _is_valid_uuid(value: str | None) -> bool:
    if not value or not isinstance(value, str):
        return False
    try:
        UUID(str(value).strip())
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def get_database_url() -> str:
    url = os.getenv(
        "DATABASE_URL",
        "postgresql://postgres:postgres@localhost:5432/sar_audit",
    )
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql://", 1)
    return url


def get_sqlalchemy_database_url() -> str:
    url = get_database_url()
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg2://", 1)
    return url


# ════════════════════════════════════════════════════════
# SQLALCHEMY ORM MODELS (Customer, KYC, Account, Ownership, Transaction, Alert)
# ════════════════════════════════════════════════════════

class Base(DeclarativeBase):
    pass


class Customer(Base):
    __tablename__ = "customers"

    customer_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    # Preserved legacy columns
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    occupation: Mapped[str] = mapped_column(String(255), nullable=False)
    monthly_income: Mapped[float] = mapped_column(Float, nullable=False)
    risk_rating: Mapped[str] = mapped_column(String(32), nullable=False)
    # Extended KYC-aligned columns
    full_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    date_of_birth: Mapped[str | None] = mapped_column(String(32), nullable=True)
    customer_type: Mapped[str | None] = mapped_column(String(64), nullable=True, default="INDIVIDUAL")
    declared_income: Mapped[float | None] = mapped_column(Float, nullable=True)
    country_of_residence: Mapped[str | None] = mapped_column(String(64), nullable=True, default="IN")
    nationality: Mapped[str | None] = mapped_column(String(64), nullable=True, default="IN")
    onboarding_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utc_now)
    is_custom_scenario: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    demo_scenario_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utc_now)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utc_now)

    accounts: Mapped[list["Account"]] = relationship(back_populates="customer", cascade="all, delete-orphan")
    kyc_records: Mapped[list["KycRecord"]] = relationship(back_populates="customer", cascade="all, delete-orphan")
    ownerships: Mapped[list["AccountOwnership"]] = relationship(back_populates="customer", cascade="all, delete-orphan")


class KycRecord(Base):
    __tablename__ = "kyc_records"

    kyc_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    verification_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    identity_document_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Always masked or tokenized (e.g., PAN-XXXX-1234 or TOK_...), never raw PII
    identity_document_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    address_verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    source_of_funds: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_of_wealth: Mapped[str | None] = mapped_column(String(255), nullable=True)
    beneficial_ownership_information: Mapped[dict[str, Any] | list[Any] | None] = mapped_column(JSON, nullable=True)
    risk_assessment: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    customer: Mapped[Customer] = relationship(back_populates="kyc_records")


class Account(Base):
    __tablename__ = "accounts"

    account_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    account_type: Mapped[str] = mapped_column(String(64), nullable=False)
    bank_name: Mapped[str | None] = mapped_column(String(128), nullable=True, default="National Commercial Bank")
    opened_date: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    # Extended fields
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="INR")
    country: Mapped[str] = mapped_column(String(64), nullable=False, default="IN")
    account_status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    current_balance: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_joint: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    demo_scenario_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    customer: Mapped[Customer] = relationship(back_populates="accounts")
    transactions: Mapped[list["Transaction"]] = relationship(back_populates="account", cascade="all, delete-orphan")
    ownerships: Mapped[list["AccountOwnership"]] = relationship(back_populates="account", cascade="all, delete-orphan")


class AccountOwnership(Base):
    __tablename__ = "account_ownerships"

    ownership_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.account_id", ondelete="CASCADE"), nullable=False, index=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    ownership_role: Mapped[str] = mapped_column(String(64), nullable=False, default="PRIMARY_HOLDER")
    ownership_percentage: Mapped[float | None] = mapped_column(Float, nullable=True, default=100.0)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    account: Mapped[Account] = relationship(back_populates="ownerships")
    customer: Mapped[Customer] = relationship(back_populates="ownerships")


class Transaction(Base):
    __tablename__ = "transactions"

    txn_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.account_id", ondelete="CASCADE"), nullable=False, index=True)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    txn_type: Mapped[str] = mapped_column(String(16), nullable=False)
    country: Mapped[str] = mapped_column(String(64), nullable=False)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    counterparty: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Extended normalized transfer fields
    from_account_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    to_account_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="INR")
    transaction_type: Mapped[str] = mapped_column(String(32), nullable=False, default="TRANSFER")
    channel: Mapped[str | None] = mapped_column(String(32), nullable=True, default="ONLINE")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="SETTLED")
    origin_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reference_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reversal_reference_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_system: Mapped[str | None] = mapped_column(String(64), nullable=True, default="CORE_BANKING")
    purpose: Mapped[str | None] = mapped_column(String(128), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    demo_scenario_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    account: Mapped[Account] = relationship(back_populates="transactions")

    __table_args__ = (
        Index("idx_transactions_account_ts", "account_id", "timestamp"),
        Index("idx_transactions_counterparty", "counterparty"),
    )


class AlertRecord(Base):
    __tablename__ = "alerts"

    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    account_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_system: Mapped[str] = mapped_column(String(64), nullable=False, default="TRANSACTION_MONITORING")
    # Untrusted descriptive metadata from upstream monitoring (NEVER used as detection evidence)
    upstream_category: Mapped[str | None] = mapped_column(String(128), nullable=True)
    upstream_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN")
    alert_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    lookback_days: Mapped[int] = mapped_column(Integer, nullable=False, default=365)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    demo_scenario_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class CustomScenario(Base):
    __tablename__ = "custom_scenarios"

    scenario_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="NEW_CUSTOMER")
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    time_window_label: Mapped[str] = mapped_column(String(32), nullable=False, default="30d")
    lookback_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


engine = create_engine(get_sqlalchemy_database_url(), future=True, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Iterator[Any]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@contextmanager
def get_connection() -> Iterator[Any]:
    connection = psycopg2.connect(get_database_url())
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db() -> None:
    """
    Safely initializes all core and extended tables, adds missing columns to
    pre-existing tables without dropping/overwriting existing rows, and creates indexes.
    """
    Base.metadata.create_all(bind=engine)

    ddl = """
    CREATE TABLE IF NOT EXISTS cases (
        case_id UUID PRIMARY KEY,
        alert_id TEXT NOT NULL,
        status TEXT NOT NULL,
        risk_score DOUBLE PRECISION,
        risk_level TEXT,
        alert_payload JSONB NOT NULL,
        masked_alert_payload JSONB NOT NULL,
        evidence_pack JSONB,
        retrieval_payload JSONB,
        prompt_payload JSONB,
        validation_payload JSONB,
        final_sar JSONB,
        analyst_review JSONB,
        replay_payload JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    -- Safe additive migrations on cases
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS customer_id TEXT;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS lookback_days INTEGER DEFAULT 365;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS data_completeness JSONB;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS flow_matching JSONB;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS graph_snapshot JSONB;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS demo_scenario_id TEXT;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS is_custom_scenario BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS custom_scenario_id TEXT;
    ALTER TABLE cases ADD COLUMN IF NOT EXISTS time_window_label TEXT;

    CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
    CREATE INDEX IF NOT EXISTS idx_cases_risk_score ON cases(risk_score DESC NULLS LAST);
    CREATE INDEX IF NOT EXISTS idx_cases_updated_at ON cases(updated_at DESC);
    CREATE INDEX IF NOT EXISTS idx_cases_customer_id ON cases(customer_id);
    CREATE INDEX IF NOT EXISTS idx_cases_is_demo ON cases(is_demo);

    -- Safe additive migrations on customers
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS full_name VARCHAR(255);
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS date_of_birth VARCHAR(32);
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS customer_type VARCHAR(64) DEFAULT 'INDIVIDUAL';
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS declared_income DOUBLE PRECISION;
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS country_of_residence VARCHAR(64) DEFAULT 'IN';
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS nationality VARCHAR(64) DEFAULT 'IN';
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS onboarding_date TIMESTAMPTZ DEFAULT NOW();
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS is_custom_scenario BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS demo_scenario_id VARCHAR(128);
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();
    ALTER TABLE customers ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();

    -- Safe backfill of legacy customer rows without overwriting non-null data
    UPDATE customers SET full_name = name WHERE full_name IS NULL;
    UPDATE customers SET declared_income = monthly_income WHERE declared_income IS NULL;

    -- Safe additive migrations on accounts
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS bank_name VARCHAR(128) DEFAULT 'National Commercial Bank';
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS currency VARCHAR(8) NOT NULL DEFAULT 'INR';
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS country VARCHAR(64) NOT NULL DEFAULT 'IN';
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS account_status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE';
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS current_balance DOUBLE PRECISION;
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS is_joint BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS demo_scenario_id VARCHAR(128);
    CREATE INDEX IF NOT EXISTS idx_accounts_customer_id ON accounts(customer_id);
    CREATE INDEX IF NOT EXISTS idx_accounts_is_demo ON accounts(is_demo);

    -- Safe additive migrations on transactions
    ALTER TABLE transactions ALTER COLUMN timestamp DROP NOT NULL;
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS from_account_id VARCHAR(64);
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS to_account_id VARCHAR(64);
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS currency VARCHAR(8) NOT NULL DEFAULT 'INR';
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS transaction_type VARCHAR(32) NOT NULL DEFAULT 'TRANSFER';
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS channel VARCHAR(32) DEFAULT 'ONLINE';
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS status VARCHAR(32) NOT NULL DEFAULT 'SETTLED';
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS origin_country VARCHAR(64);
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS destination_country VARCHAR(64);
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS reference_id VARCHAR(128);
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS reversal_reference_id VARCHAR(128);
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS source_system VARCHAR(64) DEFAULT 'CORE_BANKING';
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS purpose VARCHAR(128);
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS description TEXT;
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS metadata_json JSONB;
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE transactions ADD COLUMN IF NOT EXISTS demo_scenario_id VARCHAR(128);

    CREATE INDEX IF NOT EXISTS idx_transactions_account_ts ON transactions(account_id, timestamp);
    CREATE INDEX IF NOT EXISTS idx_transactions_from_acc ON transactions(from_account_id);
    CREATE INDEX IF NOT EXISTS idx_transactions_to_acc ON transactions(to_account_id);
    CREATE INDEX IF NOT EXISTS idx_transactions_counterparty ON transactions(counterparty);
    CREATE INDEX IF NOT EXISTS idx_transactions_is_demo ON transactions(is_demo);

    -- Safe directional backfill for legacy credit/debit rows without overwriting explicit links
    UPDATE transactions
    SET to_account_id = account_id,
        transaction_type = CASE WHEN LOWER(txn_type) = 'credit' THEN 'EXTERNAL_DEPOSIT' ELSE transaction_type END,
        origin_country = COALESCE(origin_country, country),
        destination_country = COALESCE(destination_country, 'IN')
    WHERE LOWER(txn_type) = 'credit' AND to_account_id IS NULL AND from_account_id IS NULL;

    UPDATE transactions
    SET from_account_id = account_id,
        transaction_type = CASE WHEN LOWER(txn_type) = 'debit' THEN 'EXTERNAL_WITHDRAWAL' ELSE transaction_type END,
        origin_country = COALESCE(origin_country, 'IN'),
        destination_country = COALESCE(destination_country, country)
    WHERE LOWER(txn_type) = 'debit' AND from_account_id IS NULL AND to_account_id IS NULL;

    -- If counterparty matches an existing internal account, link internal transfer endpoint safely
    UPDATE transactions t
    SET from_account_id = t.counterparty
    FROM accounts a
    WHERE t.from_account_id IS NULL AND LOWER(t.txn_type) = 'credit' AND t.counterparty = a.account_id;

    UPDATE transactions t
    SET to_account_id = t.counterparty
    FROM accounts a
    WHERE t.to_account_id IS NULL AND LOWER(t.txn_type) = 'debit' AND t.counterparty = a.account_id;

    CREATE TABLE IF NOT EXISTS audit_events (
        event_id BIGSERIAL PRIMARY KEY,
        case_id UUID NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        event_payload JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_audit_case_id ON audit_events(case_id, created_at);

    CREATE TABLE IF NOT EXISTS analysis_runs (
        run_id TEXT PRIMARY KEY,
        case_id UUID NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL,
        idempotency_key TEXT,
        status TEXT NOT NULL,
        snapshot_hash TEXT NOT NULL,
        composite_score DOUBLE PRECISION NOT NULL,
        risk_tier TEXT NOT NULL,
        policy_action TEXT NOT NULL,
        policy_decision JSONB NOT NULL,
        detector_results JSONB NOT NULL,
        findings JSONB NOT NULL,
        warnings JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_analysis_runs_case_id ON analysis_runs(case_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_analysis_runs_idempotency ON analysis_runs(idempotency_key) WHERE idempotency_key IS NOT NULL;

    ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS rules_version TEXT;
    ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS rules_hash TEXT;
    ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS feature_schema_version TEXT;
    ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS model_versions JSONB;
    ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS flow_matching JSONB;
    ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS data_completeness JSONB;
    ALTER TABLE analysis_runs ADD COLUMN IF NOT EXISTS as_of_time TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS audit_ledger (
        sequence_number BIGINT PRIMARY KEY,
        event_uuid UUID NOT NULL UNIQUE,
        case_id UUID REFERENCES cases(case_id) ON DELETE SET NULL,
        actor_id TEXT NOT NULL,
        action_type TEXT NOT NULL,
        aggregate_type TEXT NOT NULL,
        aggregate_id TEXT,
        payload_hash TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        block_hash TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        hash_version TEXT NOT NULL,
        event_payload JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_ledger_case_id ON audit_ledger(case_id, sequence_number);
    """

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(ddl)


# ════════════════════════════════════════════════════════
# CASE, CUSTOMER, KYC, ACCOUNT, TRANSACTION & ALERT QUERIES
# ════════════════════════════════════════════════════════

def create_case(
    case_id: str,
    alert_payload: dict[str, Any],
    masked_alert_payload: dict[str, Any],
    *,
    customer_id: str | None = None,
    lookback_days: int = 365,
    is_demo: bool = False,
    demo_scenario_id: str | None = None,
) -> None:
    query = """
    INSERT INTO cases (
        case_id,
        alert_id,
        customer_id,
        lookback_days,
        status,
        alert_payload,
        masked_alert_payload,
        is_demo,
        demo_scenario_id,
        created_at,
        updated_at
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """
    now = utc_now()
    eff_customer_id = customer_id or alert_payload.get("customer_id")
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                query,
                (
                    case_id,
                    alert_payload.get("alert_id") or f"INV_{case_id[:8]}",
                    eff_customer_id,
                    int(lookback_days),
                    "INGESTED",
                    Json(alert_payload),
                    Json(masked_alert_payload),
                    bool(is_demo),
                    demo_scenario_id,
                    now,
                    now,
                ),
            )


def update_case(case_id: str, **fields: Any) -> None:
    if not fields or not _is_valid_uuid(case_id):
        return

    assignments = []
    values = []
    fields["updated_at"] = utc_now()
    for key, value in fields.items():
        assignments.append(sql.SQL("{} = %s").format(sql.Identifier(key)))
        if isinstance(value, (dict, list)):
            values.append(Json(value))
        else:
            values.append(value)

    statement = sql.SQL("UPDATE cases SET {} WHERE case_id = %s").format(sql.SQL(", ").join(assignments))
    values.append(case_id)

    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(statement, values)


def append_audit_event(
    case_id: str,
    event_type: str,
    event_payload: dict[str, Any],
    actor_id: str = "system",
) -> None:
    query = """
    INSERT INTO audit_events (case_id, event_type, event_payload)
    VALUES (%s, %s, %s)
    """
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(query, (case_id, event_type, Json(event_payload)))
        # Simultaneously commit event into the cryptographic SHA-256 hash-chained audit_ledger
        append_ledger_block(
            case_id=case_id,
            action_type=event_type,
            payload=event_payload,
            actor_id=actor_id,
            aggregate_type="CASE",
            aggregate_id=case_id,
            connection=connection,
        )


def get_case(case_id: str) -> dict[str, Any] | None:
    if not _is_valid_uuid(case_id):
        return None
    query = "SELECT * FROM cases WHERE case_id = %s"
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (case_id,))
            return cursor.fetchone()


def list_cases(include_demo: bool = True) -> list[dict[str, Any]]:
    where_clause = "" if include_demo else "WHERE COALESCE(is_demo, FALSE) = FALSE"
    query = f"""
    SELECT case_id, alert_id, customer_id, lookback_days, status, risk_score, risk_level,
           alert_payload, masked_alert_payload, evidence_pack, final_sar, analyst_review,
           data_completeness, is_demo, demo_scenario_id, created_at, updated_at
    FROM cases
    {where_clause}
    ORDER BY created_at DESC, risk_score DESC NULLS LAST
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query)
            return cursor.fetchall()


def get_audit_events(case_id: str) -> list[dict[str, Any]]:
    if not _is_valid_uuid(case_id):
        return []
    query = """
    SELECT event_id, case_id, event_type, event_payload, created_at
    FROM audit_events
    WHERE case_id = %s
    ORDER BY created_at, event_id
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (case_id,))
            return cursor.fetchall()


def save_analysis_run(run_data: dict[str, Any]) -> None:
    query = """
    INSERT INTO analysis_runs (
        run_id, case_id, alert_id, idempotency_key, status, snapshot_hash,
        rules_version, rules_hash, feature_schema_version, model_versions,
        composite_score, risk_tier, policy_action, policy_decision,
        detector_results, findings, warnings, flow_matching, data_completeness,
        as_of_time, created_at
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ON CONFLICT (run_id) DO NOTHING
    """
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                query,
                (
                    run_data["run_id"],
                    run_data["case_id"],
                    run_data["alert_id"],
                    run_data.get("idempotency_key"),
                    run_data["status"],
                    run_data["snapshot_hash"],
                    run_data.get("rules_version"),
                    run_data.get("rules_hash"),
                    run_data.get("feature_schema_version"),
                    Json(run_data.get("model_versions") or {}),
                    run_data["composite_score"],
                    run_data["risk_tier"],
                    run_data["policy_action"],
                    Json(run_data["policy_decision"]),
                    Json(run_data["detector_results"]),
                    Json(run_data["findings"]),
                    Json(run_data.get("warnings") or []),
                    Json(run_data.get("flow_matching") or {}),
                    Json(run_data.get("data_completeness") or {}),
                    run_data.get("as_of_time") or utc_now(),
                    run_data.get("created_at") or utc_now(),
                ),
            )
        # Also anchor the analysis run in the persistent PostgreSQL audit_ledger
        append_ledger_block(
            case_id=str(run_data["case_id"]),
            action_type="DETECTION_RUN_PERSISTED",
            payload={
                "run_id": run_data["run_id"],
                "snapshot_hash": run_data["snapshot_hash"],
                "composite_score": run_data["composite_score"],
                "risk_tier": run_data["risk_tier"],
                "policy_action": run_data["policy_action"],
            },
            actor_id="system",
            aggregate_type="ANALYSIS_RUN",
            aggregate_id=str(run_data["run_id"]),
            connection=connection,
        )


def get_analysis_run(run_id: str) -> dict[str, Any] | None:
    query = "SELECT * FROM analysis_runs WHERE run_id = %s"
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (run_id,))
            return cursor.fetchone()


def get_latest_analysis_run(case_id: str) -> dict[str, Any] | None:
    if not _is_valid_uuid(case_id):
        return None
    query = """
    SELECT * FROM analysis_runs
    WHERE case_id = %s
    ORDER BY created_at DESC
    LIMIT 1
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (case_id,))
            return cursor.fetchone()


def list_analysis_runs(case_id: str) -> list[dict[str, Any]]:
    if not _is_valid_uuid(case_id):
        return []
    query = """
    SELECT * FROM analysis_runs
    WHERE case_id = %s
    ORDER BY created_at DESC
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (case_id,))
            return cursor.fetchall()


def get_audit_ledger_events(case_id: str | None = None) -> list[dict[str, Any]]:
    if case_id:
        if not _is_valid_uuid(case_id):
            return []
        query = """
        SELECT * FROM audit_ledger
        WHERE case_id = %s
        ORDER BY sequence_number ASC
        """
        params = (case_id,)
    else:
        query = """
        SELECT * FROM audit_ledger
        ORDER BY sequence_number ASC
        """
        params = ()

    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, params)
            return cursor.fetchall()


# ════════════════════════════════════════════════════════
# DATABASE-FIRST CUSTOMER / KYC / ACCOUNT / TRANSACTION / ALERT READS
# ════════════════════════════════════════════════════════

def list_customers(search: str | None = None, include_demo: bool = True) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if not include_demo:
        clauses.append("COALESCE(c.is_demo, FALSE) = FALSE")
    if search:
        clauses.append("(c.customer_id ILIKE %s OR COALESCE(c.full_name, c.name) ILIKE %s OR c.occupation ILIKE %s)")
        like = f"%{search.strip()}%"
        params.extend([like, like, like])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
    SELECT c.customer_id,
           COALESCE(c.full_name, c.name) AS full_name,
           c.name,
           c.date_of_birth,
           c.occupation,
           c.customer_type,
           COALESCE(c.declared_income, c.monthly_income) AS declared_income,
           c.monthly_income,
           c.risk_rating,
           c.is_demo,
           c.demo_scenario_id,
           c.created_at,
           c.updated_at,
           k.verification_status AS kyc_verification_status,
           k.address_verification_status,
           (SELECT COUNT(*) FROM accounts a WHERE a.customer_id = c.customer_id) AS account_count,
           (SELECT COUNT(*) FROM transactions t JOIN accounts a2 ON t.account_id = a2.account_id WHERE a2.customer_id = c.customer_id) AS transaction_count
    FROM customers c
    LEFT JOIN LATERAL (
        SELECT verification_status, address_verification_status
        FROM kyc_records
        WHERE customer_id = c.customer_id
        ORDER BY last_reviewed_at DESC NULLS LAST, updated_at DESC
        LIMIT 1
    ) k ON TRUE
    {where}
    ORDER BY c.is_demo ASC, c.customer_id ASC
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, tuple(params))
            return cursor.fetchall()


def get_customer_record(customer_id: str) -> dict[str, Any] | None:
    query = """
    SELECT c.customer_id,
           COALESCE(c.full_name, c.name) AS full_name,
           c.name,
           c.date_of_birth,
           c.occupation,
           c.customer_type,
           COALESCE(c.declared_income, c.monthly_income) AS declared_income,
           c.monthly_income,
           c.risk_rating,
           c.is_demo,
           c.demo_scenario_id,
           c.created_at,
           c.updated_at
    FROM customers c
    WHERE c.customer_id = %s
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (customer_id,))
            return cursor.fetchone()


def get_customer_kyc_records(customer_id: str) -> list[dict[str, Any]]:
    query = """
    SELECT kyc_id, customer_id, verification_status, verification_date,
           identity_document_type, identity_document_reference,
           address_verification_status, source_of_funds, source_of_wealth,
           beneficial_ownership_information, risk_assessment,
           last_reviewed_at, is_demo, created_at, updated_at
    FROM kyc_records
    WHERE customer_id = %s
    ORDER BY last_reviewed_at DESC NULLS LAST, updated_at DESC
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (customer_id,))
            return cursor.fetchall()


def get_customer_accounts(customer_id: str) -> list[dict[str, Any]]:
    query = """
    SELECT DISTINCT a.account_id, a.customer_id, a.account_type, a.currency, a.country,
                    a.opened_date, a.account_status, a.current_balance, a.is_joint,
                    a.is_demo, a.demo_scenario_id,
                    COALESCE(ao.ownership_role, 'PRIMARY_HOLDER') AS ownership_role,
                    ao.ownership_percentage
    FROM accounts a
    LEFT JOIN account_ownerships ao
      ON a.account_id = ao.account_id AND ao.customer_id = %s
    WHERE a.customer_id = %s OR ao.customer_id = %s
    ORDER BY a.account_id ASC
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (customer_id, customer_id, customer_id))
            return cursor.fetchall()


def get_customer_transactions(customer_id: str, lookback_days: int | None = None) -> list[dict[str, Any]]:
    accounts = get_customer_accounts(customer_id)
    account_ids = [a["account_id"] for a in accounts]
    if not account_ids:
        return []

    where_extra = ""
    params: list[Any] = [account_ids, account_ids, account_ids]
    if lookback_days is not None and lookback_days > 0:
        # Anchor lookback relative to latest transaction or NOW() handled in Python/SQL;
        # Return ordered transactions and let enrichment window precisely if needed.
        pass

    query = f"""
    SELECT t.txn_id, t.account_id, t.from_account_id, t.to_account_id,
           t.amount, t.currency, t.timestamp, t.txn_type, t.transaction_type,
           t.channel, t.status, t.country, t.origin_country, t.destination_country,
           t.counterparty, t.reference_id, t.reversal_reference_id, t.source_system,
           t.is_demo, t.demo_scenario_id
    FROM transactions t
    WHERE t.account_id = ANY(%s)
       OR t.from_account_id = ANY(%s)
       OR t.to_account_id = ANY(%s)
    {where_extra}
    ORDER BY t.timestamp ASC NULLS LAST, t.txn_id ASC
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, tuple(params))
            return cursor.fetchall()


def list_alerts(customer_id: str | None = None, include_demo: bool = True) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if customer_id:
        clauses.append("a.customer_id = %s")
        params.append(customer_id)
    if not include_demo:
        clauses.append("COALESCE(a.is_demo, FALSE) = FALSE")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
    SELECT a.alert_id, a.customer_id, a.account_id, a.source_system,
           a.upstream_category, a.upstream_description, a.status,
           a.alert_timestamp, a.lookback_days, a.is_demo, a.demo_scenario_id, a.created_at,
           COALESCE(c.full_name, c.name) AS customer_name,
           c.risk_rating AS customer_risk_rating
    FROM alerts a
    LEFT JOIN customers c ON a.customer_id = c.customer_id
    {where}
    ORDER BY a.alert_timestamp DESC
    """
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, tuple(params))
            return cursor.fetchall()


def get_alert_record(alert_id: str) -> dict[str, Any] | None:
    query = "SELECT * FROM alerts WHERE alert_id = %s"
    with get_connection() as connection:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(query, (alert_id,))
            return cursor.fetchone()


def delete_demo_data(demo_scenario_id: str | None = None) -> dict[str, int]:
    """
    Safely deletes ONLY isolated demo records (`is_demo = TRUE`).
    Never deletes production or existing user records.
    """
    deleted_counts = {
        "cases": 0,
        "alerts": 0,
        "transactions": 0,
        "account_ownerships": 0,
        "accounts": 0,
        "kyc_records": 0,
        "customers": 0,
    }
    scenario_filter = " AND demo_scenario_id = %s" if demo_scenario_id else ""
    params: tuple[Any, ...] = (demo_scenario_id,) if demo_scenario_id else ()

    with get_connection() as connection:
        with connection.cursor() as cursor:
            # Remove audit_ledger case references first via ON DELETE SET NULL on cases,
            # while deleting demo cases, alerts, transactions, ownerships, accounts, kyc, customers.
            for tbl in ("cases", "alerts", "transactions", "account_ownerships", "accounts", "kyc_records", "customers"):
                if tbl in ("account_ownerships", "kyc_records") and demo_scenario_id:
                    # Those tables join through customers/accounts when scoped to a single scenario
                    if tbl == "kyc_records":
                        cursor.execute(
                            "DELETE FROM kyc_records WHERE is_demo = TRUE AND customer_id IN (SELECT customer_id FROM customers WHERE is_demo = TRUE AND demo_scenario_id = %s)",
                            params,
                        )
                    else:
                        cursor.execute(
                            "DELETE FROM account_ownerships WHERE is_demo = TRUE AND customer_id IN (SELECT customer_id FROM customers WHERE is_demo = TRUE AND demo_scenario_id = %s)",
                            params,
                        )
                else:
                    cursor.execute(f"DELETE FROM {tbl} WHERE is_demo = TRUE{scenario_filter}", params)
                deleted_counts[tbl] = cursor.rowcount
    return deleted_counts
