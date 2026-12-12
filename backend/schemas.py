from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Transactions(BaseModel):
    transaction_count: int
    total_amount: float
    time_window_days: int
    destination_country: str | None = None
    reporting_threshold: float | None = None
    min_transaction_amount: float | None = None
    max_transaction_amount: float | None = None


class CustomerFinancials(BaseModel):
    declared_monthly_income: float | None = None
    avg_monthly_deposits_12m: float | None = None
    historical_baseline_txn_count: int | None = None


class AlertPayload(BaseModel):
    model_config = ConfigDict(extra="allow")

    alert_id: str
    customer_id: str
    customer_name: str | None = None
    account_type: str | None = None
    customer_profile: str | None = None
    # Untrusted upstream descriptive metadata (never used as detection evidence)
    alert_type: str | None = None
    transactions: Transactions | None = None
    customer_financials: CustomerFinancials | None = None
    pattern: str | None = None


class InvestigationCreateRequest(BaseModel):
    customer_id: str = Field(min_length=1, max_length=64)
    alert_id: str | None = None
    lookback_days: int = Field(default=365, ge=1, le=3650)
    idempotency_key: str | None = None


class DemoScenarioRunRequest(BaseModel):
    run_investigation: bool = True
    lookback_days: int = Field(default=365, ge=1, le=3650)


class DemoResetRequest(BaseModel):
    scenario_id: str | None = None


class ReviewRequest(BaseModel):
    analyst_id: str | None = Field(default=None, min_length=2)
    decision: Literal["APPROVE", "REJECT"]
    comment: str = Field(min_length=10)
    edited_narrative: str | None = None


class ReplayResponse(BaseModel):
    replayed: bool
    replayed_at: str
    replay_matches_original: bool | None = None
    replayed_narrative: str | None = None
    original_narrative: str | None = None
    reason: str | None = None
    raw_response: dict[str, Any] | None = None


class StudioCustomerCreateRequest(BaseModel):
    customer_id: str | None = Field(default=None, max_length=64)
    full_name: str = Field(min_length=2, max_length=255)
    date_of_birth: str | None = Field(default=None, max_length=32)
    occupation: str = Field(min_length=2, max_length=255)
    customer_type: Literal["INDIVIDUAL", "BUSINESS"] = "INDIVIDUAL"
    country_of_residence: str = Field(default="IN", min_length=2, max_length=64)
    nationality: str = Field(default="IN", min_length=2, max_length=64)
    declared_income: float = Field(default=50000.0, ge=0.0)
    risk_rating: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "LOW"
    onboarding_date: str | None = None
    # Optional KYC fields; if kyc_verification_status == "MISSING", no KYC row is fabricated
    kyc_verification_status: Literal["MISSING", "PENDING", "VERIFIED", "REJECTED"] = "VERIFIED"
    identity_document_type: str | None = Field(default="PAN", max_length=64)
    identity_document_reference: str | None = Field(default=None, max_length=128)
    address_verification_status: Literal["PENDING", "VERIFIED", "FAILED"] = "VERIFIED"
    source_of_funds: str | None = Field(default=None, max_length=255)
    source_of_wealth: str | None = Field(default=None, max_length=255)
    beneficial_ownership_information: dict[str, Any] | list[Any] | None = None


class StudioAccountCreateRequest(BaseModel):
    account_id: str | None = Field(default=None, max_length=64)
    customer_id: str = Field(min_length=1, max_length=64)
    account_type: str = Field(default="SAVINGS", min_length=2, max_length=64)
    bank_name: str = Field(default="National Commercial Bank", min_length=2, max_length=128)
    country: str = Field(default="IN", min_length=2, max_length=64)
    currency: str = Field(default="INR", min_length=3, max_length=8)
    opened_date: str | None = None
    account_status: Literal["ACTIVE", "DORMANT", "FROZEN", "CLOSED"] = "ACTIVE"
    current_balance: float | None = Field(default=None, ge=0.0)
    is_joint: bool = False


class StudioOwnershipCreateRequest(BaseModel):
    account_id: str = Field(min_length=1, max_length=64)
    customer_id: str = Field(min_length=1, max_length=64)
    ownership_role: Literal["PRIMARY_HOLDER", "JOINT_HOLDER", "BENEFICIAL_OWNER", "AUTHORIZED_SIGNATORY"] = "JOINT_HOLDER"
    ownership_percentage: float = Field(default=50.0, gt=0.0, le=100.0)


class StudioTransactionCreateRequest(BaseModel):
    txn_id: str | None = Field(default=None, max_length=64)
    account_id: str | None = Field(default=None, max_length=64)
    from_account_id: str | None = Field(default=None, max_length=64)
    to_account_id: str | None = Field(default=None, max_length=64)
    sender_customer_id: str | None = Field(default=None, max_length=64)
    receiver_customer_id: str | None = Field(default=None, max_length=64)
    amount: float = Field(gt=0.0)
    currency: str = Field(default="INR", min_length=3, max_length=8)
    origin_country: str = Field(default="IN", min_length=2, max_length=64)
    destination_country: str = Field(default="IN", min_length=2, max_length=64)
    timestamp: str | None = None
    transaction_type: str = Field(default="TRANSFER", min_length=2, max_length=32)
    channel: str = Field(default="ONLINE", min_length=2, max_length=32)
    purpose: str | None = Field(default=None, max_length=128)
    reference_id: str | None = Field(default=None, max_length=128)
    reversal_reference_id: str | None = Field(default=None, max_length=128)
    status: Literal["SETTLED", "PENDING", "FAILED", "REVERSED"] = "SETTLED"
    description: str | None = None
    metadata_json: dict[str, Any] | None = None


class StudioBulkTransactionRequest(BaseModel):
    transactions: list[StudioTransactionCreateRequest] = Field(min_length=1, max_length=5000)


class StudioTransactionUpdateRequest(BaseModel):
    amount: float | None = Field(default=None, gt=0.0)
    currency: str | None = Field(default=None, min_length=3, max_length=8)
    origin_country: str | None = Field(default=None, min_length=2, max_length=64)
    destination_country: str | None = Field(default=None, min_length=2, max_length=64)
    timestamp: str | None = None
    transaction_type: str | None = Field(default=None, min_length=2, max_length=32)
    channel: str | None = Field(default=None, min_length=2, max_length=32)
    purpose: str | None = Field(default=None, max_length=128)
    reference_id: str | None = Field(default=None, max_length=128)
    status: Literal["SETTLED", "PENDING", "FAILED", "REVERSED"] | None = None
    description: str | None = None


class StudioCsvImportRequest(BaseModel):
    csv_content: str = Field(min_length=1)
    dry_run: bool = True
    default_account_id: str | None = None


class StudioScenarioCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str | None = None
    mode: Literal["NEW_CUSTOMER", "EXISTING_CUSTOMER"] = "NEW_CUSTOMER"
    customer_id: str = Field(min_length=1, max_length=64)
    time_window_label: Literal["1h", "24h", "7d", "30d", "CUSTOM", "ALL"] = "30d"
    lookback_days: int = Field(default=30, ge=1, le=3650)
    window_start: str | None = None
    window_end: str | None = None


class StudioInvestigationRunRequest(BaseModel):
    customer_id: str = Field(min_length=1, max_length=64)
    scenario_id: str | None = None
    time_window_label: Literal["1h", "24h", "7d", "30d", "CUSTOM", "ALL"] = "365" if False else "30d"
    lookback_days: int = Field(default=365, ge=1, le=3650)
    window_start: str | None = None
    window_end: str | None = None
    idempotency_key: str | None = None


class StudioSimulateRequest(BaseModel):
    customer_profile: dict[str, Any] = Field(default_factory=dict)
    accounts: list[dict[str, Any]] = Field(default_factory=list)
    ownership_relationships: list[dict[str, Any]] = Field(default_factory=list)
    transaction_history: list[dict[str, Any]] = Field(default_factory=list)
    target_transaction: dict[str, Any]
    reference_timestamp: str | None = None
    lookback_days: int = 90
