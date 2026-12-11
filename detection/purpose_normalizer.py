from __future__ import annotations

from typing import Any

# Canonical purpose mappings (original purpose string is always preserved;
# a purpose label alone never serves as verified proof of legitimacy).
_PURPOSE_KEYWORDS: list[tuple[tuple[str, ...], str]] = [
    (("monthly payroll", "payroll", "staff salary", "employee salary", "wages"), "PAYROLL"),
    (("salary", "salaried"), "SALARY"),
    (("merchant settlement", "seller settlement", "marketplace order", "order payment", "marketplace payout"), "MERCHANT_SETTLEMENT"),
    (("pg settlement", "payment gateway", "gateway settlement", "aggregator settlement"), "PG_SETTLEMENT"),
    (("vendor invoice", "supplier invoice", "supplier payment", "saas license", "b2b invoice"), "VENDOR_INVOICE"),
    (("seasonal sales", "retail sale", "daily sales", "pos settlement", "store sales"), "RETAIL_SALE"),
    (("tax", "gst", "tds", "income tax"), "TAX"),
    (("tuition", "university", "education"), "EDUCATION"),
    (("family support", "family remittance"), "FAMILY_SUPPORT"),
    (("fd maturity", "fixed deposit"), "FD_MATURITY"),
    (("loan", "emi"), "LOAN_REPAYMENT"),
    (("pension",), "PENSION"),
    (("insurance",), "INSURANCE"),
    (("working capital", "treasury", "internal sweep"), "CORPORATE_TREASURY"),
]

_KNOWN_PURPOSE_CODES = {
    "PAYROLL",
    "SALARY",
    "MERCHANT_SETTLEMENT",
    "PG_SETTLEMENT",
    "VENDOR_INVOICE",
    "SUPPLIER",
    "RETAIL_SALE",
    "POS_SETTLEMENT",
    "MARKETPLACE_ORDER",
    "TAX",
    "EDUCATION",
    "FAMILY_SUPPORT",
    "FD_MATURITY",
    "LOAN_REPAYMENT",
    "PENSION",
    "INSURANCE",
    "CORPORATE_TREASURY",
}

CASH_CHANNELS_OR_TYPES = {"CASH", "CASH_DEPOSIT", "CASH_WITHDRAWAL", "ATM_CASH", "BRANCH_CASH"}
ELECTRONIC_CHANNELS = {"NEFT", "RTGS", "IMPS", "UPI", "ONLINE", "WIRE", "SWIFT", "ACH", "CARD"}


def normalize_purpose(purpose: Any, purpose_code: Any = None) -> str | None:
    """
    Normalize free-text transaction purpose into a canonical purpose_code while
    preserving the original purpose string separately. Returns None if unrecognized.
    """
    raw_code = str(purpose_code or "").strip().upper()
    if raw_code in _KNOWN_PURPOSE_CODES:
        return raw_code

    raw_purpose = str(purpose or "").strip().lower()
    if not raw_purpose:
        return raw_code or None

    for keywords, code in _PURPOSE_KEYWORDS:
        if any(kw in raw_purpose for kw in keywords):
            return code
    return raw_code or None


def is_cash_transaction(txn: dict[str, Any]) -> bool:
    """
    Return True only when the transaction's actual channel or transaction_type
    indicates physical cash activity (e.g., CASH, CASH_DEPOSIT, CASH_WITHDRAWAL).
    Electronic channels (NEFT, RTGS, IMPS, UPI, ONLINE, WIRE) return False.
    """
    ch = str(txn.get("channel") or "").strip().upper()
    tt = str(txn.get("transaction_type") or "").strip().upper()
    if ch in CASH_CHANNELS_OR_TYPES or tt in CASH_CHANNELS_OR_TYPES:
        return True
    if "CASH" in ch or "CASH" in tt:
        return True
    return False


def is_purpose_verified(txn: dict[str, Any]) -> bool:
    """
    Check whether supporting verification metadata exists alongside a purpose label.
    Never treats an unverified purpose text string by itself as proof of legitimacy.
    """
    meta = txn.get("metadata_json") if isinstance(txn.get("metadata_json"), dict) else {}
    return bool(
        meta.get("legitimate_purpose_verified") is True
        or meta.get("documented_explanation")
        or meta.get("verified_commercial_counterparty") is True
    )
