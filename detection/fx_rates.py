from __future__ import annotations

from typing import Any

FX_REFERENCE_TIMESTAMP = "2026-12-10T00:00:00Z"
FX_SOURCE = "RBI Reference Rate / Internal Treasury Snapshot (Configurable)"

# Documented reference FX rates to INR for cross-currency threshold normalization.
# Any currency not present in this table returns (None, False) so INR-denominated
# statutory or policy thresholds are never evaluated on un-converted foreign amounts.
FX_REFERENCE_TO_INR: dict[str, float] = {
    "INR": 1.0,
    "USD": 84.0,
    "EUR": 91.0,
    "GBP": 107.0,
    "AED": 22.87,
    "SGD": 63.0,
    "CAD": 60.5,
    "AUD": 54.0,
    "JPY": 0.56,
    "CHF": 95.0,
}


def convert_to_inr(amount: Any, currency: str | None = "INR") -> tuple[float | None, bool]:
    """
    Convert a monetary amount to INR using FX_REFERENCE_TO_INR.
    Returns (amount_in_inr, fx_supported). If currency is missing/unsupported,
    returns (None, False).
    """
    try:
        numeric = float(amount)
    except (TypeError, ValueError):
        return None, False

    cur = str(currency or "INR").strip().upper()
    if not cur:
        cur = "INR"
    rate = FX_REFERENCE_TO_INR.get(cur)
    if rate is None:
        return None, False
    return round(numeric * rate, 2), True
