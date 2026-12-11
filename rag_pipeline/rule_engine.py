from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import json
from pathlib import Path
import re
from typing import Any

import yaml

from detection.fx_rates import convert_to_inr
from detection.purpose_normalizer import is_cash_transaction
from detection.jurisdiction_risk import (
    FATF_CALL_FOR_ACTION_ISO,
    FATF_INCREASED_MONITORING_ISO,
    INTERNAL_OFFSHORE_CORRIDORS_ISO,
    JURISDICTION_RISK_VERSION,
    classify_jurisdiction_risk,
    is_foreign_country,
    normalize_country_code,
)
from graph.graph_builder import EXCLUDED_NON_SETTLED_STATUSES, REVERSAL_TXN_TYPES, parse_timestamp_strict

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = ROOT_DIR / "rules.yaml"


def _get_by_path(payload: dict[str, Any], path: str, default: Any = None) -> Any:
    current: Any = payload
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return default
    return current


def _render_template(template: str, context: dict[str, Any]) -> str:
    def replace(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        value = _get_by_path(context, key, "")
        return str(value)

    return re.sub(r"\{([^{}]+)\}", replace, template)


@lru_cache(maxsize=4)
def load_rule_config(rules_path: str | Path = DEFAULT_RULES_PATH) -> dict[str, Any]:
    path = Path(rules_path)
    if not path.exists():
        raise FileNotFoundError(f"Rule config not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _safe_divide(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def _dedup_settled_list(raw_txns: list[dict[str, Any]], reference_end: datetime | None = None) -> tuple[list[dict[str, Any]], set[str]]:
    seen: set[str] = set()
    settled: list[dict[str, Any]] = []
    currencies: set[str] = set()
    for t in raw_txns:
        if not isinstance(t, dict):
            continue
        tid = str(t.get("txn_id") or t.get("id") or "").strip()
        if tid and tid in seen:
            continue
        if tid:
            seen.add(tid)

        status_u = str(t.get("status") or "SETTLED").strip().upper()
        trans_type_u = str(t.get("transaction_type") or "").strip().upper()
        if status_u in EXCLUDED_NON_SETTLED_STATUSES or trans_type_u in REVERSAL_TXN_TYPES:
            continue

        dt = parse_timestamp_strict(t.get("timestamp"))
        if dt is None:
            continue
        if reference_end is not None and dt > reference_end:
            continue

        try:
            amt = float(t.get("amount") or 0.0)
        except Exception:
            continue
        if amt <= 0.0:
            continue

        curr = str(t.get("currency") or "INR").strip().upper()
        currencies.add(curr)
        settled.append({**t, "amount": amt, "currency": curr})
    return settled, currencies


def _extract_settled_transactions(alert: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    enrichment = alert.get("enrichment") or {}
    raw_txns = (
        alert.get("raw_transactions")
        or enrichment.get("alert_window_transactions")
        or enrichment.get("transactions")
        or []
    )
    if not raw_txns:
        return [], {"has_raw_txns": False, "currencies": []}

    ref_end = parse_timestamp_strict(enrichment.get("reference_end"))
    settled, currencies = _dedup_settled_list(raw_txns, reference_end=ref_end)
    return settled, {"has_raw_txns": True, "currencies": sorted(currencies)}


def _build_context(alert: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    txn = dict(alert.get("transactions") or {})
    enrichment = alert.get("enrichment") or {}
    thresholds = config.get("thresholds", {})
    profile_max_amounts = config.get("profile_max_amounts", {})
    defaults = config.get("defaults", {})

    ref_end_dt = parse_timestamp_strict(enrichment.get("reference_end"))
    alert_start_dt = parse_timestamp_strict(enrichment.get("alert_start"))

    settled_txns, raw_meta = _extract_settled_transactions(alert)
    full_lookback_raw = enrichment.get("transactions") or []
    if full_lookback_raw:
        full_lookback_txns, full_lb_currencies = _dedup_settled_list(full_lookback_raw, reference_end=ref_end_dt)
    else:
        full_lookback_txns = settled_txns
        full_lb_currencies = set(raw_meta["currencies"])

    currencies = sorted(set(raw_meta["currencies"]) | full_lb_currencies)
    multi_currency = len(currencies) > 1
    currency_label = currencies[0] if len(currencies) == 1 else ("MULTI" if multi_currency else str(txn.get("currency") or "INR").upper())

    fx_unavailable_currencies: set[str] = set()
    if raw_meta["has_raw_txns"] and settled_txns:
        curr_txns: list[dict[str, Any]] = []
        for t in settled_txns:
            amt_inr, fx_ok = convert_to_inr(t["amount"], t["currency"])
            if not fx_ok or amt_inr is None:
                fx_unavailable_currencies.add(t["currency"])
            curr_txns.append({**t, "amount_inr": amt_inr, "fx_supported": fx_ok})

        lookback_curr_txns: list[dict[str, Any]] = []
        for t in full_lookback_txns:
            amt_inr, fx_ok = convert_to_inr(t["amount"], t["currency"])
            if not fx_ok or amt_inr is None:
                fx_unavailable_currencies.add(t["currency"])
            lookback_curr_txns.append({**t, "amount_inr": amt_inr, "fx_supported": fx_ok})

        fx_txns = [t for t in curr_txns if t["fx_supported"] and t["amount_inr"] is not None]
        lookback_fx_txns = [t for t in lookback_curr_txns if t["fx_supported"] and t["amount_inr"] is not None]

        transaction_count = len(curr_txns)
        total_amount = round(sum(float(t["amount"]) for t in curr_txns), 2)
        total_amount_inr = round(sum(float(t["amount_inr"]) for t in fx_txns), 2)

        ts_vals = sorted(parse_timestamp_strict(t["timestamp"]) for t in curr_txns if parse_timestamp_strict(t["timestamp"]))
        full_ts_vals = sorted(parse_timestamp_strict(t["timestamp"]) for t in lookback_curr_txns if parse_timestamp_strict(t["timestamp"]))
        effective_ref_end = ref_end_dt or (ts_vals[-1] if ts_vals else datetime.now(timezone.utc))

        if len(ts_vals) >= 2:
            span_days = max(int(round((ts_vals[-1] - ts_vals[0]).total_seconds() / 86400.0)), 1)
        elif alert_start_dt is not None and ref_end_dt is not None:
            span_days = max(int(round((ref_end_dt - alert_start_dt).total_seconds() / 86400.0)), 1)
        else:
            span_days = max(int(txn.get("time_window_days") or 1), 1)
        # Never allow an external hardcoded 7-day field to compress e.g. a 78-day span
        time_window_days = span_days

        # 30-day rolling regulatory & cash structuring scope (captures multi-day splits across days 8-30)
        rolling_30d_start = effective_ref_end - timedelta(days=30)
        rolling_30d_fx = [
            t for t in lookback_fx_txns
            if (dt := parse_timestamp_strict(t["timestamp"])) is not None and rolling_30d_start <= dt <= effective_ref_end
        ] or fx_txns

        near_50k_count = sum(
            1 for t in rolling_30d_fx
            if is_cash_transaction(t) and 35000.0 <= float(t["amount_inr"]) < 50000.0
        )
        near_10l_txns = [t for t in rolling_30d_fx if 700000.0 < float(t["amount_inr"]) < 1000000.0]
        near_10l_count = len(near_10l_txns)
        if near_10l_count >= 3:
            near_ts = sorted(parse_timestamp_strict(t["timestamp"]) for t in near_10l_txns if parse_timestamp_strict(t["timestamp"]))
            near_10l_timing_clustered = bool(len(near_ts) >= 3 and (near_ts[-1] - near_ts[0]).days <= 30)
        else:
            near_10l_timing_clustered = False

        # Collect destination jurisdictions for outbound / cross-border transfers (do not conflate inbound client receipts with outbound foreign flights)
        dest_countries: list[str] = []
        for t in curr_txns:
            dc = normalize_country_code(t.get("destination_country") or t.get("country"))
            cdir = str(t.get("customer_direction") or "").lower()
            ttype_l = str(t.get("txn_type") or "").lower()
            is_inflow = (cdir == "inflow") or (not cdir and ttype_l == "credit")
            if not is_inflow:
                if dc:
                    dest_countries.append(dc)
            elif is_foreign_country(t.get("destination_country")):
                # Only explicit non-IN destination_country on credit if cross-border forward
                dc_explicit = normalize_country_code(t.get("destination_country"))
                if is_foreign_country(dc_explicit):
                    dest_countries.append(dc_explicit)

        destination_countries = sorted(set(dest_countries))
        black_destinations = [c for c in destination_countries if c in FATF_CALL_FOR_ACTION_ISO]
        grey_destinations = [c for c in destination_countries if c in FATF_INCREASED_MONITORING_ISO]
        offshore_destinations = [c for c in destination_countries if c in INTERNAL_OFFSHORE_CORRIDORS_ISO]
        hr_destinations = [c for c in destination_countries if classify_jurisdiction_risk(c) in ("HIGH", "MEDIUM")]
        foreign_destinations = [c for c in destination_countries if is_foreign_country(c)]
        destination = (
            black_destinations[0]
            if black_destinations
            else (
                grey_destinations[0]
                if grey_destinations
                else (
                    offshore_destinations[0]
                    if offshore_destinations
                    else (
                        hr_destinations[0]
                        if hr_destinations
                        else (foreign_destinations[0] if foreign_destinations else normalize_country_code(txn.get("destination_country") or "IN"))
                    )
                )
            )
        )
        if not destination_countries and destination:
            destination_countries = [destination]

        txn["transaction_count"] = transaction_count
        txn["total_amount"] = total_amount
        txn["time_window_days"] = time_window_days
    else:
        curr_txns = []
        lookback_curr_txns = []
        fx_txns = []
        rolling_30d_fx = []
        ts_vals = []
        full_ts_vals = []
        effective_ref_end = ref_end_dt or datetime.now(timezone.utc)
        transaction_count = int(txn.get("transaction_count") or 0)
        total_amount = float(txn.get("total_amount") or 0.0)
        summary_curr = str(txn.get("currency") or "INR").strip().upper()
        summary_inr, summary_fx_ok = convert_to_inr(total_amount, summary_curr)
        total_amount_inr = summary_inr if summary_fx_ok and summary_inr is not None else 0.0
        if not summary_fx_ok:
            fx_unavailable_currencies.add(summary_curr)
        time_window_days = max(int(txn.get("time_window_days") or 1), 1)
        near_50k_count = 0
        near_10l_count = 0
        near_10l_timing_clustered = False
        destination = normalize_country_code(txn.get("destination_country") or "")
        destination_countries = [destination] if destination else []
        black_destinations = [destination] if destination in FATF_CALL_FOR_ACTION_ISO else []
        grey_destinations = [destination] if destination in FATF_INCREASED_MONITORING_ISO else []
        offshore_destinations = [destination] if destination in INTERNAL_OFFSHORE_CORRIDORS_ISO else []

    avg_amount = round(_safe_divide(total_amount_inr, transaction_count), 2)
    reporting_threshold = thresholds.get("reporting_threshold", 1000000)
    lower_band = reporting_threshold * 0.7
    upper_band = reporting_threshold

    prof_obj = enrichment.get("customer_profile") if isinstance(enrichment.get("customer_profile"), dict) else {}
    customer_profile = str(
        prof_obj.get("occupation")
        or alert.get("customer_profile")
        or alert.get("customer_occupation")
        or ""
    )
    cust_type_u = str(prof_obj.get("customer_type") or alert.get("customer_type") or "INDIVIDUAL").strip().upper()
    is_business_segment = cust_type_u in ("BUSINESS", "CORPORATE", "SME") or any(
        k in customer_profile.lower() for k in ("business", "corporate", "retail", "trader", "import", "export", "wholesale", "company")
    )
    expected_max = profile_max_amounts.get(customer_profile, defaults.get("expected_profile_max", 1000000))
    if is_business_segment:
        expected_max = max(expected_max, 2500000)

    monthly_income = float(
        prof_obj.get("monthly_income")
        or prof_obj.get("declared_income")
        or (alert.get("customer_financials") or {}).get("declared_monthly_income")
        or alert.get("monthly_income")
        or 0.0
    )
    has_declared_income = monthly_income > 0.0
    income_multiple = round(_safe_divide(total_amount_inr, monthly_income), 2) if has_declared_income else None
    segment_income_multiple_limit = float(
        thresholds.get("business_income_multiple_limit", 15.0)
        if is_business_segment
        else thresholds.get("income_multiple_limit", 5.0)
    )
    segment_new_cp_limit = 8 if is_business_segment else 4
    segment_count_limit = 50 if is_business_segment else int(thresholds.get("structuring_txn_count", 20))
    segment_velocity_limit = 15.0 if is_business_segment else float(thresholds.get("velocity_per_day", 5))
    segment_large_amount = 5000000 if is_business_segment else int(thresholds.get("large_amount", 1000000))

    accounts_list = enrichment.get("customer_accounts") or enrichment.get("accounts") or []
    account_type = str(
        alert.get("account_type")
        or (accounts_list[0].get("account_type") if accounts_list else "")
        or ""
    )
    new_counterparties_count = int(enrichment.get("new_counterparties_count") or 0)

    # Category 1, 3, 4, 7, 8 derived fields (INR-normalized)
    max_single_amount_inr = max(
        (float(t["amount_inr"]) for t in fx_txns),
        default=(total_amount_inr if transaction_count == 1 and not raw_meta["has_raw_txns"] else 0.0),
    )
    max_single_income_multiple = round(_safe_divide(max_single_amount_inr, monthly_income), 2) if has_declared_income else None

    # Outbound rapid foreign movement (AML-007) vs total inbound+outbound cross-border statutory CBWTR (AML-S02)
    outbound_foreign_inrs = [
        float(t["amount_inr"]) for t in fx_txns
        if is_foreign_country(t.get("destination_country") or (t.get("country") if str(t.get("customer_direction") or t.get("txn_type") or "").lower() not in ("inflow", "credit") else ""))
    ]
    cross_border_wire_inrs = [
        float(t["amount_inr"]) for t in fx_txns
        if is_foreign_country(t.get("destination_country") or t.get("country"))
        or is_foreign_country(t.get("origin_country"))
    ]
    max_foreign_wire_inr = max(
        outbound_foreign_inrs,
        default=(total_amount_inr if transaction_count == 1 and not raw_meta["has_raw_txns"] and is_foreign_country(destination) else 0.0),
    )
    max_cross_border_wire_inr = max(
        cross_border_wire_inrs,
        default=max_foreign_wire_inr,
    )

    cash_txns = [
        t for t in rolling_30d_fx
        if "CASH" in str(t.get("channel") or "").upper() or "CASH" in str(t.get("transaction_type") or "").upper()
    ]
    max_cash_single_inr = max((float(t["amount_inr"]) for t in cash_txns), default=0.0)
    monthly_cash_total_inr = round(sum(float(t["amount_inr"]) for t in cash_txns), 2)
    cash_txn_count = len(cash_txns)

    # Integral connection check for Rule 3(1)(B): group by same account or shared counterparty/purpose
    # within 30 days, excluding any transaction explicitly flagged integrally_connected=False.
    connected_groups: dict[str, list[dict[str, Any]]] = {}
    for ct in cash_txns:
        meta = ct.get("metadata_json") if isinstance(ct.get("metadata_json"), dict) else {}
        if meta.get("integrally_connected") is False:
            continue
        acc_key = str(ct.get("to_account_id") or ct.get("from_account_id") or ct.get("account_id") or "SINGLE_ACC").strip()
        group_key = f"ACC:{acc_key}"
        connected_groups.setdefault(group_key, []).append(ct)

    best_connected_total = 0.0
    best_connected_count = 0
    for grp in connected_groups.values():
        if len(grp) < 2:
            continue
        grp_ts = sorted(parse_timestamp_strict(x["timestamp"]) for x in grp if parse_timestamp_strict(x["timestamp"]))
        if len(grp_ts) >= 2 and (grp_ts[-1] - grp_ts[0]).days <= 30:
            grp_total = round(sum(float(x["amount_inr"]) for x in grp), 2)
            if grp_total > best_connected_total:
                best_connected_total = grp_total
                best_connected_count = len(grp)
    connected_cash_evidence = best_connected_count >= 2

    # Sanctions screening: separate confirmed match vs unconfirmed fuzzy name hit
    sanctions_match_confirmed = bool(
        alert.get("sanctions_match_confirmed")
        or enrichment.get("sanctions_match_confirmed")
        or any(
            isinstance(t.get("metadata_json"), dict) and t["metadata_json"].get("sanctions_match_confirmed") is True
            for t in curr_txns
        )
    )
    sanctions_fuzzy_hit = bool(
        alert.get("sanctions_fuzzy_hit")
        or enrichment.get("sanctions_fuzzy_hit")
        or any(
            isinstance(t.get("metadata_json"), dict) and t["metadata_json"].get("sanctions_fuzzy_hit") is True
            for t in curr_txns
        )
    )

    # Dormancy gap from FULL lookback valid timestamps (eliminates 7d alert-slice blindness for AML-S05)
    max_dormancy_gap_days = 0.0
    post_dormancy_max_txn_inr = 0.0
    post_dormancy_txn_ids: list[str] = []
    dormancy_explained = bool(alert.get("dormancy_explained") or enrichment.get("dormancy_explained"))
    if len(full_ts_vals) >= 2:
        sorted_with_meta = sorted(
            [
                (
                    parse_timestamp_strict(t["timestamp"]),
                    float(t["amount_inr"] if t["amount_inr"] is not None else 0.0),
                    t.get("metadata_json") if isinstance(t.get("metadata_json"), dict) else {},
                    str(t.get("txn_id") or ""),
                )
                for t in lookback_curr_txns
                if parse_timestamp_strict(t["timestamp"])
            ],
            key=lambda x: x[0],
        )
        for i in range(1, len(sorted_with_meta)):
            gap_d = (sorted_with_meta[i][0] - sorted_with_meta[i - 1][0]).total_seconds() / 86400.0
            if gap_d > max_dormancy_gap_days:
                max_dormancy_gap_days = round(gap_d, 1)
                post_dormancy_txns = sorted_with_meta[i:]
                post_dormancy_max_txn_inr = max(amt for _, amt, _, _ in post_dormancy_txns)
                post_dormancy_txn_ids = [tid for _, _, _, tid in post_dormancy_txns if tid]
                dormancy_explained = bool(
                    alert.get("dormancy_explained")
                    or enrichment.get("dormancy_explained")
                    or any(
                        bool(m.get("documented_explanation") or m.get("legitimate_purpose_verified") is True)
                        for _, _, m, _ in post_dormancy_txns
                    )
                )

    # Per-account turnover vs maintained balance & per-account age anchored to reference_end (AUD-BUG-010)
    per_account_turnover: dict[str, float] = {}
    for t in fx_txns:
        amt_i = float(t["amount_inr"])
        fa = str(t.get("from_account_id") or "").strip()
        ta = str(t.get("to_account_id") or "").strip()
        if fa:
            per_account_turnover[fa] = per_account_turnover.get(fa, 0.0) + amt_i
        if ta and ta != fa:
            per_account_turnover[ta] = per_account_turnover.get(ta, 0.0) + amt_i
        if not fa and not ta and t.get("account_id"):
            aid_fb = str(t["account_id"]).strip()
            per_account_turnover[aid_fb] = per_account_turnover.get(aid_fb, 0.0) + amt_i

    has_positive_account_balance = False
    account_max_turnover_ratio = 0.0
    account_max_turnover_inr = 0.0
    account_max_turnover_id = ""
    new_account_disproportionate = False
    new_account_disproportionate_id = ""
    new_account_disproportionate_inr = 0.0
    min_account_age_days = 9999
    new_acc_days_limit = int(thresholds.get("new_account_days", 90))

    for a in accounts_list:
        aid = str(a.get("account_id") or "").strip()
        if aid and aid in per_account_turnover:
            acc_turnover = round(per_account_turnover[aid], 2)
        elif len(accounts_list) == 1 and not per_account_turnover:
            acc_turnover = total_amount_inr
        else:
            acc_turnover = 0.0

        raw_bal = a.get("current_balance")
        try:
            bal = float(raw_bal) if raw_bal is not None else 0.0
        except (TypeError, ValueError):
            bal = 0.0
        if bal > 0.0:
            has_positive_account_balance = True
            ratio = round(_safe_divide(acc_turnover, bal), 2)
            if ratio > account_max_turnover_ratio:
                account_max_turnover_ratio = ratio
                account_max_turnover_inr = acc_turnover
                account_max_turnover_id = aid or "ACCOUNT"

        od = parse_timestamp_strict(a.get("opened_date"))
        if od is not None:
            age_d = max((effective_ref_end - od).days, 0)
            if age_d < min_account_age_days:
                min_account_age_days = age_d
            if age_d <= new_acc_days_limit and acc_turnover > 500000.0:
                new_account_disproportionate = True
                new_account_disproportionate_id = aid or "ACCOUNT"
                new_account_disproportionate_inr = acc_turnover

    # TBML invoice vs payment variance: group installments by invoice_id so split partial overpayments cannot evade AML-T01
    tbml_unexplained_variance_pct = 0.0
    invoice_groups: dict[str, dict[str, Any]] = {}
    for t in curr_txns:
        meta = t.get("metadata_json") if isinstance(t.get("metadata_json"), dict) else {}
        inv_amt = meta.get("invoice_amount")
        if inv_amt is None or float(inv_amt) <= 0:
            continue
        inv_curr = str(meta.get("invoice_currency") or t.get("currency") or "INR").strip().upper()
        inv_inr, inv_fx_ok = convert_to_inr(inv_amt, inv_curr)
        pay_inr = t.get("amount_inr")
        if not inv_fx_ok or inv_inr is None or pay_inr is None or inv_inr <= 0:
            continue
        is_partial = bool(
            meta.get("partial_payment") is True
            or meta.get("milestone_payment") is True
            or meta.get("payment_terms")
        )
        inv_key = str(meta.get("invoice_id") or "").strip() or f"__SINGLE_{t.get('txn_id') or id(t)}"
        grp = invoice_groups.setdefault(
            inv_key,
            {
                "invoice_inr": float(inv_inr),
                "inv_curr": inv_curr,
                "pay_inr_sum": 0.0,
                "all_partial": True,
                "any_diff_curr": False,
            },
        )
        grp["pay_inr_sum"] += float(pay_inr)
        grp["all_partial"] = grp["all_partial"] and is_partial
        if inv_curr != t.get("currency"):
            grp["any_diff_curr"] = True

    for grp in invoice_groups.values():
        inv_inr = grp["invoice_inr"]
        cum_pay = grp["pay_inr_sum"]
        if grp["all_partial"] and 0.0 < cum_pay <= inv_inr * 1.05:
            continue
        var_pct = abs(cum_pay - inv_inr) / inv_inr * 100.0
        if grp["any_diff_curr"]:
            var_pct = max(0.0, var_pct - 5.0)
        tbml_unexplained_variance_pct = max(tbml_unexplained_variance_pct, round(var_pct, 2))

    # KYC due-diligence status (flags PENDING, REJECTED, FAILED, AND MISSING as CDD issue, never AML guilt)
    kyc_obj = enrichment.get("kyc") if isinstance(enrichment.get("kyc"), dict) else None
    kyc_status_u = str((kyc_obj or {}).get("verification_status") or "MISSING").upper()
    kyc_unverified = bool(kyc_status_u in ("PENDING", "REJECTED", "FAILED", "MISSING"))

    # Grey-list corroboration gate (never flag grey-list on jurisdiction alone)
    grey_list_corroborated = bool(
        total_amount_inr >= 250000.0
        and (
            (has_declared_income and (income_multiple or 0.0) > 3.0)
            or transaction_count >= 3
            or new_counterparties_count >= 2
            or tbml_unexplained_variance_pct >= 20.0
        )
    )

    if "has_historical_baseline" in enrichment and enrichment.get("has_historical_baseline") is not None:
        has_historical_baseline = bool(enrichment["has_historical_baseline"])
    else:
        # Raw-only fallback: evaluate strictly on settled transactions preceding the 7-day alert window
        if ts_vals:
            raw_ref_end = ts_vals[-1]
            raw_alert_start = raw_ref_end - timedelta(days=7)
            raw_prior_ts = [dt for dt in ts_vals if dt < raw_alert_start]
            raw_prior_span = (raw_prior_ts[-1] - raw_prior_ts[0]).days if len(raw_prior_ts) >= 2 else 0
            has_historical_baseline = (len(raw_prior_ts) >= 5) and (raw_prior_span >= 21)
        else:
            has_historical_baseline = False

    return {
        "alert": alert,
        "customer": {**alert, "customer_profile": customer_profile},
        "txn": txn,
        "thresholds": thresholds,
        "jurisdiction_risk_version": config.get("jurisdiction_risk_version", JURISDICTION_RISK_VERSION),
        "high_risk_countries": config.get("high_risk_countries", []),
        "grey_list_countries": config.get("grey_list_countries", []),
        "offshore_corridor_countries": config.get("offshore_corridor_countries", []),
        "derived": {
            "txn_per_day": round(_safe_divide(transaction_count, time_window_days), 2),
            "avg_amount": avg_amount,
            "total_amount_inr": total_amount_inr,
            "fx_unavailable_currencies": sorted(fx_unavailable_currencies),
            "lower_band": lower_band,
            "upper_band": upper_band,
            "expected_max": expected_max,
            "destination": destination,
            "destination_countries": destination_countries,
            "black_destination": black_destinations[0] if black_destinations else destination,
            "offshore_destination": offshore_destinations[0] if offshore_destinations else destination,
            "grey_destination": grey_destinations[0] if grey_destinations else destination,
            "is_foreign_destination": bool(foreign_destinations) if raw_meta["has_raw_txns"] else is_foreign_country(destination),
            "near_50k_count": near_50k_count,
            "near_10l_count": near_10l_count,
            "near_10l_timing_clustered": near_10l_timing_clustered,
            "has_declared_income": has_declared_income,
            "income_multiple": income_multiple,
            "segment_income_multiple_limit": segment_income_multiple_limit,
            "segment_new_cp_limit": segment_new_cp_limit,
            "segment_count_limit": segment_count_limit,
            "segment_velocity_limit": segment_velocity_limit,
            "segment_large_amount": segment_large_amount,
            "is_individual_segment": not is_business_segment,
            "has_historical_baseline": has_historical_baseline,
            "new_counterparties_count": new_counterparties_count,
            "account_type_lower": account_type.strip().lower(),
            "currency_label": currency_label,
            "max_single_amount": round(max_single_amount_inr, 2),
            "max_single_amount_inr": round(max_single_amount_inr, 2),
            "max_single_income_multiple": max_single_income_multiple,
            "max_foreign_wire_amount": round(max_foreign_wire_inr, 2),
            "max_foreign_wire_inr": round(max_foreign_wire_inr, 2),
            "max_cross_border_wire_inr": round(max_cross_border_wire_inr, 2),
            "max_cash_single_amount": round(max_cash_single_inr, 2),
            "max_cash_single_inr": round(max_cash_single_inr, 2),
            "monthly_cash_total": monthly_cash_total_inr,
            "connected_monthly_cash_total_inr": best_connected_total,
            "connected_cash_txn_count": best_connected_count,
            "connected_cash_evidence": connected_cash_evidence,
            "cash_txn_count": cash_txn_count,
            "sanctions_match_confirmed": sanctions_match_confirmed,
            "sanctions_fuzzy_hit": sanctions_fuzzy_hit,
            "max_dormancy_gap_days": max_dormancy_gap_days,
            "post_dormancy_max_txn": round(post_dormancy_max_txn_inr, 2),
            "post_dormancy_max_txn_inr": round(post_dormancy_max_txn_inr, 2),
            "post_dormancy_txn_ids": post_dormancy_txn_ids,
            "dormancy_explained": dormancy_explained,
            "has_positive_account_balance": has_positive_account_balance,
            "account_max_turnover_ratio": account_max_turnover_ratio,
            "account_max_turnover_inr": account_max_turnover_inr,
            "account_max_turnover_id": account_max_turnover_id,
            "turnover_to_balance_ratio": account_max_turnover_ratio,
            "min_account_age_days": min_account_age_days,
            "new_account_disproportionate": new_account_disproportionate,
            "new_account_disproportionate_id": new_account_disproportionate_id,
            "new_account_disproportionate_inr": new_account_disproportionate_inr,
            "tbml_invoice_variance_pct": tbml_unexplained_variance_pct,
            "tbml_unexplained_variance_pct": tbml_unexplained_variance_pct,
            "kyc_unverified": kyc_unverified,
            "grey_list_corroborated": grey_list_corroborated,
        },
    }


def _resolve_condition_value(condition: dict[str, Any], context: dict[str, Any], value_key: str, ref_key: str) -> Any:
    if value_key in condition:
        return condition[value_key]
    return _get_by_path(context, condition.get(ref_key, ""))


def _evaluate_condition(condition: dict[str, Any], context: dict[str, Any]) -> bool:
    condition_type = condition.get("type")

    if condition_type in {"gt", "ge", "lt", "le", "eq", "ne"}:
        left = _get_by_path(context, condition["path"])
        right = _resolve_condition_value(condition, context, "value", "value_ref")
        if left is None or right is None:
            if condition_type == "eq":
                return left == right
            if condition_type == "ne":
                return left != right
            return False
        if condition_type == "gt":
            return left > right
        if condition_type == "ge":
            return left >= right
        if condition_type == "lt":
            return left < right
        if condition_type == "le":
            return left <= right
        if condition_type == "eq":
            return left == right
        return left != right

    if condition_type == "between_exclusive":
        value = _get_by_path(context, condition["path"])
        lower = _resolve_condition_value(condition, context, "lower", "lower_ref")
        upper = _resolve_condition_value(condition, context, "upper", "upper_ref")
        if value is None or lower is None or upper is None:
            return False
        return lower < value < upper

    if condition_type == "in_list":
        item = _get_by_path(context, condition["item_path"])
        values = _resolve_condition_value(condition, context, "values", "list_ref") or []
        return item in values

    if condition_type == "any_in_list":
        items = _get_by_path(context, condition["item_path"]) or []
        values = set(_resolve_condition_value(condition, context, "values", "list_ref") or [])
        if isinstance(items, (list, tuple, set)):
            return any(it in values for it in items)
        return items in values

    if condition_type == "contains_substring":
        haystack = str(_get_by_path(context, condition["path"], ""))
        needle = str(_resolve_condition_value(condition, context, "substring", "substring_ref") or "")
        return needle in haystack

    if condition_type == "non_empty":
        value = _get_by_path(context, condition["path"], "")
        return bool(value)

    raise ValueError(f"Unsupported condition type: {condition_type}")


def _rule_matches(rule: dict[str, Any], context: dict[str, Any]) -> bool:
    all_conditions = rule.get("conditions", [])
    any_conditions = rule.get("any_conditions", [])

    if all_conditions and not all(_evaluate_condition(condition, context) for condition in all_conditions):
        return False
    if any_conditions and not any(_evaluate_condition(condition, context) for condition in any_conditions):
        return False
    return True


def _calculate_confidence(rule: dict[str, Any], context: dict[str, Any]) -> float:
    confidence = rule.get("confidence", 0.0)

    if isinstance(confidence, (int, float)):
        return round(float(confidence), 2)

    mode = confidence.get("mode", "fixed")
    if mode == "fixed":
        return round(float(confidence.get("value", 0.0)), 2)

    if mode == "scaled_cap":
        numerator = float(_get_by_path(context, confidence["numerator_path"], 0))
        denominator = float(_resolve_condition_value(confidence, context, "denominator", "denominator_ref") or 0)
        multiplier = float(confidence.get("multiplier", 1.0))
        cap = float(confidence.get("cap", 0.95))
        raw_confidence = _safe_divide(numerator, denominator) * multiplier
        return round(min(raw_confidence, cap), 2)

    raise ValueError(f"Unsupported confidence mode: {mode}")


def _build_evidence_block(rule: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    confidence = _calculate_confidence(rule, context)
    audit_reason = rule.get("audit_reason", {})

    threshold = _resolve_condition_value(audit_reason, context, "threshold", "threshold_ref")
    actual_value = _resolve_condition_value(audit_reason, context, "actual_value", "actual_value_ref")

    return {
        "rule_id": rule["id"],
        "rule_name": rule["name"],
        "category": rule.get("category", "GENERAL"),
        "finding_type": rule.get("finding_type", "MONITORING_ALERT"),
        "source": rule.get("source", audit_reason.get("regulation", "")),
        "source_reference": rule.get("source_reference", ""),
        "statutory_vs_configurable": rule.get("statutory_vs_configurable", "CONFIGURABLE"),
        "threshold_metadata": rule.get("threshold_metadata", {}),
        "detection_level": rule.get("detection_level", "TEMPORAL"),
        "severity": rule.get("severity", "MEDIUM"),
        "legitimate_explanations": rule.get("legitimate_explanations", []),
        "confidence": confidence,
        "observation": _render_template(rule["observation_template"], context),
        "audit_reason": {
            "why_flagged": _render_template(audit_reason["why_flagged_template"], context),
            "regulation": audit_reason["regulation"],
            "threshold": threshold,
            "actual_value": actual_value,
        },
    }


def evaluate_rules(alert: dict[str, Any], config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """
    Evaluate transaction and KYC facts against YAML-configured AML rules.
    Never uses caller-supplied `pattern` or `alert_type` strings.
    """
    if config is None:
        config = load_rule_config()
    context = _build_context(alert, config)
    evidence_blocks: list[dict[str, Any]] = []

    for rule in config.get("rules", []):
        if not rule.get("enabled", True):
            continue
        if _rule_matches(rule, context):
            evidence_blocks.append(_build_evidence_block(rule, context))

    return evidence_blocks


def calculate_risk_score(evidence_blocks: list[dict[str, Any]]) -> tuple[float, str]:
    """
    Monotonic bounded rule risk aggregation:
    Excludes non-suspicion statutory reporting conditions (CTR/CBWTR) and CDD/KYC
    review gates so statutory obligations and missing KYC never inflate AML suspicion.
    """
    suspicion_blocks = [
        b for b in evidence_blocks
        if b.get("finding_type", "MONITORING_ALERT") not in ("STATUTORY_REPORTING_CONDITION", "KYC_REVIEW", "INSUFFICIENT_DATA", "NOT_APPLICABLE")
        and b.get("rule_id") != "AML-S04F"
    ]
    if not suspicion_blocks:
        return 0.0, "LOW"

    confs = [min(max(float(block.get("confidence", 0.0)), 0.0), 1.0) for block in suspicion_blocks]
    max_conf = max(confs)
    bonus = min(0.08, 0.025 * max(len(confs) - 1, 0))
    score = round(min(max_conf + bonus, 1.0), 2)

    if score >= 0.80:
        risk_level = "HIGH"
    elif score >= 0.55:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return score, risk_level


def generate_audit_trail(
    alert: dict[str, Any],
    evidence_blocks: list[dict[str, Any]],
    rag_query: str,
    retrieved_docs: list[dict[str, Any]],
    narrative_paragraphs: list[str],
) -> dict[str, Any]:
    risk_score, risk_level = calculate_risk_score(evidence_blocks)
    total_rules_evaluated = len(load_rule_config().get("rules", []))

    now_iso = datetime.now(timezone.utc).isoformat()
    txns_meta = alert.get("transactions") or {}
    audit = {
        "step_1_input_received": {
            "alert_id": alert.get("alert_id"),
            "customer_id": alert.get("customer_id"),
            "account_type": alert.get("account_type"),
            "customer_profile": alert.get("customer_profile"),
            "untrusted_upstream_category": alert.get("upstream_category") or alert.get("alert_type"),
            "timestamp": now_iso,
            "transactions": {
                "count": txns_meta.get("transaction_count"),
                "total_amount": txns_meta.get("total_amount"),
                "days": txns_meta.get("time_window_days"),
                "destination": txns_meta.get("destination_country"),
            },
        },
        "step_2_rules_fired": {
            "total_rules_evaluated": total_rules_evaluated,
            "total_rules_triggered": len(evidence_blocks),
            "rules": [
                {
                    "rule_id": block["rule_id"],
                    "rule_name": block["rule_name"],
                    "confidence": block["confidence"],
                    "observation": block["observation"],
                    "why_flagged": block["audit_reason"]["why_flagged"],
                    "threshold": block["audit_reason"]["threshold"],
                    "actual_value": block["audit_reason"]["actual_value"],
                    "regulation": block["audit_reason"]["regulation"],
                }
                for block in evidence_blocks
            ],
        },
        "step_3_rag_retrieval": {
            "query_used": rag_query,
            "documents_retrieved": retrieved_docs,
            "retrieval_timestamp": now_iso,
        },
        "step_4_llm_generation": {
            "model_used": "groq-sar-model",
            "temperature": 0.2,
            "prompt_version": "v2.0",
            "generated_narrative": {
                "paragraph_1_subject": narrative_paragraphs[0] if len(narrative_paragraphs) > 0 else "",
                "paragraph_2_transactions": narrative_paragraphs[1] if len(narrative_paragraphs) > 1 else "",
                "paragraph_3_suspicious": narrative_paragraphs[2] if len(narrative_paragraphs) > 2 else "",
                "paragraph_4_risk": narrative_paragraphs[3] if len(narrative_paragraphs) > 3 else "",
            },
        },
        "step_5_risk_assessment": {
            "overall_risk_score": risk_score,
            "risk_level": risk_level,
            "total_rules_fired": len(evidence_blocks),
            "highest_confidence_rule": max(evidence_blocks, key=lambda item: item["confidence"])["rule_name"]
            if evidence_blocks
            else "NONE",
        },
        "step_6_analyst_review": {
            "status": "PENDING",
            "analyst_id": None,
            "approved_at": None,
            "comments": None,
            "edits_made": None,
        },
    }
    return audit


def build_rag_query(evidence_blocks: list[dict[str, Any]], alert: dict[str, Any]) -> str:
    """
    Constructs a RAG retrieval query strictly from independently discovered
    detector findings and observations (NEVER from untrusted alert_type/pattern).
    """
    rule_names = [block["rule_name"] for block in evidence_blocks]
    observations = [block["observation"] for block in evidence_blocks]

    typology_phrase = ", ".join(dict.fromkeys(rule_names)) if rule_names else "suspicious financial activity"
    obs_phrase = ". ".join(observations[:5]) if observations else "transaction monitoring review"

    return (
        f"SAR narrative for {typology_phrase}. "
        f"Observations: {obs_phrase}. "
        f"Regulatory writing guideline and example SAR narrative."
    )
