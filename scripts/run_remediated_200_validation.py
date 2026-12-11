from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient  # noqa: E402
from backend.app import app  # noqa: E402
from backend.database import (  # noqa: E402
    Account,
    AccountOwnership,
    Customer,
    CustomScenario,
    KycRecord,
    SessionLocal,
    Transaction,
)
from scripts.run_custom_studio_validation import (  # noqa: E402
    _build_negative_scenarios,
    _build_positive_scenarios,
    _iso,
    _safe_div,
)


def _mk_cust(cid: str, name: str, ctype: str, occ: str, inc: float, kyc: str = "VERIFIED", risk: str = "LOW") -> dict[str, Any]:
    return {
        "customer_id": cid,
        "full_name": name,
        "customer_type": ctype,
        "occupation": occ,
        "declared_income": inc,
        "country_of_residence": "IN",
        "nationality": "IN",
        "kyc_verification_status": kyc,
        "risk_rating": risk,
    }


def _mk_acc(aid: str, cid: str, atype: str = "SAVINGS", bal: float = 100000.0, curr: str = "INR", country: str = "IN", days_ago: float = 400.0) -> dict[str, Any]:
    return {
        "account_id": aid,
        "customer_id": cid,
        "account_type": atype,
        "currency": curr,
        "country": country,
        "current_balance": bal,
        "opened_date": _iso(days_ago=days_ago),
    }


def _pack(
    sid: str,
    title: str,
    suite: str,
    cat: str,
    expected: bool,
    typology: str,
    cust: dict[str, Any],
    accs: list[dict[str, Any]],
    txns: list[dict[str, Any]],
    lookback_days: int = 365,
    extra_customers: list[dict[str, Any]] | None = None,
    ownerships: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "scenario_id": sid,
        "title": title,
        "suite": suite,
        "category": cat,
        "expected_suspicious": expected,
        "expected_typology": typology,
        "expected_detectors": [],
        "customer": cust,
        "accounts": accs,
        "transactions": txns,
        "time_window_label": "CUSTOM",
        "lookback_days": lookback_days,
        "extra_customers": extra_customers or [],
        "ownerships": ownerships or [],
    }


def _build_extra_stratified_scenarios(run_tag: str) -> list[dict[str, Any]]:
    extra: list[dict[str, Any]] = []

    # ── 1. EXTRA POSITIVE SCENARIOS (+54 -> total 100 positives) ─────────────
    # A. 10 Cash Structuring / Smurfing variants
    for i in range(10):
        shift = (i % 4) * 7.0
        cid = f"CSV_{run_tag}_XPOS_STR_{i}"
        aid = f"ACC_{run_tag}_XPOS_STR_{i}"
        c = _mk_cust(cid, f"Structuring Cohort {i}", "INDIVIDUAL", "Self-Employed", 50000.0)
        a = _mk_acc(aid, cid, "SAVINGS", 40000.0)
        n_deps = 6 + (i % 5)
        amt = 46500.0 + (i % 4) * 800.0
        txns = [
            {
                "from_account_id": f"CASH_SRC_{i}_{k}",
                "to_account_id": aid,
                "amount": amt,
                "currency": "INR",
                "channel": "CASH",
                "transaction_type": "CASH_DEPOSIT",
                "purpose": "Cash Deposit",
                "status": "SETTLED",
                "timestamp": _iso(days_ago=shift + (k * 0.4) + 0.5),
            }
            for k in range(n_deps)
        ]
        extra.append(_pack(f"XPOS_STR_{i:02d}", f"Cash Structuring Near 50k Variant {i}", "POSITIVE_STRATIFIED", "CASH_STRUCTURING", True, "AML-008/STRUCTURING", c, [a], txns))

    # B. 8 Fan-In + Funnel Aggregation variants
    for i in range(8):
        shift = (i % 3) * 10.0
        cid = f"CSV_{run_tag}_XPOS_FIN_{i}"
        aid = f"ACC_{run_tag}_XPOS_FIN_{i}"
        c = _mk_cust(cid, f"Funnel Cohort {i}", "INDIVIDUAL", "Student", 18000.0)
        a = _mk_acc(aid, cid, "SAVINGS", 20000.0)
        txns = [
            {
                "from_account_id": f"EXT_SEND_{i}_{k}",
                "to_account_id": aid,
                "amount": 55000.0 + k * 4000.0,
                "currency": "INR",
                "channel": "IMPS",
                "status": "SETTLED",
                "timestamp": _iso(days_ago=shift + 1.0, hours_ago=k * 2.0),
            }
            for k in range(6 + (i % 4))
        ]
        txns.append({
            "from_account_id": aid,
            "to_account_id": f"EXT_CASHOUT_{i}",
            "amount": sum(t["amount"] for t in txns) * 0.92,
            "currency": "INR",
            "channel": "RTGS",
            "status": "SETTLED",
            "timestamp": _iso(days_ago=shift + 0.2),
        })
        extra.append(_pack(f"XPOS_FIN_{i:02d}", f"Unexplained Funnel Aggregation Variant {i}", "POSITIVE_STRATIFIED", "GRAPH", True, "FAN_IN/RAPID_PASS_THROUGH", c, [a], txns))

    # C. 8 Unexplained Fan-Out Dispersal variants (irregular amounts + high CV)
    for i in range(8):
        cid = f"CSV_{run_tag}_XPOS_FOUT_{i}"
        aid = f"ACC_{run_tag}_XPOS_FOUT_{i}"
        c = _mk_cust(cid, f"Dispersal Agent {i}", "INDIVIDUAL", "Freelancer", 45000.0)
        a = _mk_acc(aid, cid, "SAVINGS", 80000.0)
        inflows = [
            {
                "from_account_id": f"EXT_SRC_FO_{i}_{k}",
                "to_account_id": aid,
                "amount": 250000.0,
                "currency": "INR",
                "channel": "RTGS",
                "status": "SETTLED",
                "timestamp": _iso(days_ago=1.5 + k * 0.1),
            }
            for k in range(2)
        ]
        outflows = [
            {
                "from_account_id": aid,
                "to_account_id": f"EXT_REC_FO_{i}_{k}",
                "amount": 35000.0 + ((k * 37000) % 110000),
                "currency": "INR",
                "channel": "NEFT",
                "status": "SETTLED",
                "timestamp": _iso(days_ago=0.8, hours_ago=k * 1.5),
            }
            for k in range(6)
        ]
        extra.append(_pack(f"XPOS_FOUT_{i:02d}", f"Suspicious Fan-Out Dispersal Variant {i}", "POSITIVE_STRATIFIED", "GRAPH", True, "FAN_OUT/RAPID_PASS_THROUGH", c, [a], inflows + outflows))

    # D. 8 Circular & 2-Node Rapid Ping-Pong variants
    for i in range(8):
        cid = f"CSV_{run_tag}_XPOS_CYC_{i}"
        if i % 2 == 0:
            accs = [_mk_acc(f"ACC_{run_tag}_XC_{i}_{k}", cid, "CURRENT", 100000.0) for k in range(3)]
            txns = [
                {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 420000.0, "currency": "INR", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=4.0, hours_ago=12)},
                {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 410000.0, "currency": "INR", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=4.0, hours_ago=8)},
                {"from_account_id": accs[2]["account_id"], "to_account_id": accs[0]["account_id"], "amount": 400000.0, "currency": "INR", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=4.0, hours_ago=4)},
            ]
        else:
            accs = [_mk_acc(f"ACC_{run_tag}_XPP_{i}_{k}", cid, "CURRENT", 100000.0) for k in range(2)]
            txns = [
                {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 350000.0, "currency": "INR", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=2.0, hours_ago=10)},
                {"from_account_id": accs[1]["account_id"], "to_account_id": accs[0]["account_id"], "amount": 342000.0, "currency": "INR", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=2.0, hours_ago=6)},
            ]
        c = _mk_cust(cid, f"Cycle Entity {i}", "BUSINESS", "Consultancy", 120000.0)
        extra.append(_pack(f"XPOS_CYC_{i:02d}", f"Causal Circular / Ping-Pong Flow {i}", "POSITIVE_STRATIFIED", "GRAPH", True, "CIRCULAR_FUNDS_FLOW", c, accs, txns))

    # E. 10 Multi-Hop Layering & Cross-Border Corridor variants (FX + AE/KY + High Risk)
    for i in range(10):
        cid = f"CSV_{run_tag}_XPOS_XB_{i}"
        accs = [_mk_acc(f"ACC_{run_tag}_XXB_{i}_{k}", cid, "CURRENT", 150000.0) for k in range(4)]
        c = _mk_cust(cid, f"Cross-Border Layer {i}", "BUSINESS", "Trading", 100000.0)
        dest_ctry = "KP" if i % 5 == 0 else ("IR" if i % 5 == 1 else "AE")
        txns = [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 600000.0, "currency": "INR", "origin_country": "IN", "destination_country": "IN", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=3, hours_ago=20)},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 585000.0, "currency": "INR", "origin_country": "IN", "destination_country": "IN", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=3, hours_ago=15)},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[3]["account_id"], "amount": 570000.0, "currency": "INR", "origin_country": "IN", "destination_country": "IN", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=3, hours_ago=10)},
            {"from_account_id": accs[3]["account_id"], "to_account_id": f"EXT_OFFSHORE_{i}", "amount": 6500.0, "currency": "USD", "origin_country": "IN", "destination_country": dest_ctry, "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=3, hours_ago=4)},
        ]
        extra.append(_pack(f"XPOS_XB_{i:02d}", f"Multi-Hop Layering + Cross-Border FX {i}", "POSITIVE_STRATIFIED", "INTERNATIONAL", True, "MULTI_HOP_LAYERING/AML-007", c, accs, txns))

    # F. 10 Behavioural Surge + Dormant Reactivation + Out-of-Time Baseline Deviation
    for i in range(10):
        shift = 12.0 if i >= 5 else 0.0
        cid = f"CSV_{run_tag}_XPOS_BEH_{i}"
        aid = f"ACC_{run_tag}_XPOS_BEH_{i}"
        c = _mk_cust(cid, f"Behavioural Surge {i}", "INDIVIDUAL", "Salaried", 45000.0)
        a = _mk_acc(aid, cid, "SAVINGS", 40000.0, days_ago=500.0)
        if i % 2 == 0:
            # 4 months of stable ~20k/mo history, then abrupt 14x surge in alert window
            hist = [
                {
                    "from_account_id": f"EXT_SAL_EMP_{i}",
                    "to_account_id": aid,
                    "amount": 22000.0,
                    "currency": "INR",
                    "channel": "NEFT",
                    "status": "SETTLED",
                    "timestamp": _iso(days_ago=shift + 30 * (m + 1) + 5),
                }
                for m in range(4)
                for _ in range(2)
            ]
            surge = [
                {
                    "from_account_id": f"EXT_SPIKE_{i}_{k}",
                    "to_account_id": aid,
                    "amount": 320000.0,
                    "currency": "INR",
                    "channel": "RTGS",
                    "status": "SETTLED",
                    "timestamp": _iso(days_ago=shift + 1.0 + k * 0.3),
                }
                for k in range(3)
            ]
            txns = hist + surge
            typ = "AML-S01/AML-009"
        else:
            # Dormant > 150 days then sudden large bursts
            txns = [
                {"from_account_id": f"EXT_OLD_{i}", "to_account_id": aid, "amount": 5000.0, "currency": "INR", "channel": "NEFT", "status": "SETTLED", "timestamp": _iso(days_ago=shift + 170)},
                {"from_account_id": f"EXT_BURST_{i}_1", "to_account_id": aid, "amount": 480000.0, "currency": "INR", "channel": "RTGS", "status": "SETTLED", "timestamp": _iso(days_ago=shift + 2.0)},
                {"from_account_id": aid, "to_account_id": f"EXT_BURST_OUT_{i}", "amount": 450000.0, "currency": "INR", "channel": "WIRE", "origin_country": "IN", "destination_country": "AE", "status": "SETTLED", "timestamp": _iso(days_ago=shift + 1.2)},
            ]
            typ = "AML-S05/DORMANT"
        extra.append(_pack(f"XPOS_BEH_{i:02d}", f"Behavioural Anomaly / Dormancy Cohort {i}", "POSITIVE_STRATIFIED", "BEHAVIOURAL", True, typ, c, [a], txns))

    # ── 2. EXTRA NEGATIVE SCENARIOS (+82 -> total 110 negatives) ────────────
    # A. 16 Micro-UPI Retail Merchants (high txn count, small INR 120-950 tickets, low PT)
    for i in range(16):
        shift = (i % 4) * 14.0
        cid = f"CSV_{run_tag}_XNEG_UPI_{i}"
        aid = f"ACC_{run_tag}_XNEG_UPI_{i}"
        c = _mk_cust(cid, f"Kirana Retail Shop {i}", "BUSINESS", "Retail Merchant", 90000.0)
        a = _mk_acc(aid, cid, "CURRENT", 150000.0)
        txns = [
            {
                "from_account_id": f"EXT_UPI_CUST_{i}_{k}",
                "to_account_id": aid,
                "amount": 250.0 + (k % 5) * 150.0,
                "currency": "INR",
                "channel": "UPI",
                "purpose": "Retail Sale",
                "status": "SETTLED",
                "timestamp": _iso(days_ago=shift + 0.5 + k * 0.25),
            }
            for k in range(20)
        ]
        extra.append(_pack(f"XNEG_UPI_{i:02d}", f"Legitimate Micro-UPI Retail Cohort {i}", "NEGATIVE_STRATIFIED", "RETAIL_UPI", False, "NONE", c, [a], txns))

    # B. 14 Legitimate Salaried Profiles with 4-Month Baseline + Utilities + SIP
    for i in range(14):
        cid = f"CSV_{run_tag}_XNEG_SAL_{i}"
        aid = f"ACC_{run_tag}_XNEG_SAL_{i}"
        sal = 45000.0 + i * 10000.0
        c = _mk_cust(cid, f"Salaried Professional {i}", "INDIVIDUAL", "Software Engineer", sal)
        a = _mk_acc(aid, cid, "SAVINGS", sal * 2.5)
        txns = []
        for m in range(5):
            txns.append({"from_account_id": f"EXT_CORP_PAY_{i}", "to_account_id": aid, "amount": sal, "currency": "INR", "channel": "NEFT", "purpose": "Salary", "status": "SETTLED", "timestamp": _iso(days_ago=30 * m + 3)})
            txns.append({"from_account_id": aid, "to_account_id": f"EXT_SIP_UTIL_{i}", "amount": round(sal * 0.2, 2), "currency": "INR", "channel": "IMPS", "purpose": "Utility Bill", "status": "SETTLED", "timestamp": _iso(days_ago=30 * m + 1)})
        extra.append(_pack(f"XNEG_SAL_{i:02d}", f"Established Salaried Baseline Cohort {i}", "NEGATIVE_STRATIFIED", "SALARY_BASELINE", False, "NONE", c, [a], txns))

    # C. 12 Legitimate Corporate Payroll Distributions (5-20 employees, low CV, established income)
    for i in range(12):
        cid = f"CSV_{run_tag}_XNEG_PAY_{i}"
        aid = f"ACC_{run_tag}_XNEG_PAY_{i}"
        n_emp = 5 + (i % 4) * 3
        c = _mk_cust(cid, f"Payroll Corp {i}", "BUSINESS", "Corporate", 2500000.0)
        a = _mk_acc(aid, cid, "CURRENT", 8000000.0)
        txns = [
            {
                "from_account_id": aid,
                "to_account_id": f"EXT_EMP_{i}_{k}",
                "amount": 48000.0,
                "currency": "INR",
                "channel": "NEFT",
                "purpose": "Monthly Payroll",
                "status": "SETTLED",
                "timestamp": _iso(days_ago=3.0 + k * 0.02),
            }
            for k in range(n_emp)
        ]
        extra.append(_pack(f"XNEG_PAY_{i:02d}", f"Legitimate Corporate Payroll Batch {i}", "NEGATIVE_STRATIFIED", "PAYROLL", False, "NONE", c, [a], txns))

    # D. 10 Legitimate Electronic Seasonal / Marketplace Retail (cold-start & sparse <21d history)
    for i in range(10):
        cid = f"CSV_{run_tag}_XNEG_SEAS_{i}"
        aid = f"ACC_{run_tag}_XNEG_SEAS_{i}"
        c = _mk_cust(cid, f"Seasonal Online Merchant {i}", "BUSINESS", "Retail Business", 800000.0)
        a = _mk_acc(aid, cid, "CURRENT", 2500000.0, days_ago=25.0)
        # Sparse prior (< 21d span) + electronic IMPS/UPI receipts
        prior_sparse = [
            {"from_account_id": f"EXT_PBUY_{i}_{k}", "to_account_id": aid, "amount": 25000.0, "currency": "INR", "channel": "IMPS", "purpose": "Retail Sale", "status": "SETTLED", "timestamp": _iso(days_ago=12.0 + k)}
            for k in range(3)
        ]
        curr = [
            {"from_account_id": f"EXT_BUYER_{i}_{k}", "to_account_id": aid, "amount": 35000.0, "currency": "INR", "channel": "IMPS", "purpose": "Seasonal Sales", "status": "SETTLED", "timestamp": _iso(days_ago=2.0 + k * 0.2)}
            for k in range(8)
        ]
        extra.append(_pack(f"XNEG_SEAS_{i:02d}", f"Legitimate Electronic Retail Receipts {i}", "NEGATIVE_STRATIFIED", "SEASONAL_RETAIL", False, "NONE", c, [a], prior_sparse + curr))

    # E. 10 Intra-Company Treasury Own-Account Sweeps & Joint Account Normal Activity
    for i in range(10):
        cid = f"CSV_{run_tag}_XNEG_TRS_{i}"
        accs = [_mk_acc(f"ACC_{run_tag}_XTR_{i}_{k}", cid, "CURRENT", 6000000.0) for k in range(3)]
        c = _mk_cust(cid, f"Corporate Treasury {i}", "BUSINESS", "Corporate", 2500000.0)
        txns = [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 350000.0, "currency": "INR", "channel": "RTGS", "purpose": "Working Capital", "status": "SETTLED", "timestamp": _iso(days_ago=4.0, hours_ago=8)},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 350000.0, "currency": "INR", "channel": "RTGS", "purpose": "Working Capital", "status": "SETTLED", "timestamp": _iso(days_ago=4.0, hours_ago=6)},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[0]["account_id"], "amount": 350000.0, "currency": "INR", "channel": "RTGS", "purpose": "Working Capital", "status": "SETTLED", "timestamp": _iso(days_ago=4.0, hours_ago=4)},
        ]
        extra.append(_pack(f"XNEG_TRS_{i:02d}", f"Intra-Company Own-Account Treasury Cycle {i}", "NEGATIVE_STRATIFIED", "CORP_TREASURY", False, "NONE", c, accs, txns))

    # F. 10 Documented Cross-Border / Partial Invoice / Non-Settled Exclusions
    for i in range(10):
        cid = f"CSV_{run_tag}_XNEG_XB_{i}"
        aid = f"ACC_{run_tag}_XNEG_XB_{i}"
        if i % 3 == 0:
            c = _mk_cust(cid, f"Student / Engineer Wire {i}", "INDIVIDUAL", "Software Engineer", 160000.0)
            a = _mk_acc(aid, cid, "SAVINGS", 400000.0)
            txns = [{"from_account_id": aid, "to_account_id": f"EXT_US_UNI_{i}", "amount": 250.0 + i * 20, "currency": "USD", "origin_country": "IN", "destination_country": "US", "channel": "WIRE", "purpose": "Tuition Payment", "status": "SETTLED", "timestamp": _iso(days_ago=3.0)}]
        elif i % 3 == 1:
            c = _mk_cust(cid, f"Importer Co {i}", "BUSINESS", "Manufacturing", 600000.0)
            a = _mk_acc(aid, cid, "CURRENT", 2500000.0)
            txns = [{"from_account_id": aid, "to_account_id": f"EXT_DE_SUP_{i}", "amount": 210000.0, "currency": "INR", "origin_country": "IN", "destination_country": "DE", "channel": "WIRE", "purpose": "Vendor Invoice", "status": "SETTLED", "timestamp": _iso(days_ago=4.0), "metadata_json": {"invoice_amount": 500000.0, "partial_payment": True, "payment_terms": "42% advance"}}]
        else:
            c = _mk_cust(cid, f"Reversed High Value {i}", "INDIVIDUAL", "Doctor", 200000.0)
            a = _mk_acc(aid, cid, "SAVINGS", 500000.0)
            txns = [
                {"from_account_id": aid, "to_account_id": f"EXT_OK_{i}", "amount": 18000.0, "currency": "INR", "channel": "UPI", "status": "SETTLED", "timestamp": _iso(days_ago=3.0)},
                {"from_account_id": aid, "to_account_id": f"EXT_FAIL_{i}", "amount": 1800000.0, "currency": "INR", "channel": "RTGS", "status": "FAILED" if i % 2 else "REVERSED", "timestamp": _iso(days_ago=2.0)},
            ]
        extra.append(_pack(f"XNEG_XB_{i:02d}", f"Legitimate Cross-Border / Excluded Non-Settled {i}", "NEGATIVE_STRATIFIED", "CROSS_BORDER_BENIGN", False, "NONE", c, [a], txns))

    # G. 10 Cold-Start Benign & Non-Causal Cycle Rejection
    for i in range(10):
        cid = f"CSV_{run_tag}_XNEG_CS_{i}"
        if i < 5:
            aid = f"ACC_{run_tag}_XCS_{i}"
            c = _mk_cust(cid, f"New Cold-Start Salaried {i}", "INDIVIDUAL", "Analyst", 65000.0)
            a = _mk_acc(aid, cid, "SAVINGS", 65000.0, days_ago=10.0)
            txns = [{"from_account_id": f"EXT_EMP_NEW_{i}", "to_account_id": aid, "amount": 45000.0, "currency": "INR", "channel": "NEFT", "purpose": "Salary", "status": "SETTLED", "timestamp": _iso(days_ago=3.0)}]
            extra.append(_pack(f"XNEG_CS_{i:02d}", f"Clean Cold-Start Salaried Deposit {i}", "NEGATIVE_STRATIFIED", "COLD_START_BENIGN", False, "NONE", c, [a], txns))
        else:
            accs = [_mk_acc(f"ACC_{run_tag}_XNC_{i}_{k}", cid, "SAVINGS", 400000.0) for k in range(3)]
            c = _mk_cust(cid, f"Non-Causal Timing {i}", "INDIVIDUAL", "Engineer", 180000.0)
            # Backwards timestamps -> non-causal, low velocity -> zero false circular alert
            txns = [
                {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 180000.0, "currency": "INR", "channel": "NEFT", "status": "SETTLED", "timestamp": _iso(days_ago=1.0, hours_ago=1)},
                {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 180000.0, "currency": "INR", "channel": "NEFT", "status": "SETTLED", "timestamp": _iso(days_ago=2.0, hours_ago=5)},
                {"from_account_id": accs[2]["account_id"], "to_account_id": accs[0]["account_id"], "amount": 180000.0, "currency": "INR", "channel": "NEFT", "status": "SETTLED", "timestamp": _iso(days_ago=3.0, hours_ago=9)},
            ]
            extra.append(_pack(f"XNEG_CS_{i:02d}", f"Backwards Chronology Cycle Exclusion {i}", "NEGATIVE_STRATIFIED", "NON_CAUSAL_CYCLE", False, "NONE", c, accs, txns))

    return extra


def _cleanup_run_tag(run_tag: str) -> dict[str, int]:
    """Delete only synthetic rows created under run_tag without touching production/demo customers or audit_ledger."""
    prefix = f"CSV_{run_tag}_%"
    acc_prefix = f"ACC_{run_tag}_%"
    with SessionLocal() as session:
        txns_del = session.query(Transaction).filter(
            (Transaction.account_id.like(acc_prefix))
            | (Transaction.from_account_id.like(acc_prefix))
            | (Transaction.to_account_id.like(acc_prefix))
        ).delete(synchronize_session=False)
        own_del = session.query(AccountOwnership).filter(
            AccountOwnership.customer_id.like(prefix)
        ).delete(synchronize_session=False)
        scen_del = session.query(CustomScenario).filter(
            CustomScenario.customer_id.like(prefix)
        ).delete(synchronize_session=False)
        kyc_del = session.query(KycRecord).filter(
            KycRecord.customer_id.like(prefix)
        ).delete(synchronize_session=False)
        acc_del = session.query(Account).filter(
            Account.customer_id.like(prefix)
        ).delete(synchronize_session=False)
        cust_del = session.query(Customer).filter(
            Customer.customer_id.like(prefix)
        ).delete(synchronize_session=False)
        session.commit()
    return {
        "transactions_deleted": txns_del,
        "ownerships_deleted": own_del,
        "scenarios_deleted": scen_del,
        "kyc_deleted": kyc_del,
        "accounts_deleted": acc_del,
        "customers_deleted": cust_del,
    }


def run_remediated_200_validation() -> dict[str, Any]:
    run_tag = f"REM200_{uuid4().hex[:5].upper()}"
    base_pos = _build_positive_scenarios(run_tag)
    base_neg = _build_negative_scenarios(run_tag)
    extra = _build_extra_stratified_scenarios(run_tag)
    all_scenarios = base_pos + base_neg + extra

    results: list[dict[str, Any]] = []
    with SessionLocal() as session:
        baseline_demo_count = session.query(Customer).filter(Customer.is_demo == True).count()  # noqa: E712

    try:
        with TestClient(app) as client:
            tok_resp = client.post("/login", json={"username": "analyst", "password": "password123"})
            assert tok_resp.status_code == 200, f"Login failed: {tok_resp.text}"
            headers = {"Authorization": f"Bearer {tok_resp.json()['access_token']}"}

            for idx, sc in enumerate(all_scenarios, start=1):
                t0 = time.perf_counter()
                sid = sc["scenario_id"]
                cust = sc["customer"]
                accs = sc["accounts"]
                txns = sc["transactions"]
                err_msg: str | None = None
                inv_data: dict[str, Any] = {}
                txn_ids: list[str] = []

                try:
                    cr = client.post("/studio/customers", json=cust, headers=headers)
                    if cr.status_code != 200:
                        raise RuntimeError(f"Customer create failed ({cr.status_code}): {cr.text}")
                    for ec in sc.get("extra_customers") or []:
                        ecr = client.post("/studio/customers", json=ec, headers=headers)
                        if ecr.status_code != 200:
                            raise RuntimeError(f"Extra customer create failed ({ecr.status_code}): {ecr.text}")
                    for a in accs:
                        ar = client.post("/studio/accounts", json=a, headers=headers)
                        if ar.status_code != 200:
                            raise RuntimeError(f"Account create failed ({ar.status_code}): {ar.text}")
                    for ow in sc.get("ownerships") or []:
                        or_resp = client.post("/studio/account-ownerships", json=ow, headers=headers)
                        if or_resp.status_code != 200:
                            raise RuntimeError(f"Ownership create failed ({or_resp.status_code}): {or_resp.text}")
                    if txns:
                        br = client.post("/studio/transactions/bulk", json={"transactions": txns}, headers=headers)
                        if br.status_code != 200:
                            raise RuntimeError(f"Bulk txn create failed ({br.status_code}): {br.text}")
                        txn_ids = [t["txn_id"] for t in br.json().get("transactions", [])]
                    sr = client.post(
                        "/studio/scenarios",
                        json={
                            "title": sc["title"],
                            "description": f"Remediated validation {sid}",
                            "mode": "NEW_CUSTOMER",
                            "customer_id": cust["customer_id"],
                            "time_window_label": sc["time_window_label"],
                            "lookback_days": sc["lookback_days"],
                        },
                        headers=headers,
                    )
                    if sr.status_code != 200:
                        raise RuntimeError(f"Scenario save failed ({sr.status_code}): {sr.text}")
                    saved_scenario_id = sr.json()["scenario_id"]

                    ir = client.post(
                        "/studio/investigations",
                        json={
                            "customer_id": cust["customer_id"],
                            "scenario_id": saved_scenario_id,
                            "time_window_label": sc["time_window_label"],
                            "lookback_days": sc["lookback_days"],
                        },
                        headers=headers,
                    )
                    if ir.status_code != 200:
                        raise RuntimeError(f"Investigation failed ({ir.status_code}): {ir.text}")
                    inv_data = ir.json()
                except Exception as exc:
                    err_msg = str(exc)

                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                analysis_run = inv_data.get("latest_analysis_run") or inv_data.get("analysis_run") or {}
                if inv_data.get("case_id"):
                    case_resp = client.get(f"/investigations/{inv_data['case_id']}", headers=headers)
                    if case_resp.status_code == 200:
                        saved_run = case_resp.json().get("latest_analysis_run") or case_resp.json().get("analysis_run") or {}
                        if saved_run:
                            analysis_run = saved_run

                ep = inv_data.get("evidence_pack") or {}
                mds = ep.get("multi_detector_summary") or {}
                det_results = analysis_run.get("detector_results") or mds.get("detector_results") or {}
                findings = analysis_run.get("findings") or ep.get("findings") or []
                flow_matching = analysis_run.get("flow_matching") or ep.get("inferred_fund_flows")
                composite_score = float(analysis_run.get("composite_score") if analysis_run.get("composite_score") is not None else (inv_data.get("risk_score") or 0.0))
                risk_tier = str(analysis_run.get("risk_tier") or inv_data.get("risk_level") or "UNKNOWN")
                policy_action = str(analysis_run.get("policy_action") or inv_data.get("policy_action") or inv_data.get("status") or "UNKNOWN")
                model_versions = analysis_run.get("model_versions") or {}

                # Check suspicious vs review vs benign
                actual_suspicious = policy_action in (
                    "SAR_DRAFT_ELIGIBLE",
                    "ENHANCED_REVIEW_REQUIRED",
                ) or composite_score >= 0.30

                valid_txn_set = set(txn_ids)
                evidence_ok = all(
                    set(f.get("evidence_txns") or []).issubset(valid_txn_set)
                    for f in findings
                    if f.get("evidence_txns")
                )
                fifo_ok = True
                if isinstance(flow_matching, dict):
                    inflow = float(flow_matching.get("total_inflow") or 0.0)
                    matched = float(flow_matching.get("total_matched_amount") or 0.0)
                    if matched > inflow + 0.01:
                        fifo_ok = False

                if err_msg:
                    classification = "DETECTOR_ERROR"
                elif policy_action == "INSUFFICIENT_DATA":
                    classification = "INSUFFICIENT_DATA"
                elif sc["expected_suspicious"] and actual_suspicious:
                    classification = "TRUE_POSITIVE"
                elif sc["expected_suspicious"] and not actual_suspicious:
                    classification = "FALSE_NEGATIVE"
                elif not sc["expected_suspicious"] and actual_suspicious:
                    classification = "FALSE_POSITIVE"
                else:
                    classification = "TRUE_NEGATIVE"

                results.append({
                    "scenario_id": sid,
                    "suite": sc["suite"],
                    "category": sc["category"],
                    "expected_suspicious": sc["expected_suspicious"],
                    "actual_suspicious": actual_suspicious,
                    "classification": classification,
                    "composite_score": composite_score,
                    "risk_tier": risk_tier,
                    "policy_action": policy_action,
                    "rule_score": (det_results.get("rules_engine") or {}).get("normalized_score"),
                    "isolation_forest_score": (det_results.get("isolation_forest") or {}).get("normalized_score"),
                    "isolation_forest_status": (det_results.get("isolation_forest") or {}).get("status"),
                    "graph_score": (det_results.get("graph_detector") or {}).get("normalized_score"),
                    "finding_codes": [f.get("finding_code") for f in findings],
                    "fifo_conserved": fifo_ok,
                    "evidence_valid": evidence_ok,
                    "model_versions": model_versions,
                    "execution_error": err_msg,
                    "duration_ms": elapsed_ms,
                })
                if idx % 25 == 0:
                    print(f"[{idx}/{len(all_scenarios)}] completed...", flush=True)
    finally:
        cleanup_stats = _cleanup_run_tag(run_tag)

    with SessionLocal() as session:
        after_demo_count = session.query(Customer).filter(Customer.is_demo == True).count()  # noqa: E712

    tp = sum(1 for r in results if r["classification"] == "TRUE_POSITIVE")
    fp = sum(1 for r in results if r["classification"] == "FALSE_POSITIVE")
    tn = sum(1 for r in results if r["classification"] == "TRUE_NEGATIVE")
    fn = sum(1 for r in results if r["classification"] == "FALSE_NEGATIVE")
    err_cnt = sum(1 for r in results if r["classification"] == "DETECTOR_ERROR")
    insuff_cnt = sum(1 for r in results if r["classification"] == "INSUFFICIENT_DATA")

    prec = _safe_div(tp, tp + fp)
    rec = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * prec * rec, prec + rec)
    spec = _safe_div(tn, tn + fp)
    fpr = _safe_div(fp, fp + tn)
    acc = _safe_div(tp + tn, tp + fp + tn + fn)

    review_escalations = sum(1 for r in results if not r["expected_suspicious"] and r["policy_action"] in ("ANALYST_REVIEW_REQUIRED", "MANUAL_REVIEW_REQUIRED"))
    telemetry_populated = sum(1 for r in results if r["rule_score"] is not None and r["isolation_forest_score"] is not None and r["graph_score"] is not None and bool(r["model_versions"]))

    summary = {
        "run_tag": run_tag,
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "total_scenarios": len(results),
        "positive_scenarios": sum(1 for r in results if r["expected_suspicious"]),
        "negative_scenarios": sum(1 for r in results if not r["expected_suspicious"]),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "DETECTOR_ERROR": err_cnt, "INSUFFICIENT_DATA": insuff_cnt},
        "metrics": {
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "specificity": spec,
            "false_positive_rate": fpr,
            "accuracy": acc,
            "benign_review_queue_rate": _safe_div(review_escalations, sum(1 for r in results if not r["expected_suspicious"])),
            "fifo_conservation_rate": _safe_div(sum(1 for r in results if r["fifo_conserved"]), len(results)),
            "evidence_attribution_accuracy": _safe_div(sum(1 for r in results if r["evidence_valid"]), len(results)),
            "full_telemetry_population_rate": _safe_div(telemetry_populated, len(results)),
            "demo_isolated": baseline_demo_count == after_demo_count,
        },
        "cleanup": cleanup_stats,
        "false_positives": [r for r in results if r["classification"] == "FALSE_POSITIVE"],
        "false_negatives": [r for r in results if r["classification"] == "FALSE_NEGATIVE"],
        "results": results,
    }
    out_path = ROOT_DIR / "evaluation" / "validation_remediated_200_results.json"
    out_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}, indent=2))
    return summary


if __name__ == "__main__":
    run_remediated_200_validation()
