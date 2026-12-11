from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time
from typing import Any
from uuid import uuid4

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from backend.app import app
from backend.database import Customer, SessionLocal


def _iso(days_ago: float = 0.0, hours_ago: float = 0.0, seconds_ago: float = 0.0) -> str:
    dt = datetime.now(timezone.utc) - timedelta(days=days_ago, hours=hours_ago, seconds=seconds_ago)
    return dt.isoformat()


def _safe_div(n: float, d: float) -> float:
    return round(n / d, 4) if d else 0.0


def _build_positive_scenarios(run_tag: str) -> list[dict[str, Any]]:
    scenarios: list[dict[str, Any]] = []

    def add(
        sid: str,
        title: str,
        category: str,
        typology: str,
        expected_detectors: list[str],
        customer: dict[str, Any],
        accounts: list[dict[str, Any]],
        txns: list[dict[str, Any]],
        ownerships: list[dict[str, Any]] | None = None,
        lookback_days: int = 365,
        time_window_label: str = "ALL",
    ) -> None:
        scenarios.append({
            "scenario_id": sid,
            "suite": "POSITIVE",
            "title": title,
            "category": category,
            "expected_typology": typology,
            "expected_suspicious": True,
            "expected_detectors": expected_detectors,
            "customer": customer,
            "accounts": accounts,
            "ownerships": ownerships or [],
            "transactions": txns,
            "lookback_days": lookback_days,
            "time_window_label": time_window_label,
        })

    def ind_cust(tag: str, occ: str = "Software Engineer", inc: float = 60000.0, kyc: str = "VERIFIED") -> dict[str, Any]:
        return {
            "customer_id": f"CSV_{run_tag}_{tag}",
            "full_name": f"Validation {tag}",
            "customer_type": "INDIVIDUAL",
            "occupation": occ,
            "declared_income": inc,
            "country_of_residence": "IN",
            "nationality": "IN",
            "kyc_verification_status": kyc,
        }

    def biz_cust(tag: str, occ: str = "Business", inc: float = 200000.0, kyc: str = "VERIFIED") -> dict[str, Any]:
        return {
            "customer_id": f"CSV_{run_tag}_{tag}",
            "full_name": f"Validation {tag}",
            "customer_type": "BUSINESS",
            "occupation": occ,
            "declared_income": inc,
            "country_of_residence": "IN",
            "nationality": "IN",
            "kyc_verification_status": kyc,
        }

    def acc(tag: str, cid: str, atype: str = "SAVINGS", bal: float = 150000.0, days_old: int = 400, curr: str = "INR") -> dict[str, Any]:
        return {
            "account_id": f"ACC_{run_tag}_{tag}",
            "customer_id": cid,
            "account_type": atype,
            "currency": curr,
            "country": "IN",
            "current_balance": bal,
            "opened_date": _iso(days_ago=days_old),
        }

    # ── 1-10: GRAPH-BASED PATTERNS ────────────────────────────────────────────
    # 1. FAN_IN (+ variation)
    c = ind_cust("P01")
    a = acc("P01_1", c["customer_id"])
    add(
        "POS_01_FAN_IN", "Fan-In Aggregation (6 Senders -> 1 Account)", "GRAPH", "FAN_IN", ["graph_detector"],
        c, [a],
        [
            {"from_account_id": f"EXT_S{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 85000.0, "currency": "INR", "timestamp": _iso(hours_ago=12 - i), "transaction_type": "TRANSFER", "channel": "IMPS", "status": "SETTLED"}
            for i in range(6)
        ],
    )
    c1b = ind_cust("P01B", occ="Student", inc=20000.0)
    a1b = acc("P01B_1", c1b["customer_id"], bal=25000.0)
    add(
        "POS_01B_FAN_IN_HIGH", "Fan-In High Volume (8 Senders -> Student Account)", "GRAPH", "FAN_IN", ["graph_detector", "rules_engine"],
        c1b, [a1b],
        [
            {"from_account_id": f"EXT_SB{i}_{run_tag}", "to_account_id": a1b["account_id"], "amount": 95000.0, "currency": "INR", "timestamp": _iso(hours_ago=20 - i), "transaction_type": "TRANSFER", "channel": "UPI", "status": "SETTLED"}
            for i in range(8)
        ],
    )

    # 2. FAN_OUT
    c = ind_cust("P02")
    a = acc("P02_1", c["customer_id"], bal=800000.0)
    add(
        "POS_02_FAN_OUT", "Fan-Out Rapid Dispersal (1 Account -> 6 Receivers)", "GRAPH", "FAN_OUT", ["graph_detector"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_R{i}_{run_tag}", "amount": 75000.0, "currency": "INR", "timestamp": _iso(hours_ago=10 - i), "transaction_type": "TRANSFER", "channel": "NEFT", "status": "SETTLED"}
            for i in range(6)
        ],
    )

    # 3. CIRCULAR
    c = ind_cust("P03")
    accs = [acc(f"P03_{i}", c["customer_id"], bal=300000.0) for i in range(3)]
    add(
        "POS_03_CIRCULAR", "Circular Funds Flow (A -> B -> C -> A)", "GRAPH", "CIRCULAR_FUNDS_FLOW", ["graph_detector"],
        c, accs,
        [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 300000.0, "currency": "INR", "timestamp": _iso(hours_ago=8), "status": "SETTLED"},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 295000.0, "currency": "INR", "timestamp": _iso(hours_ago=5), "status": "SETTLED"},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[0]["account_id"], "amount": 290000.0, "currency": "INR", "timestamp": _iso(hours_ago=2), "status": "SETTLED"},
        ],
    )

    # 4. MULTI_HOP_LAYERING
    c = ind_cust("P04")
    accs = [acc(f"P04_{i}", c["customer_id"], bal=400000.0) for i in range(5)]
    add(
        "POS_04_MULTI_HOP", "Multi-Hop Layering (5-Node Chain)", "GRAPH", "MULTI_HOP_LAYERING", ["graph_detector"],
        c, accs,
        [
            {"from_account_id": accs[i]["account_id"], "to_account_id": accs[i + 1]["account_id"], "amount": 400000.0 - i * 5000, "currency": "INR", "timestamp": _iso(hours_ago=12 - i * 2), "status": "SETTLED"}
            for i in range(4)
        ],
    )

    # 5. SCATTER_GATHER
    c = ind_cust("P05")
    accs = [acc(f"P05_{i}", c["customer_id"], bal=500000.0) for i in range(5)]
    add(
        "POS_05_SCATTER_GATHER", "Scatter-Gather Split and Reconsolidation", "GRAPH", "SCATTER_GATHER", ["graph_detector"],
        c, accs,
        [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 180000.0, "currency": "INR", "timestamp": _iso(hours_ago=10), "status": "SETTLED"},
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 180000.0, "currency": "INR", "timestamp": _iso(hours_ago=9), "status": "SETTLED"},
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[3]["account_id"], "amount": 180000.0, "currency": "INR", "timestamp": _iso(hours_ago=8), "status": "SETTLED"},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[4]["account_id"], "amount": 175000.0, "currency": "INR", "timestamp": _iso(hours_ago=4), "status": "SETTLED"},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[4]["account_id"], "amount": 175000.0, "currency": "INR", "timestamp": _iso(hours_ago=3), "status": "SETTLED"},
            {"from_account_id": accs[3]["account_id"], "to_account_id": accs[4]["account_id"], "amount": 175000.0, "currency": "INR", "timestamp": _iso(hours_ago=2), "status": "SETTLED"},
        ],
    )

    # 6. FUNNEL_ACCOUNT
    c = ind_cust("P06")
    a = acc("P06_1", c["customer_id"], bal=50000.0)
    add(
        "POS_06_FUNNEL_ACCOUNT", "Funnel Account (Multiple Sources + Rapid Outflow)", "GRAPH", "COLLECTION_DISTRIBUTION_HUB", ["graph_detector", "rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_F_IN{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 110000.0, "currency": "INR", "timestamp": _iso(hours_ago=12 - i), "status": "SETTLED"}
            for i in range(4)
        ] + [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_F_OUT{i}_{run_tag}", "amount": 105000.0, "currency": "INR", "timestamp": _iso(hours_ago=5 - i), "status": "SETTLED"}
            for i in range(4)
        ],
    )

    # 7. MULE_NETWORK
    c = ind_cust("P07", occ="Student", inc=15000.0)
    accs = [acc(f"P07_{i}", c["customer_id"], bal=10000.0) for i in range(3)]
    add(
        "POS_07_MULE_NETWORK", "Potential Mule Network", "GRAPH", "POTENTIAL_MULE_NETWORK", ["graph_detector", "rules_engine"],
        c, accs,
        [
            {"from_account_id": f"EXT_M_SRC{i}_{run_tag}", "to_account_id": accs[0]["account_id"], "amount": 120000.0, "currency": "INR", "timestamp": _iso(hours_ago=10 - i), "status": "SETTLED"}
            for i in range(3)
        ] + [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 350000.0, "currency": "INR", "timestamp": _iso(hours_ago=5), "status": "SETTLED"},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 345000.0, "currency": "INR", "timestamp": _iso(hours_ago=3), "status": "SETTLED"},
            {"from_account_id": accs[2]["account_id"], "to_account_id": f"EXT_M_EXIT_{run_tag}", "amount": 340000.0, "currency": "INR", "timestamp": _iso(hours_ago=1), "status": "SETTLED"},
        ],
    )

    # 8. SHARED_BENEFICIAL_OWNERSHIP
    c = ind_cust("P08")
    accs = [acc(f"P08_{i}", c["customer_id"], bal=200000.0) for i in range(3)]
    add(
        "POS_08_SHARED_OWNERSHIP", "Shared Beneficial Ownership Across 3 Joint Accounts", "GRAPH", "SHARED_BENEFICIAL_OWNERSHIP", ["graph_detector"],
        c, accs,
        [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 150000.0, "currency": "INR", "timestamp": _iso(hours_ago=6), "status": "SETTLED"},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 145000.0, "currency": "INR", "timestamp": _iso(hours_ago=4), "status": "SETTLED"},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[0]["account_id"], "amount": 140000.0, "currency": "INR", "timestamp": _iso(hours_ago=2), "status": "SETTLED"},
        ],
    )
    co_owner_cid = f"CSV_{run_tag}_P08_CO"
    scenarios[-1]["extra_customers"] = [
        {"customer_id": co_owner_cid, "full_name": "Co-Owner P08", "customer_type": "INDIVIDUAL", "occupation": "Business", "declared_income": 150000.0, "country_of_residence": "IN", "nationality": "IN", "kyc_verification_status": "VERIFIED"}
    ]
    scenarios[-1]["ownerships"] = [
        {"account_id": accs[0]["account_id"], "customer_id": co_owner_cid, "ownership_role": "JOINT_HOLDER", "ownership_percentage": 50.0, "is_joint": True},
        {"account_id": accs[1]["account_id"], "customer_id": co_owner_cid, "ownership_role": "BENEFICIAL_OWNER", "ownership_percentage": 50.0, "is_joint": True},
        {"account_id": accs[2]["account_id"], "customer_id": co_owner_cid, "ownership_role": "JOINT_HOLDER", "ownership_percentage": 50.0, "is_joint": True},
    ]

    # 9. MULTI_ACCOUNT_LAYERING
    c = ind_cust("P09")
    accs = [acc(f"P09_{i}", c["customer_id"], bal=250000.0) for i in range(4)]
    add(
        "POS_09_MULTI_ACC_LAYERING", "Multi-Account Layering Across 4 Owned Accounts", "GRAPH", "MULTI_HOP_LAYERING", ["graph_detector"],
        c, accs,
        [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 250000.0, "currency": "INR", "timestamp": _iso(hours_ago=10), "status": "SETTLED"},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 245000.0, "currency": "INR", "timestamp": _iso(hours_ago=7), "status": "SETTLED"},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[3]["account_id"], "amount": 240000.0, "currency": "INR", "timestamp": _iso(hours_ago=4), "status": "SETTLED"},
            {"from_account_id": accs[3]["account_id"], "to_account_id": f"EXT_P09_END_{run_tag}", "amount": 235000.0, "currency": "INR", "timestamp": _iso(hours_ago=1), "status": "SETTLED"},
        ],
    )

    # 10. RAPID_PASS_THROUGH
    c = ind_cust("P10")
    a = acc("P10_1", c["customer_id"], bal=30000.0)
    add(
        "POS_10_RAPID_PASS_THROUGH", "Rapid Pass-Through (96% Outflow in 2 Hours)", "GRAPH", "RAPID_PASS_THROUGH", ["graph_detector", "rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_PT_IN_{run_tag}", "to_account_id": a["account_id"], "amount": 500000.0, "currency": "INR", "timestamp": _iso(hours_ago=4), "status": "SETTLED"},
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_PT_OUT_{run_tag}", "amount": 480000.0, "currency": "INR", "timestamp": _iso(hours_ago=2), "status": "SETTLED"},
        ],
    )

    # ── 11-20: BEHAVIOURAL PATTERNS ───────────────────────────────────────────
    # 11. Amount surge
    c = ind_cust("P11", inc=50000.0)
    a = acc("P11_1", c["customer_id"], bal=100000.0)
    add(
        "POS_11_AMOUNT_SURGE", "Sudden Transaction Amount Surge vs History", "BEHAVIOURAL", "AML-S01", ["rules_engine", "isolation_forest"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_H_{i}_{run_tag}", "amount": 15000.0, "currency": "INR", "timestamp": _iso(days_ago=120 - i * 30), "status": "SETTLED"}
            for i in range(4)
        ] + [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_SURGE_{run_tag}", "amount": 600000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "SETTLED"}
        ],
    )

    # 12. Frequency surge
    c = ind_cust("P12", inc=60000.0)
    a = acc("P12_1", c["customer_id"], bal=200000.0)
    add(
        "POS_12_FREQ_SURGE", "Sudden Transaction Frequency Surge (25 txns in 3d)", "BEHAVIOURAL", "AML-001", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_FQ_{i}_{run_tag}", "amount": 10000.0, "currency": "INR", "timestamp": _iso(days_ago=i % 3, hours_ago=i), "status": "SETTLED"}
            for i in range(25)
        ],
    )

    # 13. New counterparties surge
    c = ind_cust("P13", inc=60000.0)
    a = acc("P13_1", c["customer_id"], bal=300000.0)
    add(
        "POS_13_NEW_COUNTERPARTIES", "Sharp Increase in New Counterparties", "BEHAVIOURAL", "AML-010", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_OLD_{run_tag}", "amount": 12000.0, "currency": "INR", "timestamp": _iso(days_ago=100), "status": "SETTLED"},
        ] + [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_NEWCP_{i}_{run_tag}", "amount": 80000.0, "currency": "INR", "timestamp": _iso(days_ago=2, hours_ago=i), "status": "SETTLED"}
            for i in range(6)
        ],
    )

    # 14. Dormant account activation
    c = ind_cust("P14", inc=60000.0)
    a = acc("P14_1", c["customer_id"], bal=50000.0)
    add(
        "POS_14_DORMANT_ACTIVE", "Dormant Account Reactivation (120d gap)", "BEHAVIOURAL", "AML-S05", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_D_OLD_{run_tag}", "to_account_id": a["account_id"], "amount": 5000.0, "currency": "INR", "timestamp": _iso(days_ago=125), "status": "SETTLED"},
            {"from_account_id": f"EXT_D_NEW_{run_tag}", "to_account_id": a["account_id"], "amount": 350000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "SETTLED"},
        ],
    )

    # 15. Volume inconsistent with income
    c = ind_cust("P15", occ="Student", inc=25000.0)
    a = acc("P15_1", c["customer_id"], bal=100000.0)
    add(
        "POS_15_INCOME_MISMATCH", "Volume Inconsistent With Declared Income (16x)", "BEHAVIOURAL", "AML-S01", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_INC_{run_tag}", "amount": 400000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "SETTLED"}],
    )

    # 16. Turnover inconsistent with balance
    c = ind_cust("P16", inc=100000.0)
    a = acc("P16_1", c["customer_id"], bal=15000.0)
    add(
        "POS_16_TURNOVER_BALANCE", "Account Turnover 26x Maintained Balance", "BEHAVIOURAL", "AML-A01", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_TB_IN_{run_tag}", "to_account_id": a["account_id"], "amount": 200000.0, "currency": "INR", "timestamp": _iso(days_ago=2), "status": "SETTLED"},
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_TB_OUT_{run_tag}", "amount": 195000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "SETTLED"},
        ],
    )

    # 17. Unusual timing & velocity burst
    c = ind_cust("P17", inc=50000.0)
    a = acc("P17_1", c["customer_id"], bal=200000.0)
    now_midnight = datetime.now(timezone.utc).replace(hour=2, minute=15, second=0, microsecond=0)
    add(
        "POS_17_UNUSUAL_TIMING", "Unusual Off-Hours High-Velocity Burst", "BEHAVIOURAL", "AML-002", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_UT_{i}_{run_tag}", "amount": 45000.0, "currency": "INR", "timestamp": (now_midnight - timedelta(minutes=i * 10)).isoformat(), "status": "SETTLED"}
            for i in range(8)
        ],
    )

    # 18. Repeated large transactions
    c = ind_cust("P18", inc=80000.0)
    a = acc("P18_1", c["customer_id"], bal=500000.0)
    add(
        "POS_18_REPEATED_LARGE", "Repeated Large Transactions (4x ₹3L)", "BEHAVIOURAL", "AML-004", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_RL_{i}_{run_tag}", "amount": 300000.0, "currency": "INR", "timestamp": _iso(days_ago=2, hours_ago=i * 4), "status": "SETTLED"}
            for i in range(4)
        ],
    )

    # 19. Rapid inflow followed by rapid outflow
    c = ind_cust("P19", inc=60000.0)
    a = acc("P19_1", c["customer_id"], bal=40000.0)
    add(
        "POS_19_INFLOW_OUTFLOW", "Rapid ₹8L Inflow Followed by ₹7.6L Outflow", "BEHAVIOURAL", "RAPID_PASS_THROUGH", ["graph_detector", "rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_IO_IN_{run_tag}", "to_account_id": a["account_id"], "amount": 800000.0, "currency": "INR", "timestamp": _iso(hours_ago=6), "status": "SETTLED"},
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_IO_OUT_{run_tag}", "amount": 760000.0, "currency": "INR", "timestamp": _iso(hours_ago=2), "status": "SETTLED"},
        ],
    )

    # 20. Historical baseline deviation
    c = ind_cust("P20", inc=50000.0)
    a = acc("P20_1", c["customer_id"], bal=100000.0)
    add(
        "POS_20_HISTORICAL_DEVIATION", "Historical Behavioural Deviation (4m Baseline -> Surge)", "BEHAVIOURAL", "AML-009", ["rules_engine", "isolation_forest"],
        c, [a],
        [
            {"from_account_id": f"EXT_EMP_{run_tag}", "to_account_id": a["account_id"], "amount": 20000.0, "currency": "INR", "timestamp": _iso(days_ago=35 * m), "status": "SETTLED"}
            for m in range(1, 5)
        ] + [
            {"from_account_id": f"EXT_UNEX_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 180000.0, "currency": "INR", "timestamp": _iso(days_ago=2, hours_ago=i), "status": "SETTLED"}
            for i in range(3)
        ],
    )

    # ── 21-26: CASH & STRUCTURING PATTERNS ────────────────────────────────────
    # 21. Sub-10L structuring
    c = ind_cust("P21", inc=100000.0)
    a = acc("P21_1", c["customer_id"], bal=200000.0)
    add(
        "POS_21_STRUCTURING_SUB10L", "Repeated Deposits Just Below ₹10L (4x ₹8.5L)", "CASH_STRUCTURING", "AML-003", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_S10_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 850000.0, "currency": "INR", "timestamp": _iso(days_ago=i * 2 + 1), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"}
            for i in range(4)
        ],
    )

    # 22. Sub-50K structuring
    c = ind_cust("P22", inc=60000.0)
    a = acc("P22_1", c["customer_id"], bal=100000.0)
    add(
        "POS_22_STRUCTURING_SUB50K", "Sub-50K Cash Structuring (7x ₹48,000)", "CASH_STRUCTURING", "AML-008", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_S50_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 48000.0, "currency": "INR", "timestamp": _iso(days_ago=i + 1), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"}
            for i in range(7)
        ],
    )

    # 23. Connected cash across owned accounts + income breach
    c = ind_cust("P23", inc=80000.0)
    accs = [acc("P23_1", c["customer_id"], bal=100000.0), acc("P23_2", c["customer_id"], bal=100000.0)]
    add(
        "POS_23_CONNECTED_CASH", "Connected Cash Deposits + Inter-Account Consolidation", "CASH_STRUCTURING", "AML-H01", ["rules_engine"],
        c, accs,
        [
            {"from_account_id": f"EXT_CC1_{run_tag}", "to_account_id": accs[0]["account_id"], "amount": 600000.0, "currency": "INR", "timestamp": _iso(days_ago=5), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"},
            {"from_account_id": f"EXT_CC2_{run_tag}", "to_account_id": accs[0]["account_id"], "amount": 550000.0, "currency": "INR", "timestamp": _iso(days_ago=3), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"},
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 1100000.0, "currency": "INR", "timestamp": _iso(days_ago=2), "channel": "TRANSFER", "status": "SETTLED"},
        ],
    )

    # 24. Multiple cash depositors -> 1 account
    c = ind_cust("P24", inc=50000.0)
    a = acc("P24_1", c["customer_id"], bal=50000.0)
    add(
        "POS_24_MULTI_CASH_DEPOSITORS", "5 Unrelated Cash Depositors Funding 1 Account", "CASH_STRUCTURING", "FAN_IN", ["graph_detector", "rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_MC_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 90000.0, "currency": "INR", "timestamp": _iso(hours_ago=10 - i), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"}
            for i in range(5)
        ],
    )

    # 25. Cash deposits followed by electronic transfers
    c = ind_cust("P25", inc=60000.0)
    a = acc("P25_1", c["customer_id"], bal=25000.0)
    add(
        "POS_25_CASH_THEN_WIRE", "Cash Deposits Followed by Rapid Electronic Wire", "CASH_STRUCTURING", "RAPID_PASS_THROUGH", ["graph_detector", "rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_CW_C1_{run_tag}", "to_account_id": a["account_id"], "amount": 250000.0, "currency": "INR", "timestamp": _iso(hours_ago=8), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"},
            {"from_account_id": f"EXT_CW_C2_{run_tag}", "to_account_id": a["account_id"], "amount": 250000.0, "currency": "INR", "timestamp": _iso(hours_ago=6), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"},
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_CW_W_{run_tag}", "amount": 485000.0, "currency": "INR", "timestamp": _iso(hours_ago=3), "channel": "WIRE", "transaction_type": "WIRE", "status": "SETTLED"},
        ],
    )

    # 26. Repeated withdrawals after deposits
    c = ind_cust("P26", inc=50000.0)
    a = acc("P26_1", c["customer_id"], bal=30000.0)
    add(
        "POS_26_REPEATED_WD_AFTER_DEP", "Repeated Withdrawals After Deposits", "CASH_STRUCTURING", "RAPID_PASS_THROUGH", ["graph_detector", "rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_WD_IN{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 150000.0, "currency": "INR", "timestamp": _iso(days_ago=3 - i, hours_ago=8), "status": "SETTLED"}
            for i in range(3)
        ] + [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_WD_OUT{i}_{run_tag}", "amount": 145000.0, "currency": "INR", "timestamp": _iso(days_ago=3 - i, hours_ago=4), "channel": "CASH", "transaction_type": "CASH_WITHDRAWAL", "status": "SETTLED"}
            for i in range(3)
        ],
    )

    # ── 27-33: INTERNATIONAL PATTERNS ─────────────────────────────────────────
    # 27. Unusual cross-border (FATF Call for Action)
    c = ind_cust("P27", occ="Student", inc=25000.0)
    a = acc("P27_1", c["customer_id"], bal=100000.0)
    add(
        "POS_27_FATF_CALL_ACTION", "Student Wire to FATF Call for Action Jurisdiction (IR)", "INTERNATIONAL", "AML-006", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_IR_{run_tag}", "amount": 700000.0, "currency": "INR", "origin_country": "IN", "destination_country": "IR", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1)}],
    )

    # 28. Repeated international transfers
    c = ind_cust("P28", inc=60000.0)
    a = acc("P28_1", c["customer_id"], bal=300000.0)
    add(
        "POS_28_REPEATED_INTL", "Repeated International Transfers (6x ₹1.5L in 2d)", "INTERNATIONAL", "AML-007", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_RI_{i}_{run_tag}", "amount": 150000.0, "currency": "INR", "origin_country": "IN", "destination_country": "US", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1, hours_ago=i * 3)}
            for i in range(6)
        ],
    )

    # 29. Confirmed sanctions exposure
    c = ind_cust("P29", inc=100000.0)
    a = acc("P29_1", c["customer_id"], bal=200000.0)
    add(
        "POS_29_SANCTIONS_CONFIRMED", "Confirmed UAPA Section 51A Sanctions Match", "INTERNATIONAL", "AML-S04", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_SANC_{run_tag}", "amount": 100000.0, "currency": "INR", "origin_country": "IN", "destination_country": "SY", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1), "metadata_json": {"sanctions_match_confirmed": True}}],
    )

    # 30. Unusual offshore connection
    c = ind_cust("P30", occ="Freelance Designer", inc=50000.0)
    a = acc("P30_1", c["customer_id"], bal=100000.0)
    add(
        "POS_30_OFFSHORE_CORRIDOR", "Offshore Corridor Transfer (CAYMAN) + Profile Mismatch", "INTERNATIONAL", "AML-G03", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_KY_{run_tag}", "amount": 600000.0, "currency": "INR", "origin_country": "IN", "destination_country": "CAYMAN", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1)}],
    )

    # 31. Rapid movement through multiple countries
    c = ind_cust("P31", inc=80000.0)
    accs = [acc(f"P31_{i}", c["customer_id"], bal=100000.0) for i in range(3)]
    add(
        "POS_31_CROSS_BORDER_CHAIN", "Rapid Multi-Country Cross-Border Chain", "INTERNATIONAL", "CROSS_BORDER_CHAINS", ["graph_detector", "rules_engine"],
        c, accs,
        [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 400000.0, "currency": "INR", "origin_country": "IN", "destination_country": "AE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(hours_ago=8)},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 390000.0, "currency": "INR", "origin_country": "AE", "destination_country": "KE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(hours_ago=5)},
            {"from_account_id": accs[2]["account_id"], "to_account_id": f"EXT_CB_END_{run_tag}", "amount": 385000.0, "currency": "INR", "origin_country": "KE", "destination_country": "KY", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(hours_ago=2)},
        ],
    )

    # 32. Cross-border inconsistent with profile (Grey List corroborated)
    c = ind_cust("P32", occ="Retired", inc=30000.0)
    a = acc("P32_1", c["customer_id"], bal=100000.0)
    add(
        "POS_32_GREY_LIST_CORROBORATED", "Retired Profile Corroborated Grey List (KE) Wire", "INTERNATIONAL", "AML-G02", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_KE_{run_tag}", "amount": 650000.0, "currency": "INR", "origin_country": "IN", "destination_country": "KE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1)}],
    )

    # 33. Multiple currencies and FX conversion
    c = ind_cust("P33", inc=70000.0)
    a = acc("P33_1", c["customer_id"], bal=200000.0)
    add(
        "POS_33_MULTI_CURRENCY_FX", "Multi-Currency (USD + EUR) FX Normalized Breach", "INTERNATIONAL", "AML-S02", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_USD_{run_tag}", "amount": 7000.0, "currency": "USD", "origin_country": "IN", "destination_country": "US", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=2)},
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_EUR_{run_tag}", "amount": 5000.0, "currency": "EUR", "origin_country": "IN", "destination_country": "DE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1)},
        ],
    )

    # ── 34-38: TRADE-BASED PATTERNS ───────────────────────────────────────────
    # 34. Invoice/payment mismatch
    c = biz_cust("P34", inc=200000.0)
    a = acc("P34_1", c["customer_id"], atype="CURRENT", bal=500000.0)
    add(
        "POS_34_TBML_MISMATCH", "TBML 100% Invoice vs Payment Mismatch", "TRADE", "AML-T01", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_TBML_{run_tag}", "amount": 600000.0, "currency": "INR", "origin_country": "IN", "destination_country": "DE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1), "metadata_json": {"invoice_amount": 300000.0}}],
    )

    # 35. Repeated invoice references (duplicate invoice payments)
    c = biz_cust("P35", inc=100000.0)
    a = acc("P35_1", c["customer_id"], atype="CURRENT", bal=200000.0)
    add(
        "POS_35_REPEATED_INVOICE_REFS", "Repeated Invoice Reference Across Multiple Payments", "TRADE", "AML-009", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_INV_{i}_{run_tag}", "amount": 600000.0, "currency": "INR", "origin_country": "IN", "destination_country": "AE", "channel": "WIRE", "reference_id": f"INV-{run_tag}-999-{i}", "status": "SETTLED", "timestamp": _iso(days_ago=i + 1), "metadata_json": {"invoice_amount": 300000.0, "invoice_ref": f"INV-{run_tag}-999"}}
            for i in range(3)
        ],
    )

    # 36. Overpaid partial invoice
    c = biz_cust("P36", inc=150000.0)
    a = acc("P36_1", c["customer_id"], atype="CURRENT", bal=300000.0)
    add(
        "POS_36_OVERPAID_PARTIAL", "Partial Invoice Overpayment (>105% Invoice)", "TRADE", "AML-T01", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_OP_{run_tag}", "amount": 700000.0, "currency": "INR", "origin_country": "IN", "destination_country": "SG", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1), "metadata_json": {"invoice_amount": 400000.0, "partial_payment": True}}],
    )

    # 37. Unusual trade multi-counterparty + variance
    c = biz_cust("P37", inc=150000.0)
    a = acc("P37_1", c["customer_id"], atype="CURRENT", bal=100000.0)
    add(
        "POS_37_TBML_MULTI_CP", "Unusual Trade Payments Across Counterparties", "TRADE", "AML-T01", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_TM_{i}_{run_tag}", "amount": 550000.0, "currency": "INR", "origin_country": "IN", "destination_country": "KE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=i + 1), "metadata_json": {"invoice_amount": 350000.0}}
            for i in range(3)
        ],
    )

    # 38. Missing supporting KYC + new account + offshore wire
    c = ind_cust("P38", inc=50000.0, kyc="PENDING")
    a = acc("P38_1", c["customer_id"], bal=50000.0, days_old=15)
    add(
        "POS_38_MISSING_DOCS_PLUS_RISK", "Unverified KYC + New Account + Offshore Wire", "TRADE", "AML-A02", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_MD_{run_tag}", "amount": 550000.0, "currency": "INR", "origin_country": "IN", "destination_country": "AE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1)}],
    )

    # ── 39-45: COMBINED PATTERNS ──────────────────────────────────────────────
    # 39. FAN_IN followed by FAN_OUT
    c = ind_cust("P39", inc=60000.0)
    a = acc("P39_1", c["customer_id"], bal=40000.0)
    add(
        "POS_39_FANIN_FANOUT", "Collection-Distribution Hub (Fan-In + Fan-Out)", "COMBINED", "COLLECTION_DISTRIBUTION_HUB", ["graph_detector", "rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_39I_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 100000.0, "currency": "INR", "timestamp": _iso(hours_ago=15 - i), "status": "SETTLED"}
            for i in range(5)
        ] + [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_39O_{i}_{run_tag}", "amount": 96000.0, "currency": "INR", "timestamp": _iso(hours_ago=6 - i), "status": "SETTLED"}
            for i in range(5)
        ],
    )

    # 40. CIRCULAR + rapid pass-through
    c = ind_cust("P40", inc=80000.0)
    accs = [acc(f"P40_{i}", c["customer_id"], bal=20000.0) for i in range(3)]
    add(
        "POS_40_CIRCULAR_PASSTHROUGH", "Circular Flow + Rapid Pass-Through", "COMBINED", "CIRCULAR_FUNDS_FLOW", ["graph_detector", "rules_engine"],
        c, accs,
        [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 400000.0, "currency": "INR", "timestamp": _iso(hours_ago=5), "status": "SETTLED"},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 395000.0, "currency": "INR", "timestamp": _iso(hours_ago=3), "status": "SETTLED"},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[0]["account_id"], "amount": 390000.0, "currency": "INR", "timestamp": _iso(hours_ago=1), "status": "SETTLED"},
        ],
    )

    # 41. Structuring + connected accounts
    c = ind_cust("P41", inc=90000.0)
    accs = [acc("P41_1", c["customer_id"], bal=100000.0), acc("P41_2", c["customer_id"], bal=100000.0)]
    add(
        "POS_41_STRUCTURING_CONNECTED", "Sub-10L Structuring Split Across Connected Accounts", "COMBINED", "AML-003", ["rules_engine"],
        c, accs,
        [
            {"from_account_id": f"EXT_41_{i}_{run_tag}", "to_account_id": accs[i % 2]["account_id"], "amount": 850000.0, "currency": "INR", "timestamp": _iso(days_ago=i + 1), "status": "SETTLED"}
            for i in range(4)
        ],
    )

    # 42. Dormant + new counterparties
    c = ind_cust("P42", inc=60000.0)
    a = acc("P42_1", c["customer_id"], bal=100000.0)
    add(
        "POS_42_DORMANT_NEW_CP", "Dormant Account + Sudden New Counterparties", "COMBINED", "AML-S05", ["rules_engine"],
        c, [a],
        [
            {"from_account_id": f"EXT_42_OLD_{run_tag}", "to_account_id": a["account_id"], "amount": 5000.0, "currency": "INR", "timestamp": _iso(days_ago=120), "status": "SETTLED"},
        ] + [
            {"from_account_id": a["account_id"], "to_account_id": f"EXT_42_N{i}_{run_tag}", "amount": 100000.0, "currency": "INR", "timestamp": _iso(days_ago=1, hours_ago=i), "status": "SETTLED"}
            for i in range(5)
        ],
    )

    # 43. Cross-border + unusual behaviour
    c = ind_cust("P43", inc=50000.0)
    a = acc("P43_1", c["customer_id"], bal=100000.0)
    add(
        "POS_43_CB_BEHAVIOUR", "Cross-Border KP + 10x Income Surge", "COMBINED", "AML-006", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_KP_{run_tag}", "amount": 500000.0, "currency": "INR", "origin_country": "IN", "destination_country": "KP", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1)}],
    )

    # 44. Multiple graph typologies in one network
    c = ind_cust("P44", inc=80000.0)
    accs = [acc(f"P44_{i}", c["customer_id"], bal=100000.0) for i in range(4)]
    add(
        "POS_44_MULTI_GRAPH", "Multi-Typology Network (Fan-In + Layering + Cross-Border)", "COMBINED", "MULTI_HOP_LAYERING", ["graph_detector", "rules_engine"],
        c, accs,
        [
            {"from_account_id": f"EXT_44I_{i}_{run_tag}", "to_account_id": accs[0]["account_id"], "amount": 110000.0, "currency": "INR", "timestamp": _iso(hours_ago=14 - i), "status": "SETTLED"}
            for i in range(4)
        ] + [
            {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 420000.0, "currency": "INR", "origin_country": "IN", "destination_country": "AE", "channel": "WIRE", "timestamp": _iso(hours_ago=8), "status": "SETTLED"},
            {"from_account_id": accs[1]["account_id"], "to_account_id": accs[2]["account_id"], "amount": 415000.0, "currency": "INR", "origin_country": "AE", "destination_country": "KE", "channel": "WIRE", "timestamp": _iso(hours_ago=5), "status": "SETTLED"},
            {"from_account_id": accs[2]["account_id"], "to_account_id": accs[3]["account_id"], "amount": 410000.0, "currency": "INR", "origin_country": "KE", "destination_country": "KY", "channel": "WIRE", "timestamp": _iso(hours_ago=2), "status": "SETTLED"},
        ],
    )

    # 45. Weak signals combining
    c = ind_cust("P45", inc=60000.0, kyc="PENDING")
    a = acc("P45_1", c["customer_id"], bal=20000.0, days_old=20)
    add(
        "POS_45_WEAK_SIGNALS", "Combined Weak Signals (Offshore + Turnover + Unverified KYC)", "COMBINED", "AML-A01", ["rules_engine"],
        c, [a],
        [{"from_account_id": a["account_id"], "to_account_id": f"EXT_45_{run_tag}", "amount": 250000.0, "currency": "INR", "origin_country": "IN", "destination_country": "AE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=1)}],
    )

    return scenarios


def _build_negative_scenarios(run_tag: str) -> list[dict[str, Any]]:
    scenarios: list[dict[str, Any]] = []

    def add(
        sid: str,
        title: str,
        customer: dict[str, Any],
        accounts: list[dict[str, Any]],
        txns: list[dict[str, Any]],
        ownerships: list[dict[str, Any]] | None = None,
    ) -> None:
        scenarios.append({
            "scenario_id": sid,
            "suite": "NEGATIVE",
            "title": title,
            "category": "LEGITIMATE",
            "expected_typology": "NONE",
            "expected_suspicious": False,
            "expected_detectors": [],
            "customer": customer,
            "accounts": accounts,
            "ownerships": ownerships or [],
            "transactions": txns,
            "lookback_days": 365,
            "time_window_label": "ALL",
        })

    def ind(tag: str, occ: str = "Salaried employee", inc: float = 120000.0) -> dict[str, Any]:
        return {"customer_id": f"CSV_{run_tag}_{tag}", "full_name": f"Legit {tag}", "customer_type": "INDIVIDUAL", "occupation": occ, "declared_income": inc, "country_of_residence": "IN", "nationality": "IN", "kyc_verification_status": "VERIFIED"}

    def biz(tag: str, occ: str = "Business", inc: float = 500000.0) -> dict[str, Any]:
        return {"customer_id": f"CSV_{run_tag}_{tag}", "full_name": f"Legit Biz {tag}", "customer_type": "BUSINESS", "occupation": occ, "declared_income": inc, "country_of_residence": "IN", "nationality": "IN", "kyc_verification_status": "VERIFIED"}

    def acc(tag: str, cid: str, atype: str = "SAVINGS", bal: float = 400000.0, days_old: int = 800) -> dict[str, Any]:
        return {"account_id": f"ACC_{run_tag}_{tag}", "customer_id": cid, "account_type": atype, "currency": "INR", "country": "IN", "current_balance": bal, "opened_date": _iso(days_ago=days_old)}

    # 1. Salary payments
    c = ind("N01"); a = acc("N01", c["customer_id"])
    add("NEG_01_SALARY", "Monthly Salary Credits (4 Months)", c, [a], [
        {"from_account_id": f"EXT_EMP_{run_tag}", "to_account_id": a["account_id"], "amount": 115000.0, "currency": "INR", "timestamp": _iso(days_ago=30 * m + 1), "purpose": "Monthly Salary", "status": "SETTLED"}
        for m in range(4)
    ])

    # 2. Payroll distribution (Paired vs FAN_OUT)
    c = biz("N02", inc=1000000.0); a = acc("N02", c["customer_id"], "CURRENT", bal=5000000.0)
    add("NEG_02_PAYROLL", "Corporate Payroll Distribution (8 Employees)", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_STAFF_{i}_{run_tag}", "amount": 60000.0, "currency": "INR", "timestamp": _iso(days_ago=1, hours_ago=i), "purpose": "Monthly Payroll", "status": "SETTLED"}
        for i in range(8)
    ])

    # 3. Marketplace receiving customer payments (Paired vs FAN_IN)
    c = biz("N03", occ="Marketplace", inc=1000000.0); a = acc("N03", c["customer_id"], "CURRENT", bal=6000000.0)
    add("NEG_03_MARKETPLACE_IN", "Marketplace Receiving Customer Orders (10 Buyers)", c, [a], [
        {"from_account_id": f"EXT_BUYER_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 15000.0, "currency": "INR", "timestamp": _iso(days_ago=i % 5 + 1), "purpose": "Order Payment", "status": "SETTLED"}
        for i in range(10)
    ])

    # 4. Marketplace paying multiple sellers
    c = biz("N04", occ="Marketplace", inc=1000000.0); a = acc("N04", c["customer_id"], "CURRENT", bal=6000000.0)
    add("NEG_04_MARKETPLACE_OUT", "Marketplace Settling Verified Sellers (8 Sellers)", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_SELLER_{i}_{run_tag}", "amount": 45000.0, "currency": "INR", "timestamp": _iso(days_ago=i % 4 + 1), "purpose": "Merchant Settlement", "status": "SETTLED"}
        for i in range(8)
    ])

    # 5. Payment gateway settlements
    c = biz("N05", occ="Payment Gateway", inc=1500000.0); a = acc("N05", c["customer_id"], "CURRENT", bal=8000000.0)
    add("NEG_05_PG_SETTLEMENT", "Payment Gateway Batch Settlements", c, [a], [
        {"from_account_id": f"EXT_PG_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 80000.0, "currency": "INR", "timestamp": _iso(days_ago=i + 1), "purpose": "PG Settlement", "status": "SETTLED"}
        for i in range(4)
    ])

    # 6. Family transfers
    c = ind("N06", inc=120000.0); a = acc("N06", c["customer_id"])
    add("NEG_06_FAMILY", "Routine Family Remittance", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_FAM_{run_tag}", "amount": 25000.0, "currency": "INR", "timestamp": _iso(days_ago=10), "purpose": "Family Support", "status": "SETTLED"}
    ])

    # 7. Transfers between same-customer accounts (Paired vs CIRCULAR)
    c = biz("N07", inc=500000.0)
    accs = [acc("N07_1", c["customer_id"], "CURRENT", 1000000.0), acc("N07_2", c["customer_id"], "CURRENT", 1000000.0)]
    add("NEG_07_SELF_INTERNAL", "Internal Transfers Between Own Business Accounts", c, accs, [
        {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 150000.0, "currency": "INR", "timestamp": _iso(days_ago=5), "purpose": "Internal Treasury Sweep", "status": "SETTLED"}
    ])

    # 8. Legitimate international tuition
    c = ind("N08", inc=250000.0); a = acc("N08", c["customer_id"], bal=1000000.0)
    add("NEG_08_INTL_TUITION", "Legitimate Overseas University Tuition", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_UNI_{run_tag}", "amount": 350000.0, "currency": "INR", "origin_country": "IN", "destination_country": "US", "channel": "WIRE", "purpose": "University Tuition", "status": "SETTLED", "timestamp": _iso(days_ago=5)}
    ])

    # 9. Legitimate international business payment
    c = biz("N09", inc=500000.0); a = acc("N09", c["customer_id"], "CURRENT", bal=2000000.0)
    add("NEG_09_INTL_BIZ", "Legitimate International Business Vendor Payment", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_US_BIZ_{run_tag}", "amount": 400000.0, "currency": "INR", "origin_country": "IN", "destination_country": "US", "channel": "WIRE", "purpose": "SaaS License", "status": "SETTLED", "timestamp": _iso(days_ago=5)}
    ])

    # 10. Property sale deposit (documented)
    c = ind("N10", inc=150000.0); a = acc("N10", c["customer_id"], bal=500000.0)
    add("NEG_10_PROPERTY_SALE", "Documented Property Sale Proceeds", c, [a], [
        {"from_account_id": f"EXT_BUYER_PROP_{run_tag}", "to_account_id": a["account_id"], "amount": 450000.0, "currency": "INR", "timestamp": _iso(days_ago=4), "purpose": "Registered Property Sale", "status": "SETTLED", "metadata_json": {"documented_explanation": "Sale Deed #4421", "legitimate_purpose_verified": True}}
    ])

    # 11. Loan disbursement & repayment
    c = ind("N11", inc=100000.0); a = acc("N11", c["customer_id"], bal=300000.0)
    add("NEG_11_LOAN", "Loan Disbursement & Monthly EMI Repayment", c, [a], [
        {"from_account_id": f"EXT_BANK_LOAN_{run_tag}", "to_account_id": a["account_id"], "amount": 200000.0, "currency": "INR", "timestamp": _iso(days_ago=35), "purpose": "Personal Loan Disbursal", "status": "SETTLED"},
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_BANK_LOAN_{run_tag}", "amount": 18000.0, "currency": "INR", "timestamp": _iso(days_ago=5), "purpose": "Loan EMI", "status": "SETTLED"},
    ])

    # 12. Insurance payout
    c = ind("N12", inc=100000.0); a = acc("N12", c["customer_id"], bal=300000.0)
    add("NEG_12_INSURANCE", "Documented Insurance Maturity Payout", c, [a], [
        {"from_account_id": f"EXT_LIC_{run_tag}", "to_account_id": a["account_id"], "amount": 180000.0, "currency": "INR", "timestamp": _iso(days_ago=5), "purpose": "Insurance Claim Settlement", "status": "SETTLED"}
    ])

    # 13. Pension deposits
    c = ind("N13", occ="Retired", inc=60000.0); a = acc("N13", c["customer_id"], bal=300000.0)
    add("NEG_13_PENSION", "Regular Monthly Pension Credits", c, [a], [
        {"from_account_id": f"EXT_PENSION_{run_tag}", "to_account_id": a["account_id"], "amount": 45000.0, "currency": "INR", "timestamp": _iso(days_ago=30 * m + 2), "purpose": "Pension", "status": "SETTLED"}
        for m in range(3)
    ])

    # 14. FD maturity (after dormancy, documented)
    c = ind("N14", inc=100000.0); a = acc("N14", c["customer_id"], bal=400000.0)
    add("NEG_14_FD_MATURITY", "FD Maturity Proceeds After Dormancy (Documented)", c, [a], [
        {"from_account_id": f"EXT_N14_OLD_{run_tag}", "to_account_id": a["account_id"], "amount": 10000.0, "currency": "INR", "timestamp": _iso(days_ago=140), "status": "SETTLED"},
        {"from_account_id": f"EXT_N14_FD_{run_tag}", "to_account_id": a["account_id"], "amount": 250000.0, "currency": "INR", "timestamp": _iso(days_ago=2), "purpose": "FD Maturity", "status": "SETTLED", "metadata_json": {"documented_explanation": "FD Maturity Receipt", "legitimate_purpose_verified": True}},
    ])

    # 15. Seasonal business surge
    c = biz("N15", inc=400000.0); a = acc("N15", c["customer_id"], "CURRENT", bal=2000000.0)
    add("NEG_15_SEASONAL_BIZ", "Seasonal Retail Business Surge (22 Normal Txns)", c, [a], [
        {"from_account_id": f"EXT_RET_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 35000.0, "currency": "INR", "timestamp": _iso(days_ago=i % 10 + 1), "purpose": "Seasonal Sales", "status": "SETTLED"}
        for i in range(22)
    ])

    # 16. Retail business receiving many small payments
    c = biz("N16", occ="Retail business owner", inc=300000.0); a = acc("N16", c["customer_id"], "CURRENT", bal=1000000.0)
    add("NEG_16_RETAIL_SMALL", "Retail Shop Receiving 24 Small UPI Payments", c, [a], [
        {"from_account_id": f"EXT_UPI_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 2500.0, "currency": "INR", "timestamp": _iso(days_ago=i % 12 + 1), "channel": "UPI", "status": "SETTLED"}
        for i in range(24)
    ])

    # 17. Legitimate cash deposits (within income & profile)
    c = biz("N17", occ="Retail business owner", inc=300000.0); a = acc("N17", c["customer_id"], "CURRENT", bal=800000.0)
    add("NEG_17_LEGIT_CASH", "Legitimate Daily Retail Cash Deposits (2x ₹40K)", c, [a], [
        {"from_account_id": f"EXT_SHOP_{i}_{run_tag}", "to_account_id": a["account_id"], "amount": 40000.0, "currency": "INR", "timestamp": _iso(days_ago=i * 3 + 1), "channel": "CASH", "transaction_type": "CASH_DEPOSIT", "status": "SETTLED"}
        for i in range(2)
    ])

    # 18. Normal recurring vendor payments
    c = biz("N18", inc=400000.0); a = acc("N18", c["customer_id"], "CURRENT", bal=1500000.0)
    add("NEG_18_RECURRING_VENDOR", "Normal Monthly Vendor Payments", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_VEND_{i}_{run_tag}", "amount": 85000.0, "currency": "INR", "timestamp": _iso(days_ago=10 + i * 5), "purpose": "Supplier Invoice", "status": "SETTLED"}
        for i in range(3)
    ])

    # 19. Joint account activity (2 accounts, ordinary transfers)
    c = ind("N19", inc=150000.0)
    co_n19 = f"CSV_{run_tag}_N19_CO"
    accs = [acc("N19_1", c["customer_id"], bal=300000.0), acc("N19_2", c["customer_id"], bal=300000.0)]
    add("NEG_19_JOINT_ACC", "Normal Joint Family Account Expenses", c, accs, [
        {"from_account_id": accs[0]["account_id"], "to_account_id": f"EXT_GROC_{run_tag}", "amount": 12000.0, "currency": "INR", "timestamp": _iso(days_ago=3), "status": "SETTLED"}
    ], ownerships=[
        {"account_id": accs[0]["account_id"], "customer_id": co_n19, "ownership_role": "JOINT_HOLDER", "ownership_percentage": 50.0, "is_joint": True},
        {"account_id": accs[1]["account_id"], "customer_id": co_n19, "ownership_role": "JOINT_HOLDER", "ownership_percentage": 50.0, "is_joint": True},
    ])
    scenarios[-1]["extra_customers"] = [
        {"customer_id": co_n19, "full_name": "Co-Owner N19", "customer_type": "INDIVIDUAL", "occupation": "Salaried employee", "declared_income": 120000.0, "country_of_residence": "IN", "nationality": "IN", "kyc_verification_status": "VERIFIED"}
    ]

    # 20. Legitimate corporate treasury activity
    c = biz("N20", occ="Corporate", inc=2000000.0)
    accs = [acc("N20_1", c["customer_id"], "CURRENT", 10000000.0), acc("N20_2", c["customer_id"], "CURRENT", 10000000.0)]
    add("NEG_20_CORP_TREASURY", "Legitimate Corporate Treasury Funding", c, accs, [
        {"from_account_id": accs[0]["account_id"], "to_account_id": accs[1]["account_id"], "amount": 800000.0, "currency": "INR", "timestamp": _iso(days_ago=6), "purpose": "Working Capital", "status": "SETTLED"}
    ])

    # 21. Normal customer refunds
    c = biz("N21", inc=300000.0); a = acc("N21", c["customer_id"], "CURRENT", bal=1000000.0)
    add("NEG_21_REFUNDS", "Normal Customer Refund Processing", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_CUST_{i}_{run_tag}", "amount": 4500.0, "currency": "INR", "timestamp": _iso(days_ago=i + 1), "transaction_type": "REFUND", "status": "SETTLED"}
        for i in range(4)
    ])

    # 22. Reversed transactions (excluded from settled volume)
    c = ind("N22", inc=100000.0); a = acc("N22", c["customer_id"], bal=300000.0)
    add("NEG_22_REVERSED", "Reversed Large Transfer (Excluded From Settled Totals)", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_OK_{run_tag}", "amount": 15000.0, "currency": "INR", "timestamp": _iso(days_ago=2), "status": "SETTLED"},
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_REV_{run_tag}", "amount": 1200000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "transaction_type": "REVERSAL", "status": "REVERSED"},
    ])

    # 23. Failed transactions
    c = ind("N23", inc=100000.0); a = acc("N23", c["customer_id"], bal=300000.0)
    add("NEG_23_FAILED", "Failed High-Value Attempt (Excluded From Settled Totals)", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_OK2_{run_tag}", "amount": 12000.0, "currency": "INR", "timestamp": _iso(days_ago=2), "status": "SETTLED"},
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_FL_{run_tag}", "amount": 1500000.0, "currency": "INR", "timestamp": _iso(days_ago=1), "status": "FAILED"},
    ])

    # 24. Legitimate partial invoice payment
    c = biz("N24", inc=400000.0); a = acc("N24", c["customer_id"], "CURRENT", bal=1500000.0)
    add("NEG_24_PARTIAL_INVOICE", "Documented Partial Milestone Invoice Payment", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_SUP_{run_tag}", "amount": 200000.0, "currency": "INR", "origin_country": "IN", "destination_country": "DE", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=3), "metadata_json": {"invoice_amount": 500000.0, "partial_payment": True, "payment_terms": "40% advance"}}
    ])

    # 25. Regular international supplier payments
    c = biz("N25", inc=500000.0); a = acc("N25", c["customer_id"], "CURRENT", bal=2000000.0)
    add("NEG_25_INTL_SUPPLIER", "Regular Monthly International Supplier Payments", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_SG_SUP_{run_tag}", "amount": 180000.0, "currency": "INR", "origin_country": "IN", "destination_country": "SG", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=30 * m + 2)}
        for m in range(3)
    ])

    # 26. Legitimate ₹20,000 transfer to USA
    c = ind("N26", occ="Software Engineer", inc=120000.0); a = acc("N26", c["customer_id"], bal=300000.0)
    add("NEG_26_20K_US", "Legitimate INR 20,000 Transfer to USA", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_US_20K_{run_tag}", "amount": 20000.0, "currency": "INR", "origin_country": "IN", "destination_country": "US", "channel": "WIRE", "status": "SETTLED", "timestamp": _iso(days_ago=2)}
    ])

    # 27. Large transaction with documented legitimate source of funds (for established high-income business)
    c = biz("N27", occ="Corporate", inc=1000000.0); a = acc("N27", c["customer_id"], "CURRENT", bal=5000000.0)
    add("NEG_27_DOC_SOF", "Large Transaction Consistent With Corporate Profile", c, [a], [
        {"from_account_id": f"EXT_CORP_CL_{run_tag}", "to_account_id": a["account_id"], "amount": 900000.0, "currency": "INR", "purpose": "Contract Milestone", "status": "SETTLED", "timestamp": _iso(days_ago=5), "metadata_json": {"documented_explanation": "Master Services Agreement", "legitimate_purpose_verified": True}}
    ])

    # 28. Multiple transactions with established counterparties
    c = ind("N28", inc=150000.0); a = acc("N28", c["customer_id"], bal=400000.0)
    add("NEG_28_ESTABLISHED_CP", "Multiple Routine Transactions With Established Counterparties", c, [a], [
        {"from_account_id": a["account_id"], "to_account_id": f"EXT_EST_{i % 2}_{run_tag}", "amount": 18000.0, "currency": "INR", "status": "SETTLED", "timestamp": _iso(days_ago=i * 15 + 2)}
        for i in range(6)
    ])

    return scenarios


def run_validation() -> dict[str, Any]:
    run_tag = uuid4().hex[:6].upper()
    pos_scenarios = _build_positive_scenarios(run_tag)
    neg_scenarios = _build_negative_scenarios(run_tag)
    all_scenarios = pos_scenarios + neg_scenarios

    results: list[dict[str, Any]] = []
    edge_results: list[dict[str, Any]] = []

    with TestClient(app) as client:
        # 1. Record baseline demo/non-custom count for isolation verification
        with SessionLocal() as session:
            baseline_demo_count = session.query(Customer).filter(Customer.is_demo == True).count()  # noqa: E712

        tok_resp = client.post("/login", json={"username": "analyst", "password": "password123"})
        assert tok_resp.status_code == 200, f"Login failed: {tok_resp.text}"
        headers = {"Authorization": f"Bearer {tok_resp.json()['access_token']}"}

        # ── Execute Positive & Negative Scenarios via Custom Studio APIs ──────
        for sc in all_scenarios:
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
                        "description": f"Automated validation {sid}",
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

            ep = inv_data.get("evidence_pack") or {}
            mds = ep.get("multi_detector_summary") or {}
            analysis_run = inv_data.get("latest_analysis_run") or inv_data.get("analysis_run") or {}
            det_results = analysis_run.get("detector_results") or mds.get("detector_results") or inv_data.get("detector_results") or {}
            # Always verify against GET /investigations/{case_id}["latest_analysis_run"] when case_id exists
            if inv_data.get("case_id"):
                case_resp = client.get(f"/investigations/{inv_data['case_id']}", headers=headers)
                if case_resp.status_code == 200:
                    case_json = case_resp.json()
                    saved_run = case_json.get("latest_analysis_run") or case_json.get("analysis_run") or {}
                    if saved_run:
                        analysis_run = saved_run
                        det_results = saved_run.get("detector_results") or det_results
            findings = analysis_run.get("findings") or ep.get("findings") or inv_data.get("findings") or []
            flow_matching = analysis_run.get("flow_matching") or ep.get("inferred_fund_flows") or inv_data.get("flow_matching")
            composite_score = float(analysis_run.get("composite_score") if analysis_run.get("composite_score") is not None else (mds.get("composite_score") or inv_data.get("risk_score") or 0.0))
            risk_tier = str(analysis_run.get("risk_tier") or mds.get("risk_tier") or inv_data.get("risk_level") or "UNKNOWN")
            policy_action = str(analysis_run.get("policy_action") or mds.get("policy_action") or inv_data.get("policy_action") or inv_data.get("status") or "UNKNOWN")
            model_versions = analysis_run.get("model_versions") or mds.get("model_versions")
            rules_version = analysis_run.get("rules_version") or mds.get("rules_version")

            detector_telemetry: dict[str, Any] = {}
            for dname in ("rules_engine", "isolation_forest", "graph_detector"):
                d_obj = det_results.get(dname)
                if isinstance(d_obj, dict):
                    detector_telemetry[dname] = {
                        "status": d_obj.get("status"),
                        "raw_score": d_obj.get("raw_score"),
                        "normalized_score": d_obj.get("normalized_score"),
                        "weight": d_obj.get("weight"),
                        "score_contribution": d_obj.get("score_contribution"),
                        "detector_version": d_obj.get("detector_version"),
                        "caveats": d_obj.get("caveats") or [],
                        "error_message": d_obj.get("error_message"),
                        "finding_codes": [f.get("finding_code") for f in (d_obj.get("findings") or [])],
                    }
                else:
                    detector_telemetry[dname] = None

            # Suspicious decision: SAR_DRAFT_ELIGIBLE, ENHANCED_REVIEW_REQUIRED, or composite_score >= 0.30 (MEDIUM+)
            actual_suspicious = policy_action in (
                "SAR_DRAFT_ELIGIBLE",
                "ENHANCED_REVIEW_REQUIRED",
            ) or composite_score >= 0.30

            # Check evidence validity: every finding's evidence_txns must be real txn IDs in this scenario (when populated)
            valid_txn_set = set(txn_ids)
            evidence_ok = all(
                set(f.get("evidence_txns") or []).issubset(valid_txn_set)
                for f in findings
                if f.get("evidence_txns")
            )

            # FIFO conservation check if flow_matching is present
            fifo_ok = True
            if isinstance(flow_matching, dict):
                inflow = float(flow_matching.get("total_inflow") or 0.0)
                matched = float(
                    flow_matching.get("total_matched_amount")
                    if flow_matching.get("total_matched_amount") is not None
                    else (flow_matching.get("matched_pass_through_amount") or 0.0)
                )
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
                "title": sc["title"],
                "customer_id": cust["customer_id"],
                "account_ids": [a["account_id"] for a in accs],
                "transaction_ids": txn_ids,
                "expected_suspicious": sc["expected_suspicious"],
                "expected_typology": sc["expected_typology"],
                "expected_detectors": sc["expected_detectors"],
                "actual_suspicious": actual_suspicious,
                "classification": classification,
                "composite_score": composite_score,
                "risk_tier": risk_tier,
                "policy_action": policy_action,
                "rule_score": (det_results.get("rules_engine") or {}).get("normalized_score"),
                "rule_findings": [f["finding_code"] for f in findings if f.get("detector_id") == "rules_engine"],
                "isolation_forest_score": (det_results.get("isolation_forest") or {}).get("normalized_score"),
                "isolation_forest_status": (det_results.get("isolation_forest") or {}).get("status"),
                "graph_score": (det_results.get("graph_detector") or {}).get("normalized_score"),
                "graph_findings": [f["finding_code"] for f in findings if f.get("detector_id") == "graph_detector"],
                "autoencoder_status": "NOT_IMPLEMENTED",
                "fifo_result": flow_matching,
                "fifo_conserved": fifo_ok,
                "evidence_valid": evidence_ok,
                "finding_evidence_refs": {f["finding_code"]: f.get("evidence_txns", []) for f in findings},
                "detector_telemetry": detector_telemetry,
                "rules_version": rules_version,
                "model_versions": model_versions,
                "execution_error": err_msg,
                "execution_duration_ms": elapsed_ms,
            })

        # ── Execute Edge-Case Scenarios (API, Boundary, Missing Data, Graph/FIFO) ──
        def run_edge(eid: str, desc: str, fn) -> None:
            t0 = time.perf_counter()
            try:
                outcome = fn()
                edge_results.append({
                    "scenario_id": eid,
                    "suite": "EDGE_CASE",
                    "description": desc,
                    "status": outcome.get("status", "PASS"),
                    "details": outcome,
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                })
            except Exception as exc:
                edge_results.append({
                    "scenario_id": eid,
                    "suite": "EDGE_CASE",
                    "description": desc,
                    "status": "ERROR",
                    "error": str(exc),
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                })

        # Create a shared edge-case customer/account for API boundary checks
        ecid = f"CSV_{run_tag}_EDGE_CUST"
        eaid = f"ACC_{run_tag}_EDGE_ACC"
        client.post("/studio/customers", json={"customer_id": ecid, "full_name": "Edge Test", "customer_type": "INDIVIDUAL", "occupation": "Engineer", "declared_income": 100000.0, "kyc_verification_status": "VERIFIED"}, headers=headers)
        client.post("/studio/accounts", json={"account_id": eaid, "customer_id": ecid, "account_type": "SAVINGS", "currency": "INR", "country": "IN", "current_balance": 100000.0}, headers=headers)

        run_edge("EDGE_API_UNAUTHORIZED", "Unauthenticated POST /studio/customers returns 401", lambda: {"status": "PASS" if client.post("/studio/customers", json={"full_name": "X"}).status_code == 401 else "FAIL"})
        run_edge("EDGE_AMT_ZERO", "Zero amount rejected (422)", lambda: {"status": "PASS" if client.post("/studio/transactions", json={"from_account_id": eaid, "to_account_id": "EXT_Z", "amount": 0.0, "currency": "INR"}, headers=headers).status_code == 422 else "FAIL"})
        run_edge("EDGE_AMT_NEG", "Negative amount rejected (422)", lambda: {"status": "PASS" if client.post("/studio/transactions", json={"from_account_id": eaid, "to_account_id": "EXT_N", "amount": -500.0, "currency": "INR"}, headers=headers).status_code == 422 else "FAIL"})
        run_edge("EDGE_TS_INVALID", "Invalid timestamp rejected (422)", lambda: {"status": "PASS" if client.post("/studio/transactions", json={"from_account_id": eaid, "to_account_id": "EXT_T", "amount": 1000.0, "currency": "INR", "timestamp": "not-a-timestamp"}, headers=headers).status_code == 422 else "FAIL"})
        run_edge("EDGE_CURR_UNSUPPORTED", "Unsupported currency ZZZ rejected (422)", lambda: {"status": "PASS" if client.post("/studio/transactions", json={"from_account_id": eaid, "to_account_id": "EXT_C", "amount": 1000.0, "currency": "ZZZ"}, headers=headers).status_code == 422 else "FAIL"})
        run_edge("EDGE_API_DUP_CUSTOMER", "Duplicate customer_id rejected (409)", lambda: {"status": "PASS" if client.post("/studio/customers", json={"customer_id": ecid, "full_name": "Dup", "customer_type": "INDIVIDUAL", "occupation": "Engineer", "declared_income": 50000.0}, headers=headers).status_code == 409 else "FAIL"})
        run_edge("EDGE_API_DUP_ACCOUNT", "Duplicate account_id rejected (409)", lambda: {"status": "PASS" if client.post("/studio/accounts", json={"account_id": eaid, "customer_id": ecid}, headers=headers).status_code == 409 else "FAIL"})
        run_edge("EDGE_API_INVALID_CUST_INV", "Non-existent customer investigation returns 404", lambda: {"status": "PASS" if client.post("/studio/investigations", json={"customer_id": "DOES_NOT_EXIST_999"}, headers=headers).status_code == 404 else "FAIL"})

        # Missing history / cold-start customer -> INSUFFICIENT_DATA
        mcid = f"CSV_{run_tag}_NOHIST"
        client.post("/studio/customers", json={"customer_id": mcid, "full_name": "No History", "customer_type": "INDIVIDUAL", "occupation": "Unknown", "declared_income": 0.0, "kyc_verification_status": "MISSING"}, headers=headers)
        client.post("/studio/accounts", json={"account_id": f"ACC_{run_tag}_NOHIST", "customer_id": mcid, "account_type": "SAVINGS", "currency": "INR", "country": "IN", "current_balance": 0.0}, headers=headers)
        inv_nh = client.post("/studio/investigations", json={"customer_id": mcid, "lookback_days": 365}, headers=headers)
        nh_json = inv_nh.json()
        nh_action = (
            (nh_json.get("evidence_pack") or {}).get("multi_detector_summary", {}).get("policy_action")
            or nh_json.get("policy_action")
            or nh_json.get("status")
        )
        run_edge("EDGE_NO_HISTORY_INSUFFICIENT", "0 transactions + missing KYC -> INSUFFICIENT_DATA (never LOW risk)", lambda: {"status": "PASS" if nh_action == "INSUFFICIENT_DATA" else "FAIL", "policy_action": nh_action})

        # Invalid chronological cycle -> NOT detected as circular laundering
        ccid = f"CSV_{run_tag}_BADCHRONO"
        c_accs = [f"ACC_{run_tag}_BC_{i}" for i in range(3)]
        client.post("/studio/customers", json={"customer_id": ccid, "full_name": "Bad Chrono", "customer_type": "INDIVIDUAL", "occupation": "Engineer", "declared_income": 150000.0, "kyc_verification_status": "VERIFIED"}, headers=headers)
        for aid in c_accs:
            client.post("/studio/accounts", json={"account_id": aid, "customer_id": ccid, "account_type": "SAVINGS", "currency": "INR", "country": "IN", "current_balance": 300000.0}, headers=headers)
        # Backwards timestamps: A->B at t-1h, B->C at t-5h, C->A at t-9h
        client.post("/studio/transactions/bulk", json={"transactions": [
            {"from_account_id": c_accs[0], "to_account_id": c_accs[1], "amount": 200000.0, "currency": "INR", "timestamp": _iso(hours_ago=1), "status": "SETTLED"},
            {"from_account_id": c_accs[1], "to_account_id": c_accs[2], "amount": 200000.0, "currency": "INR", "timestamp": _iso(hours_ago=5), "status": "SETTLED"},
            {"from_account_id": c_accs[2], "to_account_id": c_accs[0], "amount": 200000.0, "currency": "INR", "timestamp": _iso(hours_ago=9), "status": "SETTLED"},
        ]}, headers=headers)
        inv_bc = client.post("/studio/investigations", json={"customer_id": ccid, "lookback_days": 30}, headers=headers)
        bc_codes = {f["finding_code"] for f in (inv_bc.json().get("analysis_run") or {}).get("findings", [])}
        run_edge("EDGE_INVALID_CHRONO_CYCLE", "Backwards-timestamp cycle does not trigger CIRCULAR_FUNDS_FLOW", lambda: {"status": "PASS" if "CIRCULAR_FUNDS_FLOW" not in bc_codes else "FAIL", "finding_codes": sorted(bc_codes)})

        # Verify demo isolation
        with SessionLocal() as session:
            after_demo_count = session.query(Customer).filter(Customer.is_demo == True).count()  # noqa: E712
        run_edge("EDGE_DEMO_ISOLATION", "Demo dataset count unchanged after Custom Studio validation", lambda: {"status": "PASS" if baseline_demo_count == after_demo_count else "FAIL", "baseline": baseline_demo_count, "after": after_demo_count})

    # ── Compute Metrics ───────────────────────────────────────────────────────
    tp = sum(1 for r in results if r["classification"] == "TRUE_POSITIVE")
    fp = sum(1 for r in results if r["classification"] == "FALSE_POSITIVE")
    tn = sum(1 for r in results if r["classification"] == "TRUE_NEGATIVE")
    fn = sum(1 for r in results if r["classification"] == "FALSE_NEGATIVE")
    err_cnt = sum(1 for r in results if r["classification"] == "DETECTOR_ERROR")
    insuff_cnt = sum(1 for r in results if r["classification"] == "INSUFFICIENT_DATA")

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    specificity = _safe_div(tn, tn + fp)
    fpr = _safe_div(fp, fp + tn)
    accuracy = _safe_div(tp + tn, tp + fp + tn + fn)

    per_category: dict[str, dict[str, int]] = {}
    for r in results:
        cat = r["category"]
        bucket = per_category.setdefault(cat, {"total": 0, "TP": 0, "FP": 0, "TN": 0, "FN": 0})
        bucket["total"] += 1
        if r["classification"] == "TRUE_POSITIVE":
            bucket["TP"] += 1
        elif r["classification"] == "FALSE_POSITIVE":
            bucket["FP"] += 1
        elif r["classification"] == "TRUE_NEGATIVE":
            bucket["TN"] += 1
        elif r["classification"] == "FALSE_NEGATIVE":
            bucket["FN"] += 1

    evidence_valid_count = sum(1 for r in results if r["evidence_valid"])
    fifo_conserved_count = sum(1 for r in results if r["fifo_conserved"])

    summary = {
        "run_tag": run_tag,
        "executed_at": _iso(),
        "total_scenarios": len(results) + len(edge_results),
        "positive_scenarios": len(pos_scenarios),
        "negative_scenarios": len(neg_scenarios),
        "edge_case_scenarios": len(edge_results),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "DETECTOR_ERROR": err_cnt, "INSUFFICIENT_DATA": insuff_cnt},
        "metrics": {
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "specificity": specificity,
            "false_positive_rate": fpr,
            "accuracy": accuracy,
            "evidence_attribution_accuracy": _safe_div(evidence_valid_count, len(results)),
            "fifo_conservation_rate": _safe_div(fifo_conserved_count, len(results)),
            "detector_failure_rate": _safe_div(err_cnt, len(results)),
        },
        "per_category": per_category,
        "edge_passed": sum(1 for e in edge_results if e["status"] == "PASS"),
        "edge_failed": sum(1 for e in edge_results if e["status"] != "PASS"),
        "false_positives": [r for r in results if r["classification"] == "FALSE_POSITIVE"],
        "false_negatives": [r for r in results if r["classification"] == "FALSE_NEGATIVE"],
        "results": results,
        "edge_results": edge_results,
    }

    out_path = ROOT_DIR / "evaluation" / "custom_studio_validation_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k not in ("results", "edge_results")}, indent=2))
    return summary


if __name__ == "__main__":
    run_validation()
