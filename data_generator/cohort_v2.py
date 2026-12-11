from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random
from typing import Any

import numpy as np

from ml.features import FEATURE_NAMES_V2, FEATURE_SCHEMA_VERSION_V2, build_validated_feature_matrix
from ml.peer_scorer import (
    COHORT_CROSS_BORDER,
    COHORT_INDIVIDUAL_LOW,
    COHORT_MICRO_UPI,
    COHORT_SME_COMMERCIAL,
)


@dataclass
class GeneratedCustomerDataset:
    customer_id: str
    account_id: str
    split: str  # TRAIN | VAL | TEST
    cohort: str  # Peer cohort
    scenario_type: str  # 10 detailed cohort archetypes
    is_suspicious: bool
    customer_type: str
    occupation: str
    declared_income: float
    transactions: list[dict[str, Any]]
    alert_window_start_iso: str


COHORT_SPECS = [
    ("SALARIED_RETAIL", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Salaried Employee", False, 200),
    ("MICRO_UPI_RETAIL", COHORT_MICRO_UPI, "INDIVIDUAL", "Kirana Shopkeeper", False, 80),
    ("AFFLUENT_SALARIED", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Senior Executive", False, 60),
    ("SEASONAL_SME_RETAIL", COHORT_SME_COMMERCIAL, "BUSINESS", "Seasonal Retail Business", False, 80),
    ("PAYMENT_GATEWAY_MERCHANT", COHORT_SME_COMMERCIAL, "BUSINESS", "Payment Gateway", False, 50),
    ("CORPORATE_PAYROLL_TREASURY", COHORT_SME_COMMERCIAL, "BUSINESS", "Manufacturing Corporate", False, 40),
    ("IMPORT_EXPORT_TRADER", COHORT_CROSS_BORDER, "BUSINESS", "Import-Export Trader", False, 50),
    ("COLD_START_BENIGN", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Software Engineer", False, 30),
    ("SUSPICIOUS_STRUCTURING_SMURFING", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Self Employed", True, 25),
    ("SUSPICIOUS_LAYERING_PASS_THROUGH", COHORT_SME_COMMERCIAL, "BUSINESS", "Consulting Trading Co", True, 25),
]


def _make_txn(
    tid: str,
    acc: str,
    from_acc: str,
    to_acc: str,
    amt: float,
    ts: datetime,
    ttype: str,
    channel: str = "ONLINE",
    curr: str = "INR",
    country: str = "IN",
    purpose: str = "GENERAL",
) -> dict[str, Any]:
    cp = to_acc if ttype == "debit" else from_acc
    return {
        "txn_id": tid,
        "account_id": acc,
        "from_account_id": from_acc,
        "to_account_id": to_acc,
        "counterparty": cp,
        "amount": round(max(amt, 10.0), 2),
        "currency": curr,
        "txn_type": ttype,
        "transaction_type": "CASH_DEPOSIT" if channel == "CASH_DEPOSIT" else "TRANSFER",
        "channel": channel,
        "status": "SETTLED",
        "country": country,
        "origin_country": country if ttype == "credit" else "IN",
        "destination_country": country if ttype == "debit" else "IN",
        "purpose": purpose,
        "timestamp": ts.isoformat(),
    }


def _generate_customer_series(
    cust_idx: int,
    scenario_type: str,
    cohort: str,
    ctype: str,
    occ: str,
    is_suspicious: bool,
    split: str,
    rng: random.Random,
    np_rng: np.random.Generator,
    base_dt: datetime,
) -> GeneratedCustomerDataset:
    cid = f"V2_CUST_{cust_idx:04d}"
    acc = f"V2_ACC_{cust_idx:04d}"
    # Out-of-time shift for TEST (+14 days) so test evaluates genuine forward generalization
    shift_days = 14 if split == "TEST" else (7 if split == "VAL" else 0)
    t_start = base_dt + timedelta(days=shift_days)
    sim_days = 90
    txns: list[dict[str, Any]] = []
    seq = 1

    def _tid() -> str:
        nonlocal seq
        val = f"{cid}_T{seq:04d}"
        seq += 1
        return val

    if scenario_type == "SALARIED_RETAIL":
        income = float(round(rng.uniform(40000, 180000), 2))
        merchants = [f"GROCERY_{k}" for k in range(1, 7)] + [f"UTIL_{k}" for k in range(1, 4)] + ["LANDLORD_RENT"]
        for m in range(3):
            s_ts = t_start + timedelta(days=m * 30 + 1, hours=10, minutes=rng.randint(0, 45))
            txns.append(_make_txn(_tid(), acc, f"EMPLOYER_{cust_idx%15}", acc, income * rng.uniform(0.97, 1.03), s_ts, "credit", "NEFT", purpose="SALARY"))
            # Monthly rent (tests single normal rent spike against true MAD!)
            r_ts = s_ts + timedelta(days=2, hours=rng.randint(1, 5))
            txns.append(_make_txn(_tid(), acc, acc, "LANDLORD_RENT", income * rng.uniform(0.22, 0.35), r_ts, "debit", "IMPS", purpose="RENT"))
        n_spend = rng.randint(42, 65)
        for _ in range(n_spend):
            d = rng.randint(0, sim_days - 1)
            h = int(np.clip(np_rng.normal(15, 3.5), 7, 22))
            amt = float(np.exp(np_rng.normal(math.log(1800.0), 0.85)))
            amt = float(np.clip(amt, 120.0, 22000.0))
            cp = rng.choice(merchants[:-1])
            ch = rng.choice(["UPI", "ONLINE", "CARD"])
            txns.append(_make_txn(_tid(), acc, acc, cp, amt, t_start + timedelta(days=d, hours=h, minutes=rng.randint(0, 59)), "debit", ch))

    elif scenario_type == "MICRO_UPI_RETAIL":
        income = float(round(rng.uniform(30000, 90000), 2))
        buyers = [f"UPI_BUYER_{cust_idx}_{k}" for k in range(1, 18)]
        n_upi = rng.randint(55, 85)
        for _ in range(n_upi):
            d = rng.randint(0, sim_days - 1)
            h = int(np.clip(np_rng.normal(14, 4.0), 7, 22))
            amt = float(np.exp(np_rng.normal(math.log(480.0), 0.75)))
            amt = float(np.clip(amt, 50.0, 3500.0))
            is_cr = rng.random() < 0.72
            cp = rng.choice(buyers) if is_cr else rng.choice(["WHOLESALE_KIRANA", "MILK_DAIRY", "UTILITY_SHOP"])
            txns.append(_make_txn(_tid(), acc, cp if is_cr else acc, acc if is_cr else cp, amt, t_start + timedelta(days=d, hours=h, minutes=rng.randint(0, 59)), "credit" if is_cr else "debit", "UPI", purpose="RETAIL_SALE"))

    elif scenario_type == "AFFLUENT_SALARIED":
        income = float(round(rng.uniform(280000, 750000), 2))
        for m in range(3):
            s_ts = t_start + timedelta(days=m * 30 + 1, hours=11)
            txns.append(_make_txn(_tid(), acc, "GLOBAL_CORP_PAYROLL", acc, income, s_ts, "credit", "RTGS", purpose="SALARY"))
            inv_ts = s_ts + timedelta(days=3, hours=14)
            txns.append(_make_txn(_tid(), acc, acc, "MUTUAL_FUND_SIP", income * rng.uniform(0.30, 0.45), inv_ts, "debit", "ONLINE", purpose="INVESTMENT"))
        # Occasional normal FX remittance (e.g., US tuition/travel <= INR 1.5L)
        for k in range(rng.randint(1, 3)):
            fx_ts = t_start + timedelta(days=15 + k * 25, hours=12)
            txns.append(_make_txn(_tid(), acc, acc, "UNI_TUITION_PORTAL", rng.uniform(400, 1500), fx_ts, "debit", "WIRE", curr="USD", country="US", purpose="EDUCATION"))
        for _ in range(rng.randint(25, 40)):
            d = rng.randint(0, sim_days - 1)
            amt = float(np.clip(np.exp(np_rng.normal(math.log(6500.0), 0.9)), 500.0, 65000.0))
            txns.append(_make_txn(_tid(), acc, acc, f"LIFESTYLE_{rng.randint(1, 8)}", amt, t_start + timedelta(days=d, hours=rng.randint(9, 22)), "debit", rng.choice(["CARD", "ONLINE", "UPI"])))

    elif scenario_type == "SEASONAL_SME_RETAIL":
        income = float(round(rng.uniform(180000, 500000), 2))
        # Prior baseline days 0..69 (established retail receipts + supplier payments)
        buyers = [f"RET_CUST_{cust_idx}_{k}" for k in range(1, 25)]
        for _ in range(rng.randint(28, 42)):
            d = rng.randint(0, 69)
            amt = float(np.clip(np.exp(np_rng.normal(math.log(14000.0), 0.65)), 2000.0, 42000.0))
            txns.append(_make_txn(_tid(), acc, rng.choice(buyers[:12]), acc, amt, t_start + timedelta(days=d, hours=rng.randint(9, 21)), "credit", rng.choice(["UPI", "ONLINE", "POS"]), purpose="RETAIL_SALE"))
        for _ in range(rng.randint(8, 14)):
            d = rng.randint(0, 69)
            amt = float(rng.uniform(25000.0, 85000.0))
            txns.append(_make_txn(_tid(), acc, acc, f"SUPPLIER_{rng.randint(1, 4)}", amt, t_start + timedelta(days=d, hours=rng.randint(10, 18)), "debit", "NEFT", purpose="VENDOR_INVOICE"))
        # Seasonal surge days 75..88 (electronic receipts)
        for _ in range(rng.randint(14, 24)):
            d = rng.randint(75, 88)
            amt = float(rng.uniform(18000.0, 38000.0))
            txns.append(_make_txn(_tid(), acc, rng.choice(buyers), acc, amt, t_start + timedelta(days=d, hours=rng.randint(10, 21)), "credit", "ONLINE", purpose="RETAIL_SALE"))

    elif scenario_type == "PAYMENT_GATEWAY_MERCHANT":
        income = float(round(rng.uniform(400000, 1200000), 2))
        for d in range(0, sim_days, 2):
            for _ in range(rng.randint(2, 4)):
                in_amt = float(rng.uniform(8000.0, 48000.0))
                txns.append(_make_txn(_tid(), acc, f"CUST_CHK_{rng.randint(1, 30)}", acc, in_amt, t_start + timedelta(days=d, hours=rng.randint(10, 20)), "credit", "ONLINE", purpose="PG_SETTLEMENT"))
            if d % 6 == 0:
                txns.append(_make_txn(_tid(), acc, acc, f"MERCHANT_PAYOUT_{rng.randint(1, 8)}", rng.uniform(35000.0, 95000.0), t_start + timedelta(days=d, hours=17), "debit", "NEFT", purpose="MERCHANT_SETTLEMENT"))

    elif scenario_type == "CORPORATE_PAYROLL_TREASURY":
        income = float(round(rng.uniform(500000, 2000000), 2))
        for m in range(3):
            # Monthly client revenue inflow
            for c in range(4):
                txns.append(_make_txn(_tid(), acc, f"ENTERPRISE_CLIENT_{c}", acc, income * 0.35, t_start + timedelta(days=m * 30 + c * 5 + 2, hours=12), "credit", "RTGS", purpose="VENDOR_INVOICE"))
            # Monthly uniform payroll batch to 8-12 employees
            p_dt = t_start + timedelta(days=m * 30 + 28, hours=10)
            for e in range(rng.randint(8, 12)):
                txns.append(_make_txn(_tid(), acc, acc, f"EMP_{cust_idx}_{e}", rng.uniform(42000, 58000), p_dt + timedelta(minutes=e * 3), "debit", "NEFT", purpose="PAYROLL"))

    elif scenario_type == "IMPORT_EXPORT_TRADER":
        income = float(round(rng.uniform(350000, 1100000), 2))
        for k in range(rng.randint(25, 38)):
            d = rng.randint(0, sim_days - 1)
            is_fx = rng.random() < 0.45
            curr = rng.choice(["USD", "EUR", "SGD"]) if is_fx else "INR"
            cntry = rng.choice(["US", "DE", "SG", "GB"]) if is_fx else "IN"
            amt = rng.uniform(1200, 7500) if is_fx else rng.uniform(40000, 260000)
            is_cr = rng.random() < 0.50
            txns.append(_make_txn(_tid(), acc, f"TRADE_PARTNER_{rng.randint(1, 6)}" if is_cr else acc, acc if is_cr else f"TRADE_PARTNER_{rng.randint(1, 6)}", amt, t_start + timedelta(days=d, hours=rng.randint(10, 18)), "credit" if is_cr else "debit", "WIRE" if is_fx else "RTGS", curr=curr, country=cntry, purpose="VENDOR_INVOICE"))

    elif scenario_type == "COLD_START_BENIGN":
        income = float(round(rng.uniform(45000, 120000), 2))
        # Short < 10d legitimate history
        cs_base = t_start + timedelta(days=sim_days - 8)
        txns.append(_make_txn(_tid(), acc, "NEW_EMPLOYER", acc, income, cs_base, "credit", "NEFT", purpose="SALARY"))
        for k in range(rng.randint(4, 7)):
            txns.append(_make_txn(_tid(), acc, acc, f"RETAIL_{k}", rng.uniform(350, 4500), cs_base + timedelta(days=k + 1, hours=rng.randint(10, 20)), "debit", "UPI"))

    elif scenario_type == "SUSPICIOUS_STRUCTURING_SMURFING":
        income = float(round(rng.uniform(25000, 70000), 2))
        # Normal history first 70 days
        for m in range(2):
            txns.append(_make_txn(_tid(), acc, "LOCAL_JOB", acc, income, t_start + timedelta(days=m * 30 + 1, hours=10), "credit", "NEFT", purpose="SALARY"))
        for _ in range(18):
            d = rng.randint(0, 68)
            txns.append(_make_txn(_tid(), acc, acc, f"SHOP_{rng.randint(1, 5)}", rng.uniform(300, 2200), t_start + timedelta(days=d, hours=rng.randint(9, 20)), "debit", "UPI"))
        # Days 76..86: coordinated repeated sub-50k CASH deposits + rapid dark-hour wire/transfers
        burst_base = t_start + timedelta(days=78)
        for k in range(rng.randint(10, 16)):
            is_night = rng.random() < 0.65
            h = rng.choice([1, 2, 3, 23]) if is_night else rng.randint(10, 16)
            txns.append(_make_txn(_tid(), acc, f"SMURF_SRC_{k}", acc, rng.uniform(44000, 49800), burst_base + timedelta(hours=k * 7, minutes=rng.randint(0, 50)), "credit", "CASH_DEPOSIT"))
        # Rapid foreign exit
        txns.append(_make_txn(_tid(), acc, acc, "OFFSHORE_BEN_1", rng.uniform(380000, 620000), burst_base + timedelta(days=5, hours=2), "debit", "WIRE", country="AE"))

    elif scenario_type == "SUSPICIOUS_LAYERING_PASS_THROUGH":
        income = float(round(rng.uniform(80000, 180000), 2))
        # Thin prior baseline days 0..60
        for _ in range(12):
            d = rng.randint(0, 60)
            txns.append(_make_txn(_tid(), acc, "OLD_CP_1", acc, rng.uniform(4000, 18000), t_start + timedelta(days=d, hours=12), "credit", "ONLINE"))
        # Rapid high-value funnel & pass-through burst days 76..85
        burst_base = t_start + timedelta(days=78)
        for k in range(rng.randint(6, 10)):
            in_ts = burst_base + timedelta(hours=k * 4)
            amt = rng.uniform(180000, 480000)
            txns.append(_make_txn(_tid(), acc, f"MULE_IN_{cust_idx}_{k}", acc, amt, in_ts, "credit", "IMPS"))
            out_ts = in_ts + timedelta(hours=1, minutes=rng.randint(15, 50))
            txns.append(_make_txn(_tid(), acc, acc, f"LAYER_OUT_{cust_idx}_{k}", amt * rng.uniform(0.92, 0.99), out_ts, "debit", "WIRE", country=rng.choice(["AE", "IR", "KY"])))

    txns.sort(key=lambda x: (x["timestamp"], x["txn_id"]))
    alert_win_start = (t_start + timedelta(days=74)).isoformat()
    return GeneratedCustomerDataset(
        customer_id=cid,
        account_id=acc,
        split=split,
        cohort=cohort,
        scenario_type=scenario_type,
        is_suspicious=is_suspicious,
        customer_type=ctype,
        occupation=occ,
        declared_income=income,
        transactions=txns,
        alert_window_start_iso=alert_win_start,
    )


def generate_cohort_v2_dataset(seed: int = 202612) -> dict[str, Any]:
    """
    Generates >=25,000 customer-isolated chronological feature windows across
    >=600 distinct customers/accounts and 10 diverse banking cohorts with strict
    customer-level TRAIN / VAL / TEST isolation and zero entity overlap.
    """
    rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)
    base_dt = datetime(2026, 8, 1, 9, 0, tzinfo=timezone.utc)

    customers: list[GeneratedCustomerDataset] = []
    cust_idx = 1
    for scenario_type, cohort, ctype, occ, is_susp, count in COHORT_SPECS:
        for local_i in range(count):
            # Strict deterministic customer-level split: 60% TRAIN, 20% VAL, 20% TEST
            mod = local_i % 10
            split = "TRAIN" if mod < 6 else ("VAL" if mod < 8 else "TEST")
            cust_ds = _generate_customer_series(
                cust_idx=cust_idx,
                scenario_type=scenario_type,
                cohort=cohort,
                ctype=ctype,
                occ=occ,
                is_suspicious=is_susp,
                split=split,
                rng=rng,
                np_rng=np_rng,
                base_dt=base_dt,
            )
            customers.append(cust_ds)
            cust_idx += 1

    # Extract isolated per-customer feature matrices (NEVER pooling customers into one timeline)
    splits: dict[str, list[dict[str, Any]]] = {"TRAIN": [], "VAL": [], "TEST": []}
    total_windows = 0
    cohort_counts: dict[str, int] = {}

    for c in customers:
        X_c, feat_dicts, txn_ids, _ = build_validated_feature_matrix(
            c.transactions,
            owned_account_ids={c.account_id},
            schema_version=FEATURE_SCHEMA_VERSION_V2,
        )
        if len(X_c) == 0:
            continue
        row_meta = {
            "customer_id": c.customer_id,
            "account_id": c.account_id,
            "split": c.split,
            "cohort": c.cohort,
            "scenario_type": c.scenario_type,
            "is_suspicious": c.is_suspicious,
            "alert_window_start_iso": c.alert_window_start_iso,
            "X": X_c,
            "feat_dicts": feat_dicts,
            "txn_ids": txn_ids,
            "transactions": c.transactions,
        }
        splits[c.split].append(row_meta)
        total_windows += len(X_c)
        cohort_counts[c.scenario_type] = cohort_counts.get(c.scenario_type, 0) + len(X_c)

    train_cids = {r["customer_id"] for r in splits["TRAIN"]}
    val_cids = {r["customer_id"] for r in splits["VAL"]}
    test_cids = {r["customer_id"] for r in splits["TEST"]}
    assert not (train_cids & val_cids)
    assert not (train_cids & test_cids)
    assert not (val_cids & test_cids)

    return {
        "seed": seed,
        "feature_schema_version": FEATURE_SCHEMA_VERSION_V2,
        "feature_names": list(FEATURE_NAMES_V2),
        "total_customers": len(customers),
        "total_windows": total_windows,
        "cohort_window_counts": cohort_counts,
        "splits": splits,
    }


def write_dataset_manifest(dataset: dict[str, Any], out_path: Path) -> dict[str, Any]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    split_stats = {}
    for sp, items in dataset["splits"].items():
        n_cust = len(items)
        n_win = sum(len(x["X"]) for x in items)
        n_benign_cust = sum(1 for x in items if not x["is_suspicious"])
        n_susp_cust = sum(1 for x in items if x["is_suspicious"])
        split_stats[sp] = {
            "customers": n_cust,
            "benign_customers": n_benign_cust,
            "suspicious_customers": n_susp_cust,
            "transaction_windows": n_win,
        }
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": dataset["seed"],
        "feature_schema_version": dataset["feature_schema_version"],
        "feature_names": dataset["feature_names"],
        "total_customers": dataset["total_customers"],
        "total_transaction_windows": dataset["total_windows"],
        "cohort_window_counts": dataset["cohort_window_counts"],
        "splits": split_stats,
        "leakage_guarantees": [
            "Strict customer_id disjoint partitioning across TRAIN / VAL / TEST",
            "Per-customer isolated sliding history extraction (zero cross-customer timeline pooling)",
            "Temporal out-of-time shift (+7d VAL, +14d TEST)",
            "Unsupervised IF models trained exclusively on benign TRAIN customers",
        ],
    }
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
