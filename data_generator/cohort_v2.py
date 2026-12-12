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
    scenario_type: str  # Detailed cohort/scenario archetype
    is_suspicious: bool
    customer_type: str
    occupation: str
    declared_income: float
    transactions: list[dict[str, Any]]
    alert_window_start_iso: str
    pair_group: str = ""
    network_transactions: list[dict[str, Any]] | None = None


COHORT_SPECS = [
    # Legitimate diverse populations & hard negatives
    ("SALARIED_RETAIL", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Salaried Employee", False, 160),
    ("FREELANCER_CONSULTANT", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Freelance Consultant", False, 40),
    ("MICRO_UPI_RETAIL", COHORT_MICRO_UPI, "INDIVIDUAL", "Kirana Shopkeeper", False, 70),
    ("AFFLUENT_SALARIED", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Senior Executive", False, 50),
    ("SEASONAL_SME_RETAIL", COHORT_SME_COMMERCIAL, "BUSINESS", "Seasonal Retail Business", False, 60),
    ("CASH_INTENSIVE_WHOLESALE", COHORT_SME_COMMERCIAL, "BUSINESS", "Wholesale Cash Merchant", False, 30),
    ("PAYMENT_GATEWAY_MERCHANT", COHORT_SME_COMMERCIAL, "BUSINESS", "Payment Gateway", False, 40),
    ("CORPORATE_PAYROLL_TREASURY", COHORT_SME_COMMERCIAL, "BUSINESS", "Manufacturing Corporate", False, 35),
    ("IMPORT_EXPORT_TRADER", COHORT_CROSS_BORDER, "BUSINESS", "Import-Export Trader", False, 45),
    ("COLD_START_BENIGN", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Software Engineer", False, 30),
    ("LEGIT_PROPERTY_OR_MEDICAL", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Salaried Professional", False, 25),
    ("LEGIT_FAMILIAR_REMITTANCE_SURGE", COHORT_CROSS_BORDER, "INDIVIDUAL", "Overseas Remitter", False, 25),
    ("LEGIT_DORMANT_RETURN", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Retired Pensioner", False, 20),
    ("LEGIT_NEW_SUPPLIER_BUSINESS", COHORT_SME_COMMERCIAL, "BUSINESS", "SME Distributor", False, 25),
    # Diverse suspicious typologies (paired with hard negatives)
    ("SUSPICIOUS_STRUCTURING_SMURFING", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Self Employed", True, 25),
    ("SUSPICIOUS_LAYERING_PASS_THROUGH", COHORT_SME_COMMERCIAL, "BUSINESS", "Consulting Trading Co", True, 25),
    ("SUSPICIOUS_VELOCITY_BURST", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Salaried Employee", True, 20),
    ("SUSPICIOUS_CIRCULAR_FLOW", COHORT_SME_COMMERCIAL, "BUSINESS", "Trading Shell LLC", True, 20),
    ("SUSPICIOUS_FAN_IN", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Mule Account Holder", True, 20),
    ("SUSPICIOUS_FAN_OUT", COHORT_SME_COMMERCIAL, "BUSINESS", "Distribution Agent", True, 20),
    ("SUSPICIOUS_BENEFICIARY_GEO_ANOMALY", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Salaried Employee", True, 25),
    ("SUSPICIOUS_DORMANT_ACTIVATION", COHORT_INDIVIDUAL_LOW, "INDIVIDUAL", "Dormant Holder", True, 20),
    ("SUSPICIOUS_FAMILIAR_BENEFICIARY_LAYERING", COHORT_CROSS_BORDER, "INDIVIDUAL", "Remittance Sender", True, 20),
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
    network_txns: list[dict[str, Any]] = []
    pair_group = ""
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
        pair_group = "CASH_STRUCTURING_VS_WHOLESALE"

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
        pair_group = "HIGH_VALUE_LAYERING_VS_PROPERTY_MEDICAL"

    elif scenario_type == "FREELANCER_CONSULTANT":
        income = float(round(rng.uniform(60000, 220000), 2))
        clients = [f"CLIENT_{cust_idx}_{k}" for k in range(1, 5)]
        for m in range(3):
            for c_idx in range(rng.randint(2, 4)):
                d = m * 30 + rng.randint(2, 26)
                txns.append(_make_txn(_tid(), acc, rng.choice(clients), acc, rng.uniform(18000, 75000), t_start + timedelta(days=d, hours=rng.randint(10, 18)), "credit", "NEFT", purpose="CONSULTING_FEE"))
        for _ in range(rng.randint(20, 35)):
            d = rng.randint(0, sim_days - 1)
            txns.append(_make_txn(_tid(), acc, acc, f"VENDOR_TOOLS_{rng.randint(1, 6)}", rng.uniform(500, 8500), t_start + timedelta(days=d, hours=rng.randint(9, 21)), "debit", rng.choice(["UPI", "CARD", "ONLINE"])))

    elif scenario_type == "CASH_INTENSIVE_WHOLESALE":
        income = float(round(rng.uniform(350000, 950000), 2))
        pair_group = "CASH_STRUCTURING_VS_WHOLESALE"
        suppliers = [f"MILL_SUPPLIER_{k}" for k in range(1, 5)]
        for d in range(1, sim_days - 1, 3):
            dep_amt = rng.uniform(45000, 165000)
            txns.append(_make_txn(_tid(), acc, f"CASH_COUNTER_{d%3}", acc, dep_amt, t_start + timedelta(days=d, hours=rng.randint(11, 17)), "credit", "CASH_DEPOSIT", purpose="CASH_SALES"))
            if d % 6 == 1:
                txns.append(_make_txn(_tid(), acc, acc, rng.choice(suppliers), rng.uniform(70000, 240000), t_start + timedelta(days=d, hours=18), "debit", "RTGS", purpose="INVENTORY"))

    elif scenario_type == "LEGIT_PROPERTY_OR_MEDICAL":
        income = float(round(rng.uniform(90000, 220000), 2))
        pair_group = "HIGH_VALUE_LAYERING_VS_PROPERTY_MEDICAL"
        for m in range(3):
            txns.append(_make_txn(_tid(), acc, "EMPLOYER_CORP", acc, income, t_start + timedelta(days=m * 30 + 1, hours=10), "credit", "NEFT", purpose="SALARY"))
            txns.append(_make_txn(_tid(), acc, acc, "LANDLORD_RENT", income * 0.25, t_start + timedelta(days=m * 30 + 3, hours=11), "debit", "IMPS", purpose="RENT"))
        for _ in range(28):
            d = rng.randint(0, 72)
            txns.append(_make_txn(_tid(), acc, acc, f"DAILY_SHOP_{rng.randint(1, 6)}", rng.uniform(300, 3800), t_start + timedelta(days=d, hours=rng.randint(9, 21)), "debit", "UPI"))
        # Legitimate one-time property/medical payout funded by savings/loan without onward layering
        ev_ts = t_start + timedelta(days=78, hours=14)
        txns.append(_make_txn(_tid(), acc, "HOME_LOAN_BANK", acc, rng.uniform(350000, 700000), ev_ts - timedelta(days=1), "credit", "RTGS", purpose="LOAN_DISBURSEMENT"))
        txns.append(_make_txn(_tid(), acc, acc, "APOLLO_HOSP_OR_BUILDER", rng.uniform(320000, 680000), ev_ts, "debit", "RTGS", purpose="MEDICAL_OR_PROPERTY"))

    elif scenario_type == "LEGIT_FAMILIAR_REMITTANCE_SURGE":
        income = float(round(rng.uniform(110000, 260000), 2))
        pair_group = "FAMILIAR_REMITTANCE_VS_NEW_CORRIDOR"
        fam_ben = f"FAMILY_BEN_{cust_idx}"
        for m in range(3):
            txns.append(_make_txn(_tid(), acc, "TECH_EMPLOYER", acc, income, t_start + timedelta(days=m * 30 + 1, hours=10), "credit", "NEFT", purpose="SALARY"))
            # Regular familiar remittance INR 35k-50k to familiar country AE
            for k in range(2):
                txns.append(_make_txn(_tid(), acc, acc, fam_ben, rng.uniform(35000, 50000), t_start + timedelta(days=m * 30 + 5 + k * 14, hours=13), "debit", "WIRE", country="AE", purpose="FAMILY_MAINTENANCE"))
        for _ in range(18):
            d = rng.randint(0, 72)
            txns.append(_make_txn(_tid(), acc, acc, f"LOCAL_UTIL_{rng.randint(1, 4)}", rng.uniform(500, 4500), t_start + timedelta(days=d, hours=rng.randint(9, 20)), "debit", "UPI"))
        # Emergency higher amount to SAME familiar beneficiary & country AE (no burst)
        txns.append(_make_txn(_tid(), acc, acc, fam_ben, rng.uniform(220000, 290000), t_start + timedelta(days=80, hours=15), "debit", "WIRE", country="AE", purpose="FAMILY_EMERGENCY"))

    elif scenario_type == "LEGIT_DORMANT_RETURN":
        income = float(round(rng.uniform(35000, 75000), 2))
        pair_group = "DORMANT_RETURN_VS_ACTIVATION"
        # Modest early history days 0..15, then dormant 60+ days, then normal modest return
        for k in range(6):
            txns.append(_make_txn(_tid(), acc, acc if k % 2 else "PENSION_TRUST", "GROCERY_MART" if k % 2 else acc, rng.uniform(1200, 6000) if k % 2 else income * 0.4, t_start + timedelta(days=k * 2 + 1, hours=11), "debit" if k % 2 else "credit", "UPI" if k % 2 else "NEFT"))
        ret_ts = t_start + timedelta(days=78, hours=11)
        txns.append(_make_txn(_tid(), acc, "PENSION_TRUST", acc, income * 0.4, ret_ts, "credit", "NEFT", purpose="PENSION"))
        txns.append(_make_txn(_tid(), acc, acc, "GROCERY_MART", rng.uniform(1100, 3200), ret_ts + timedelta(days=2), "debit", "UPI"))

    elif scenario_type == "LEGIT_NEW_SUPPLIER_BUSINESS":
        income = float(round(rng.uniform(220000, 550000), 2))
        pair_group = "NEW_SUPPLIER_VS_FAN_OUT"
        for m in range(3):
            for c in range(3):
                txns.append(_make_txn(_tid(), acc, f"RETAIL_BUYER_{c}", acc, rng.uniform(40000, 120000), t_start + timedelta(days=m * 30 + c * 7 + 2, hours=12), "credit", "NEFT", purpose="SALES"))
            txns.append(_make_txn(_tid(), acc, acc, "PRIMARY_SUPPLIER", rng.uniform(55000, 110000), t_start + timedelta(days=m * 30 + 18, hours=15), "debit", "NEFT", purpose="SUPPLIER_INVOICE"))
        # Legitimate new domestic supplier on day 80 (single invoice, no rapid pass-through)
        txns.append(_make_txn(_tid(), acc, acc, f"NEW_DOMESTIC_SUPPLIER_{cust_idx}", rng.uniform(65000, 115000), t_start + timedelta(days=80, hours=16), "debit", "NEFT", purpose="SUPPLIER_INVOICE"))

    elif scenario_type == "SUSPICIOUS_VELOCITY_BURST":
        income = float(round(rng.uniform(35000, 85000), 2))
        for m in range(2):
            txns.append(_make_txn(_tid(), acc, "LOCAL_EMPLOYER", acc, income, t_start + timedelta(days=m * 30 + 1, hours=10), "credit", "NEFT", purpose="SALARY"))
        for _ in range(16):
            d = rng.randint(0, 68)
            txns.append(_make_txn(_tid(), acc, acc, f"LOCAL_SHOP_{rng.randint(1, 4)}", rng.uniform(300, 2000), t_start + timedelta(days=d, hours=rng.randint(10, 20)), "debit", "UPI"))
        # Account takeover-like sudden burst at dark hours across new channels/beneficiaries
        b_ts = t_start + timedelta(days=79, hours=1)
        for k in range(rng.randint(9, 14)):
            txns.append(_make_txn(_tid(), acc, acc, f"BURST_RECIP_{cust_idx}_{k}", rng.uniform(18000, 46000), b_ts + timedelta(minutes=k * 25), "debit", "IMPS"))

    elif scenario_type == "SUSPICIOUS_CIRCULAR_FLOW":
        income = float(round(rng.uniform(150000, 400000), 2))
        for _ in range(14):
            d = rng.randint(0, 65)
            txns.append(_make_txn(_tid(), acc, "REGULAR_CLIENT", acc, rng.uniform(12000, 35000), t_start + timedelta(days=d, hours=12), "credit", "NEFT"))
        c_ts = t_start + timedelta(days=77, hours=11)
        node_b = f"SHELL_B_{cust_idx}"
        node_c = f"SHELL_C_{cust_idx}"
        for k in range(2):
            base_c = c_ts + timedelta(days=k * 2)
            amt = rng.uniform(160000, 320000)
            t1 = _make_txn(_tid(), acc, acc, node_b, amt, base_c, "debit", "RTGS", purpose="CONSULTING")
            t2 = _make_txn(_tid(), node_b, node_b, node_c, amt * 0.97, base_c + timedelta(hours=2), "debit", "RTGS", purpose="CONSULTING")
            t3 = _make_txn(_tid(), acc, node_c, acc, amt * 0.94, base_c + timedelta(hours=5), "credit", "RTGS", purpose="CONSULTING")
            txns.extend([t1, t3])
            network_txns.extend([t1, t2, t3])

    elif scenario_type == "SUSPICIOUS_FAN_IN":
        income = float(round(rng.uniform(25000, 60000), 2))
        for _ in range(10):
            d = rng.randint(0, 65)
            txns.append(_make_txn(_tid(), acc, acc, "LOCAL_MART", rng.uniform(300, 1800), t_start + timedelta(days=d, hours=14), "debit", "UPI"))
        f_ts = t_start + timedelta(days=78, hours=10)
        tot_in = 0.0
        for k in range(rng.randint(8, 12)):
            a = rng.uniform(38000, 49000)
            tot_in += a
            txns.append(_make_txn(_tid(), acc, f"UNREL_SENDER_{cust_idx}_{k}", acc, a, f_ts + timedelta(hours=k * 2), "credit", "IMPS"))
        txns.append(_make_txn(_tid(), acc, acc, f"KINGPIN_OUT_{cust_idx}", tot_in * 0.95, f_ts + timedelta(hours=26), "debit", "RTGS", country="AE"))

    elif scenario_type == "SUSPICIOUS_FAN_OUT":
        income = float(round(rng.uniform(120000, 300000), 2))
        pair_group = "NEW_SUPPLIER_VS_FAN_OUT"
        for _ in range(12):
            d = rng.randint(0, 65)
            txns.append(_make_txn(_tid(), acc, "CORP_CLIENT", acc, rng.uniform(20000, 45000), t_start + timedelta(days=d, hours=12), "credit", "NEFT"))
        f_ts = t_start + timedelta(days=78, hours=9)
        txns.append(_make_txn(_tid(), acc, f"FUNNEL_SOURCE_{cust_idx}", acc, rng.uniform(450000, 750000), f_ts, "credit", "RTGS"))
        for k in range(rng.randint(8, 12)):
            txns.append(_make_txn(_tid(), acc, acc, f"MULE_OUT_{cust_idx}_{k}", rng.uniform(38000, 65000), f_ts + timedelta(hours=1 + k), "debit", "IMPS"))

    elif scenario_type == "SUSPICIOUS_BENEFICIARY_GEO_ANOMALY":
        income = float(round(rng.uniform(40000, 95000), 2))
        pair_group = "FAMILIAR_REMITTANCE_VS_NEW_CORRIDOR"
        for m in range(2):
            txns.append(_make_txn(_tid(), acc, "DOMESTIC_EMPLOYER", acc, income, t_start + timedelta(days=m * 30 + 1, hours=10), "credit", "NEFT", purpose="SALARY"))
        for _ in range(18):
            d = rng.randint(0, 68)
            txns.append(_make_txn(_tid(), acc, acc, f"DOMESTIC_BEN_{rng.randint(1, 4)}", rng.uniform(1200, 12000), t_start + timedelta(days=d, hours=rng.randint(10, 20)), "debit", "IMPS"))
        # Customer B: sudden high-value transfers to brand-new foreign beneficiary & new risky country + burst
        b_ts = t_start + timedelta(days=79, hours=2)
        for k in range(4):
            txns.append(_make_txn(_tid(), acc, acc, f"NEW_OFFSHORE_BEN_{cust_idx}_{k}", rng.uniform(190000, 320000), b_ts + timedelta(hours=k * 5), "debit", "WIRE", country=rng.choice(["PA", "VG", "IR"]), purpose="CONSULTING"))

    elif scenario_type == "SUSPICIOUS_DORMANT_ACTIVATION":
        income = float(round(rng.uniform(35000, 80000), 2))
        pair_group = "DORMANT_RETURN_VS_ACTIVATION"
        for k in range(6):
            txns.append(_make_txn(_tid(), acc, acc, f"OLD_SHOP_{k}", rng.uniform(500, 2500), t_start + timedelta(days=k * 2 + 1, hours=12), "debit", "UPI"))
        # Dormant 65+ days, then sudden large cross-border burst
        b_ts = t_start + timedelta(days=79, hours=3)
        for k in range(5):
            txns.append(_make_txn(_tid(), acc, f"UNKNOWN_IN_{cust_idx}_{k}", acc, rng.uniform(120000, 220000), b_ts + timedelta(hours=k * 3), "credit", "IMPS"))
            txns.append(_make_txn(_tid(), acc, acc, f"OFFSHORE_EXIT_{cust_idx}_{k}", rng.uniform(110000, 210000), b_ts + timedelta(hours=k * 3 + 1), "debit", "WIRE", country="AE"))

    elif scenario_type == "SUSPICIOUS_FAMILIAR_BENEFICIARY_LAYERING":
        income = float(round(rng.uniform(110000, 240000), 2))
        fam_ben = f"FAM_COLLUDER_{cust_idx}"
        for m in range(3):
            txns.append(_make_txn(_tid(), acc, "EMPLOYER_CORP", acc, income, t_start + timedelta(days=m * 30 + 1, hours=10), "credit", "NEFT", purpose="SALARY"))
            txns.append(_make_txn(_tid(), acc, acc, fam_ben, rng.uniform(30000, 48000), t_start + timedelta(days=m * 30 + 10, hours=14), "debit", "WIRE", country="AE"))
        # Familiar beneficiary used in rapid multi-hop layering chain
        b_ts = t_start + timedelta(days=78, hours=10)
        for k in range(4):
            amt = rng.uniform(220000, 360000)
            t1 = _make_txn(_tid(), acc, f"LAYER_SRC_{cust_idx}_{k}", acc, amt, b_ts + timedelta(hours=k * 6), "credit", "RTGS")
            t2 = _make_txn(_tid(), acc, acc, fam_ben, amt * 0.96, b_ts + timedelta(hours=k * 6 + 1), "debit", "WIRE", country="AE")
            t3 = _make_txn(_tid(), fam_ben, fam_ben, f"OFFSHORE_SHELL_{cust_idx}", amt * 0.94, b_ts + timedelta(hours=k * 6 + 2), "debit", "WIRE", country="KY")
            txns.extend([t1, t2])
            network_txns.extend([t1, t2, t3])

    txns.sort(key=lambda x: (x["timestamp"], x["txn_id"]))
    all_net = list(txns) + [t for t in network_txns if t["txn_id"] not in {x["txn_id"] for x in txns}]
    all_net.sort(key=lambda x: (x["timestamp"], x["txn_id"]))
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
        pair_group=pair_group,
        network_transactions=all_net,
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
            "pair_group": c.pair_group,
            "customer_type": c.customer_type,
            "occupation": c.occupation,
            "declared_income": c.declared_income,
            "alert_window_start_iso": c.alert_window_start_iso,
            "X": X_c,
            "feat_dicts": feat_dicts,
            "txn_ids": txn_ids,
            "transactions": c.transactions,
            "network_transactions": c.network_transactions or c.transactions,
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
