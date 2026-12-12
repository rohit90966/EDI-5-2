"""Idempotent seeding script for 3 realistic Customer Behavioural Intelligence demo profiles.

Creates or updates 3 clearly identifiable customers (`BEHAV_DEMO_01..03`) directly via
SQLAlchemy models without wiping existing user or demo records:
  - BEHAV_DEMO_01: Ananya Sharma — Consistent salaried individual (mature baseline, LOW deviation)
  - BEHAV_DEMO_02: Vikramaditya Nair — Salaried profile with sudden volume, burst & new AE beneficiary surge
  - BEHAV_DEMO_03: Meridian Agro Exports Pvt Ltd — Dormancy wake + new offshore SG pass-through corridor

Usage:
    python scripts/seed_behavioural_demo.py
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.database import (  # noqa: E402
    Account,
    AccountOwnership,
    AlertRecord,
    Customer,
    KycRecord,
    SessionLocal,
    Transaction,
    init_db,
)

NOW_UTC = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)


def _ts(days_ago: float = 0.0, hours_ago: float = 0.0, hour_utc: int | None = None) -> datetime:
    dt = NOW_UTC - timedelta(days=days_ago, hours=hours_ago)
    if hour_utc is not None:
        dt = dt.replace(hour=hour_utc, minute=15, second=0, microsecond=0)
    return dt


def seed_behavioural_demos() -> dict:
    """Upsert 3 behavioural demo customers, accounts, KYC, prior histories, and alert-window txns."""
    init_db()

    customers = [
        Customer(
            customer_id="BEHAV_DEMO_01",
            name="Ananya Sharma",
            full_name="Ananya Sharma",
            date_of_birth="1991-08-19",
            onboarding_date=NOW_UTC - timedelta(days=540),
            occupation="Senior Software Architect",
            customer_type="INDIVIDUAL",
            country_of_residence="IN",
            nationality="IN",
            monthly_income=145000.0,
            declared_income=145000.0,
            risk_rating="LOW",
            is_demo=False,
            is_custom_scenario=False,
        ),
        Customer(
            customer_id="BEHAV_DEMO_02",
            name="Vikramaditya Nair",
            full_name="Vikramaditya Nair",
            date_of_birth="1988-03-11",
            onboarding_date=NOW_UTC - timedelta(days=480),
            occupation="Regional Retail Manager",
            customer_type="INDIVIDUAL",
            country_of_residence="IN",
            nationality="IN",
            monthly_income=95000.0,
            declared_income=95000.0,
            risk_rating="MEDIUM",
            is_demo=False,
            is_custom_scenario=False,
        ),
        Customer(
            customer_id="BEHAV_DEMO_03",
            name="Meridian Agro Exports Pvt Ltd",
            full_name="Meridian Agro Exports Pvt Ltd",
            date_of_birth="2017-04-01",
            onboarding_date=NOW_UTC - timedelta(days=720),
            occupation="Domestic Commodity Wholesaler",
            customer_type="BUSINESS",
            country_of_residence="IN",
            nationality="IN",
            monthly_income=350000.0,
            declared_income=350000.0,
            risk_rating="MEDIUM",
            is_demo=False,
            is_custom_scenario=False,
        ),
    ]

    kyc_records = [
        KycRecord(
            kyc_id="KYC_BEHAV_01",
            customer_id="BEHAV_DEMO_01",
            verification_status="VERIFIED",
            address_verification_status="VERIFIED",
            identity_document_type="PAN",
            identity_document_reference="PAN-BEHAV-1001",
            source_of_funds="Salaried Employment",
            source_of_wealth="Salary Savings",
            risk_assessment="Low Risk — Consistent salaried activity",
            is_demo=False,
        ),
        KycRecord(
            kyc_id="KYC_BEHAV_02",
            customer_id="BEHAV_DEMO_02",
            verification_status="VERIFIED",
            address_verification_status="VERIFIED",
            identity_document_type="PAN",
            identity_document_reference="PAN-BEHAV-1002",
            source_of_funds="Salaried Employment",
            source_of_wealth="Personal Income",
            risk_assessment="Standard Retail Risk",
            is_demo=False,
        ),
        KycRecord(
            kyc_id="KYC_BEHAV_03",
            customer_id="BEHAV_DEMO_03",
            verification_status="VERIFIED",
            address_verification_status="VERIFIED",
            identity_document_type="CIN",
            identity_document_reference="CIN-BEHAV-1003",
            source_of_funds="Domestic Agricultural Trade",
            source_of_wealth="Operating Business Revenue",
            risk_assessment="SME Trade Profile (Domestic IN)",
            is_demo=False,
        ),
    ]

    accounts = [
        Account(
            account_id="BEHAV_ACC_01",
            customer_id="BEHAV_DEMO_01",
            account_type="SAVINGS",
            bank_name="HDFC National Bank",
            currency="INR",
            country="IN",
            account_status="ACTIVE",
            current_balance=480000.0,
            is_joint=False,
            opened_date=NOW_UTC - timedelta(days=540),
            is_demo=False,
        ),
        Account(
            account_id="BEHAV_ACC_02",
            customer_id="BEHAV_DEMO_02",
            account_type="SAVINGS",
            bank_name="ICICI Commercial Bank",
            currency="INR",
            country="IN",
            account_status="ACTIVE",
            current_balance=620000.0,
            is_joint=False,
            opened_date=NOW_UTC - timedelta(days=480),
            is_demo=False,
        ),
        Account(
            account_id="BEHAV_ACC_03A",
            customer_id="BEHAV_DEMO_03",
            account_type="CURRENT",
            bank_name="Axis Trade Bank",
            currency="INR",
            country="IN",
            account_status="ACTIVE",
            current_balance=1450000.0,
            is_joint=False,
            opened_date=NOW_UTC - timedelta(days=720),
            is_demo=False,
        ),
        Account(
            account_id="BEHAV_ACC_03B",
            customer_id="BEHAV_DEMO_03",
            account_type="CORPORATE",
            bank_name="Axis Trade Bank",
            currency="INR",
            country="IN",
            account_status="ACTIVE",
            current_balance=890000.0,
            is_joint=False,
            opened_date=NOW_UTC - timedelta(days=700),
            is_demo=False,
        ),
    ]

    ownerships = [
        AccountOwnership(
            ownership_id=f"OWN_{acc.account_id}_{acc.customer_id}",
            account_id=acc.account_id,
            customer_id=acc.customer_id,
            ownership_role="PRIMARY_HOLDER",
            ownership_percentage=100.0,
            is_demo=False,
        )
        for acc in accounts
    ]

    txns: list[Transaction] = []

    def add_tx(
        tid: str,
        acc_id: str,
        frm: str,
        to: str,
        amt: float,
        ts: datetime,
        tx_type: str,
        channel: str,
        purpose: str,
        dest_country: str = "IN",
        orig_country: str = "IN",
        cp: str | None = None,
        is_inflow: bool = False,
        meta: dict | None = None,
    ) -> None:
        txns.append(
            Transaction(
                txn_id=tid,
                account_id=acc_id,
                from_account_id=frm,
                to_account_id=to,
                amount=float(amt),
                currency="INR",
                txn_type="credit" if is_inflow else "debit",
                transaction_type=tx_type,
                channel=channel,
                status="SETTLED",
                country=dest_country if not is_inflow else orig_country,
                origin_country=orig_country,
                destination_country=dest_country,
                counterparty=cp or (frm if is_inflow else to),
                timestamp=ts,
                purpose=purpose,
                description=purpose,
                reference_id=f"REF_{tid}",
                source_system="BEHAVIOURAL_DEMO_SEED",
                is_demo=False,
                metadata_json=meta,
            )
        )

    # ── Profile 1: Consistent salaried individual (BEHAV_DEMO_01) ───────────────
    # Strictly prior baseline: -105d to -12d (32 settled txns)
    for m in range(3):
        add_tx(
            f"BEHAV_TXN_01_SAL_{m+1}",
            "BEHAV_ACC_01",
            "EXT_CORP_PAYROLL_IN",
            "BEHAV_ACC_01",
            145000.0,
            _ts(days_ago=74 - m * 30, hour_utc=10),
            "NEFT",
            "BANK_TRANSFER",
            "Monthly Salary Credit",
            is_inflow=True,
        )
        add_tx(
            f"BEHAV_TXN_01_RENT_{m+1}",
            "BEHAV_ACC_01",
            "BEHAV_ACC_01",
            "EXT_HOME_RENT_IN",
            28000.0,
            _ts(days_ago=72 - m * 30, hour_utc=11),
            "IMPS",
            "MOBILE",
            "Monthly Apartment Rent",
        )
    familiar_cps = ["EXT_CITY_GRID_IN", "EXT_LOCAL_MART_IN", "EXT_SIP_MF_IN", "EXT_TRANSIT_IN"]
    for i in range(26):
        days_back = 98 - i * 3.3
        cp = familiar_cps[i % len(familiar_cps)]
        amt = 4200.0 + (i % 4) * 1400.0
        add_tx(
            f"BEHAV_TXN_01_BASE_{i+1:02d}",
            "BEHAV_ACC_01",
            "BEHAV_ACC_01",
            cp,
            amt,
            _ts(days_ago=days_back, hour_utc=12 + (i % 4)),
            "UPI",
            "MOBILE",
            "Routine Household / SIP Payment",
        )
    # Alert-window normal activity (-3d to -2h): regular familiar household/SIP amounts
    add_tx(
        "BEHAV_TXN_01_CURR_01",
        "BEHAV_ACC_01",
        "BEHAV_ACC_01",
        "EXT_CITY_GRID_IN",
        4800.0,
        _ts(days_ago=2, hour_utc=12),
        "UPI",
        "MOBILE",
        "Monthly Electricity Bill",
    )
    add_tx(
        "BEHAV_TXN_01_CURR_02",
        "BEHAV_ACC_01",
        "BEHAV_ACC_01",
        "EXT_LOCAL_MART_IN",
        6200.0,
        _ts(days_ago=1, hour_utc=13),
        "UPI",
        "MOBILE",
        "Weekly Grocery Purchase",
    )
    add_tx(
        "BEHAV_TXN_01_CURR_03",
        "BEHAV_ACC_01",
        "BEHAV_ACC_01",
        "EXT_SIP_MF_IN",
        7500.0,
        _ts(hours_ago=2),
        "UPI",
        "MOBILE",
        "Systematic Investment Plan",
    )

    # ── Profile 2: Sudden volume, burst & new cross-border beneficiary (BEHAV_DEMO_02) ──
    # Strictly prior baseline: -100d to -12d (26 consistent low-value domestic txns)
    for m in range(3):
        add_tx(
            f"BEHAV_TXN_02_SAL_{m+1}",
            "BEHAV_ACC_02",
            "EXT_METRO_PAYROLL_IN",
            "BEHAV_ACC_02",
            95000.0,
            _ts(days_ago=98 - m * 30, hour_utc=9),
            "NEFT",
            "ONLINE",
            "Monthly Salary Credit",
            is_inflow=True,
        )
    for i in range(23):
        days_back = 96 - i * 3.6
        cp = "EXT_NAIR_FAMILY_IN" if i % 2 == 0 else "EXT_RETAIL_BILL_IN"
        amt = 6500.0 + (i % 5) * 1800.0
        add_tx(
            f"BEHAV_TXN_02_BASE_{i+1:02d}",
            "BEHAV_ACC_02",
            "BEHAV_ACC_02",
            cp,
            amt,
            _ts(days_ago=days_back, hour_utc=10 + (i % 5)),
            "UPI",
            "MOBILE",
            "Regular Family / Bill Transfer",
        )
    # Alert-window sudden surge (-18h to -1h): rapid split inflows + late-night large wire to new AE beneficiary
    for idx, amt in enumerate([19500.0, 19800.0, 19200.0, 19600.0]):
        add_tx(
            f"BEHAV_TXN_02_SURGE_IN_{idx+1}",
            "BEHAV_ACC_02",
            f"EXT_POOL_SRC_{idx+1}",
            "BEHAV_ACC_02",
            amt,
            _ts(hours_ago=18 - idx * 3),
            "IMPS",
            "ONLINE",
            "Rapid Unexplained Inbound Credit",
            is_inflow=True,
        )
    add_tx(
        "BEHAV_TXN_02_SURGE_OUT_FINAL",
        "BEHAV_ACC_02",
        "BEHAV_ACC_02",
        "EXT_AE_GOLD_TRD",
        285000.0,
        _ts(hours_ago=1),
        "WIRE",
        "WEB",
        "Urgent Overseas Bullion Remittance",
        dest_country="AE",
        orig_country="IN",
        meta={"beneficiary_customer_id": "EXT_ENTITY_AE_77"},
    )

    # ── Profile 3: Complex dormancy reactivation + new offshore pass-through (BEHAV_DEMO_03) ──
    # Prior baseline: -190d to -98d (24 settled domestic B2B txns, followed by >95d dormancy gap)
    for i in range(24):
        days_back = 190 - i * 4.0
        is_in = (i % 2 == 0)
        cp = "EXT_KISAN_MILLS_IN" if (i // 2) % 2 == 0 else "EXT_DECCAN_GRAIN_IN"
        amt = 54000.0 + (i % 4) * 11000.0
        add_tx(
            f"BEHAV_TXN_03_BASE_{i+1:02d}",
            "BEHAV_ACC_03A",
            cp if is_in else "BEHAV_ACC_03A",
            "BEHAV_ACC_03A" if is_in else cp,
            amt,
            _ts(days_ago=days_back, hour_utc=11 + (i % 4)),
            "NEFT",
            "ONLINE",
            "Routine Domestic Grain Trade",
            is_inflow=is_in,
        )
    # Alert-window dormant wake + multi-sender fan-in + internal consolidation + rapid SG offshore wire (-28h to -2h)
    for idx, amt in enumerate([245000.0, 250000.0, 245000.0]):
        add_tx(
            f"BEHAV_TXN_03_FANIN_{idx+1}",
            "BEHAV_ACC_03A",
            f"EXT_NEW_SYN_TRD_{idx+1}",
            "BEHAV_ACC_03A",
            amt,
            _ts(hours_ago=28 - idx * 4),
            "RTGS",
            "ONLINE",
            "Sudden Post-Dormancy Supplier Credit",
            is_inflow=True,
        )
    add_tx(
        "BEHAV_TXN_03_HOP_INT",
        "BEHAV_ACC_03A",
        "BEHAV_ACC_03A",
        "BEHAV_ACC_03B",
        725000.0,
        _ts(hours_ago=10),
        "INTERNAL_TRANSFER",
        "ONLINE",
        "Internal Liquidity Sweep",
        is_inflow=False,
    )
    add_tx(
        "BEHAV_TXN_03_WIRE_SG",
        "BEHAV_ACC_03B",
        "BEHAV_ACC_03B",
        "EXT_SG_HOLDINGS_PTE",
        710000.0,
        _ts(hours_ago=2),
        "WIRE",
        "BRANCH",
        "Rapid Offshore Consulting Transfer",
        dest_country="SG",
        orig_country="IN",
        meta={"beneficiary_customer_id": "EXT_ENTITY_SG_91"},
    )

    alerts = [
        AlertRecord(
            alert_id="ALT_BEHAV_01",
            customer_id="BEHAV_DEMO_01",
            account_id="BEHAV_ACC_01",
            source_system="BEHAVIOURAL_DEMO_SEED",
            upstream_category="PERIODIC_BEHAVIOUR_REVIEW",
            upstream_description="Baseline control: consistent salaried behaviour over 90+ days",
            status="OPEN",
            alert_timestamp=NOW_UTC,
            lookback_days=365,
            is_demo=False,
        ),
        AlertRecord(
            alert_id="ALT_BEHAV_02",
            customer_id="BEHAV_DEMO_02",
            account_id="BEHAV_ACC_02",
            source_system="BEHAVIOURAL_DEMO_SEED",
            upstream_category="VOLUME_BENEFICIARY_SURGE",
            upstream_description="Volume burst, late-night split credits & first-time AE wire after consistent ₹8K baseline",
            status="OPEN",
            alert_timestamp=NOW_UTC,
            lookback_days=365,
            is_demo=False,
        ),
        AlertRecord(
            alert_id="ALT_BEHAV_03",
            customer_id="BEHAV_DEMO_03",
            account_id="BEHAV_ACC_03A",
            source_system="BEHAVIOURAL_DEMO_SEED",
            upstream_category="DORMANCY_OFFSHORE_LAYERING",
            upstream_description="50+ day dormancy reactivation with 3-party fan-in and rapid SG pass-through wire",
            status="OPEN",
            alert_timestamp=NOW_UTC,
            lookback_days=365,
            is_demo=False,
        ),
    ]

    with SessionLocal() as session:
        # Remove only prior BEHAV_TXN_* rows cleanly without touching other DB data or case/audit FKs
        session.query(Transaction).filter(Transaction.txn_id.like("BEHAV_TXN_%")).delete(
            synchronize_session=False
        )
        session.flush()

        for c in customers:
            session.merge(c)
        session.flush()

        for a in accounts:
            session.merge(a)
        session.flush()

        for obj in [*kyc_records, *ownerships, *alerts]:
            session.merge(obj)
        session.flush()

        for tx in txns:
            session.add(tx)
        session.commit()

    return {
        "customers": [c.customer_id for c in customers],
        "accounts": [a.account_id for a in accounts],
        "transactions_seeded": len(txns),
        "alerts": [a.alert_id for a in alerts],
        "reference_time": NOW_UTC.isoformat(),
    }


if __name__ == "__main__":
    summary = seed_behavioural_demos()
    print("[BEHAVIOURAL DEMO SEED COMPLETE]", summary)
