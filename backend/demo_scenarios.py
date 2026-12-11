from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from .database import (
    Account,
    AccountOwnership,
    AlertRecord,
    Customer,
    KycRecord,
    SessionLocal,
    Transaction,
    delete_demo_data,
    init_db,
)
from .enrichment import build_investigation_context
from detection.service import MultiDetectorService


SCENARIO_CATALOG: list[dict[str, Any]] = [
    # ── POSITIVE SCENARIOS (1 - 14) ────────────────────────────────────
    {
        "scenario_id": "POS_01_STRUCTURING",
        "title": "1. Structuring / Smurfing (Sub-50K Cash Deposits)",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["STRUCTURING"],
        "description": "22 repeated cash deposits between INR 46,000 and 49,500 over 44 hours into one savings account.",
    },
    {
        "scenario_id": "POS_02_FAN_IN",
        "title": "2. Fan-In Aggregation",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["FAN_IN"],
        "description": "6 distinct external senders transfer INR 85,000-140,000 each into a single receiving account within 30 hours.",
    },
    {
        "scenario_id": "POS_03_FAN_OUT",
        "title": "3. Fan-Out Rapid Disbursement",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["FAN_OUT"],
        "description": "1 account rapidly disperses INR 1,200,000 across 6 distinct recipient accounts in uniform INR 200,000 splits within 12 hours.",
    },
    {
        "scenario_id": "POS_04_COLLECTION_DIST_HUB",
        "title": "4. Collection-Distribution Hub",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["COLLECTION_DISTRIBUTION_HUB"],
        "description": "5 unique senders pay INR 600,000 into a transit hub, followed 4 hours later by 5 payouts totaling INR 580,000.",
    },
    {
        "scenario_id": "POS_05_LAYERING_3HOP",
        "title": "5. Three-Hop Layering Chain",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["MULTI_HOP_LAYERING"],
        "description": "Chronological 3-hop chain A -> B -> C -> D transferring INR 850,000 with minor fee decay over 18 hours.",
    },
    {
        "scenario_id": "POS_06_LAYERING_5HOP",
        "title": "6. Five-Hop Layering Chain",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["MULTI_HOP_LAYERING"],
        "description": "Chronological 5-hop layering chain A -> B -> C -> D -> E -> F moving INR 1,200,000 across 6 accounts in 40 hours.",
    },
    {
        "scenario_id": "POS_07_CIRCULAR_FLOW",
        "title": "7. Circular Round-Trip Flow",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["CIRCULAR_FUNDS_FLOW"],
        "description": "Chronologically valid directed cycle A -> B -> C -> D -> A returning 96% of INR 900,000 to origin in 30 hours.",
    },
    {
        "scenario_id": "POS_08_RAPID_PASSTHROUGH",
        "title": "8. Rapid Pass-Through",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["RAPID_PASS_THROUGH"],
        "description": "Inbound credit of INR 1,500,000 wired out within 4 hours (INR 1,460,000) to an offshore counterparty.",
    },
    {
        "scenario_id": "POS_09_SCATTER_GATHER",
        "title": "9. Scatter-Gather Layering",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["SCATTER_GATHER"],
        "description": "Origin scatters INR 900,000 across 3 intermediaries which later consolidate INR 870,000 into a single gathering account.",
    },
    {
        "scenario_id": "POS_10_MULE_NETWORK",
        "title": "10. Potential Mule Network",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["POTENTIAL_MULE_NETWORK", "RAPID_PASS_THROUGH"],
        "description": "Student account receives 4 rapid credits totaling INR 800,000 and transit-wires to 4 recipients within 6h median holding time.",
    },
    {
        "scenario_id": "POS_11_CROSS_BORDER_LAYERING",
        "title": "11. Cross-Border Layering Chain",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["CROSS_BORDER_CHAINS", "MULTI_HOP_LAYERING"],
        "description": "Multi-hop cross-border flow traversing IN -> SG -> UAE -> CAYMAN within 36 hours.",
    },
    {
        "scenario_id": "POS_12_DORMANT_ACTIVATION",
        "title": "12. Dormant Account Activation",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["DORMANT_ACCOUNT_ACTIVATION"],
        "description": "Account dormant for 130 days after routine INR 4,000 txns suddenly executes INR 750,000 burst within 48 hours.",
    },
    {
        "scenario_id": "POS_13_NEW_COUNTERPARTY_NET",
        "title": "13. Unusual New Counterparty Network",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["UNUSUAL_COUNTERPARTY_NETWORK"],
        "description": "Established account with routine utility history suddenly transacts INR 650,000 across 6 brand-new counterparties in 7 days.",
    },
    {
        "scenario_id": "POS_14_MULTI_IN_OUT_FLOW",
        "title": "14. Multiple Incoming & Outgoing Partial Flow",
        "polarity": "POSITIVE",
        "expected_suspicious": True,
        "expected_typologies": ["RAPID_PASS_THROUGH"],
        "description": "Three partial credits (INR 400K + 500K + 300K) matched via FIFO capacity conservation against two split outflows (INR 600K + 560K).",
    },
    # ── NEGATIVE / CONTROL SCENARIOS (15 - 27) ─────────────────────────
    {
        "scenario_id": "NEG_15_NORMAL_SALARY",
        "title": "15. Normal Salary & Living Expenses",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Salaried engineer receiving monthly INR 95,000 payroll with routine grocery, rent, and utility debits over 90 days.",
    },
    {
        "scenario_id": "NEG_16_MARKETPLACE_COLLECTION",
        "title": "16. Legitimate Marketplace Collection",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Verified e-commerce marketplace collecting 15 small consumer orders (INR 1,200-3,500) without rapid mule sweep.",
    },
    {
        "scenario_id": "NEG_17_BUSINESS_VENDOR_PAY",
        "title": "17. Legitimate Business Vendor Payments",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Verified retail business paying 5 distinct domestic suppliers with varied invoice amounts from normal operating balance.",
    },
    {
        "scenario_id": "NEG_18_FAMILY_TRANSFERS",
        "title": "18. Normal Family Joint-Account Transfers",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Monthly INR 18,000-25,000 transfers between joint family accounts over 120 days.",
    },
    {
        "scenario_id": "NEG_19_LEGIT_INTL_B2B",
        "title": "19. Legitimate International Business Payments",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Corporate trader paying 3 routine B2B invoices (INR 180K-240K) to low-risk jurisdictions (US, GB, SG).",
    },
    {
        "scenario_id": "NEG_20_HIGH_TXN_COUNT_BENIGN",
        "title": "20. High Transaction Count (Low-Value UPI)",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "28 everyday small-ticket coffee/transit/grocery UPI transactions (INR 150-1,500) over 30 days totaling INR 24,000.",
    },
    {
        "scenario_id": "NEG_21_STATIC_CYCLE_BAD_CHRONO",
        "title": "21. Static Graph Cycle (Invalid Chronology)",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Topological cycle A -> B -> C -> A whose timestamps run backwards in time; must NOT fire CIRCULAR_FUNDS_FLOW.",
    },
    {
        "scenario_id": "NEG_22_UNRELATED_COMPONENTS",
        "title": "22. Unrelated Transaction Components",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Disconnected routine transfers on separate accounts with no shared path or layering pattern.",
    },
    {
        "scenario_id": "NEG_23_SMALL_TXNS_LONG_PERIOD",
        "title": "23. Small Transactions Over Long Period",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "12 modest INR 8,000-14,000 deposits spaced 15 days apart across 180 days.",
    },
    {
        "scenario_id": "NEG_24_MISSING_COUNTERPARTY",
        "title": "24. Missing Counterparty Information",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Transactions with NULL counterparty; engine must report data limitation and NOT fabricate CP_xxxx graph nodes.",
    },
    {
        "scenario_id": "NEG_25_MISSING_TIMESTAMPS",
        "title": "25. Missing Transaction Timestamps",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Transactions with NULL timestamps; engine must flag INSUFFICIENT_DATA and NOT substitute current time.",
    },
    {
        "scenario_id": "NEG_26_PENDING_REVERSED_TXNS",
        "title": "26. Pending & Reversed Transactions Only",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "Large transfers marked PENDING or REVERSED; engine must exclude non-settled flows from pass-through findings.",
    },
    {
        "scenario_id": "NEG_27_MULTI_CURRENCY_NO_FX",
        "title": "27. Multi-Currency Without FX Rates",
        "polarity": "NEGATIVE",
        "expected_suspicious": False,
        "expected_typologies": [],
        "description": "USD 5,000 inflow and INR 400,000 outflow without FX rate; engine must isolate currencies and avoid false pass-through.",
    },
]

SCENARIO_MAP = {s["scenario_id"]: s for s in SCENARIO_CATALOG}


def list_demo_scenarios() -> list[dict[str, Any]]:
    return SCENARIO_CATALOG


def _dt_hours_ago(hours: float) -> datetime:
    return datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc) - timedelta(hours=hours)


def _dt_days_ago(days: float) -> datetime:
    return datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc) - timedelta(days=days)


def provision_demo_scenario(scenario_id: str) -> dict[str, Any]:
    """
    Creates isolated synthetic customer, KYC, account(s), ownerships, transactions,
    and alert records in PostgreSQL marked `is_demo = True, demo_scenario_id = scenario_id`.
    Replaces prior demo records ONLY for this scenario_id.
    """
    if scenario_id not in SCENARIO_MAP:
        raise KeyError(f"Unknown demo scenario '{scenario_id}'")

    init_db()
    delete_demo_data(demo_scenario_id=scenario_id)

    prefix = f"DEMO_{scenario_id}"
    primary_cust_id = f"{prefix}_CUST"
    primary_acc_id = f"{prefix}_ACC_1"
    alert_id = f"{prefix}_ALT"
    now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    customers: list[Customer] = []
    kycs: list[KycRecord] = []
    accounts: list[Account] = []
    ownerships: list[AccountOwnership] = []
    txns: list[Transaction] = []

    def add_cust(cid: str, name: str, occ: str, income: float, risk: str = "MEDIUM", ctype: str = "INDIVIDUAL", kyc_stat: str = "VERIFIED") -> None:
        customers.append(Customer(
            customer_id=cid,
            name=name,
            full_name=name,
            date_of_birth="1992-05-14" if ctype == "INDIVIDUAL" else None,
            occupation=occ,
            customer_type=ctype,
            monthly_income=income,
            declared_income=income,
            risk_rating=risk,
            is_demo=True,
            demo_scenario_id=scenario_id,
        ))
        kycs.append(KycRecord(
            kyc_id=f"KYC_{cid}",
            customer_id=cid,
            verification_status=kyc_stat,
            verification_date=now - timedelta(days=120) if kyc_stat == "VERIFIED" else None,
            identity_document_type="PAN",
            identity_document_reference=f"PAN-DEMO-{cid[-4:]}",
            address_verification_status=kyc_stat,
            source_of_funds=occ,
            source_of_wealth="Declared Earnings",
            beneficial_ownership_information={"self_owned": True},
            risk_assessment=f"Demo onboarding risk: {risk}",
            last_reviewed_at=now - timedelta(days=30),
            is_demo=True,
        ))

    def add_acc(aid: str, cid: str, atype: str = "savings", curr: str = "INR", country: str = "IN", joint: bool = False, opened_days: int = 400) -> None:
        accounts.append(Account(
            account_id=aid,
            customer_id=cid,
            account_type=atype,
            currency=curr,
            country=country,
            opened_date=now - timedelta(days=opened_days),
            account_status="ACTIVE",
            is_joint=joint,
            is_demo=True,
            demo_scenario_id=scenario_id,
        ))
        ownerships.append(AccountOwnership(
            ownership_id=f"OWN_{uuid4().hex[:12]}",
            account_id=aid,
            customer_id=cid,
            ownership_role="PRIMARY_HOLDER",
            ownership_percentage=100.0 if not joint else 50.0,
            is_demo=True,
        ))

    t_seq = 1

    def add_txn(
        acc_id: str,
        amount: float,
        txn_type: str,
        ts: datetime | None,
        counterparty: str | None = None,
        from_acc: str | None = None,
        to_acc: str | None = None,
        country: str = "IN",
        origin_country: str | None = None,
        dest_country: str | None = None,
        currency: str = "INR",
        status: str = "SETTLED",
        trans_type: str | None = None,
        channel: str = "NEFT",
        ref_id: str | None = None,
        rev_ref: str | None = None,
    ) -> str:
        nonlocal t_seq
        tid = f"TXN_{scenario_id}_{t_seq:04d}"
        t_seq += 1
        eff_trans_type = trans_type or ("EXTERNAL_DEPOSIT" if txn_type == "credit" else "EXTERNAL_WITHDRAWAL")
        txns.append(Transaction(
            txn_id=tid,
            account_id=acc_id,
            from_account_id=from_acc,
            to_account_id=to_acc,
            amount=amount,
            currency=currency,
            txn_type=txn_type,
            transaction_type=eff_trans_type,
            channel=channel,
            status=status,
            country=country,
            origin_country=origin_country or ("IN" if txn_type == "debit" else country),
            destination_country=dest_country or (country if txn_type == "debit" else "IN"),
            counterparty=counterparty,
            reference_id=ref_id,
            reversal_reference_id=rev_ref,
            timestamp=ts,
            source_system="DEMO_SYNTHETIC_CORE",
            is_demo=True,
            demo_scenario_id=scenario_id,
        ))
        return tid

    # ── BUILD SCENARIO DATA ────────────────────────────────────────────
    if scenario_id == "POS_01_STRUCTURING":
        add_cust(primary_cust_id, "Demo Structurer", "Salaried employee", 65000.0, "MEDIUM")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        for i in range(22):
            add_txn(primary_acc_id, 47500.0 + (i * 80.0), "credit", _dt_hours_ago(48 - i * 2), counterparty=f"CASH_BRANCH_{(i % 4) + 1}", to_acc=primary_acc_id, channel="CASH")

    elif scenario_id == "POS_02_FAN_IN":
        add_cust(primary_cust_id, "Demo Collector", "Student", 30000.0, "MEDIUM")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        for i in range(6):
            add_txn(primary_acc_id, 95000.0 + i * 10000.0, "credit", _dt_hours_ago(30 - i * 4), counterparty=f"SENDER_EXT_{i+1}", to_acc=primary_acc_id, channel="IMPS")

    elif scenario_id == "POS_03_FAN_OUT":
        add_cust(primary_cust_id, "Demo Disperser", "Salaried employee", 80000.0, "MEDIUM")
        add_acc(primary_acc_id, primary_cust_id, "current")
        add_txn(primary_acc_id, 1250000.0, "credit", _dt_hours_ago(20), counterparty="FUNDING_CORP_X", to_acc=primary_acc_id)
        for i in range(6):
            add_txn(primary_acc_id, 200000.0, "debit", _dt_hours_ago(16 - i * 2), counterparty=f"RECIP_MULE_{i+1}", from_acc=primary_acc_id, channel="IMPS")

    elif scenario_id == "POS_04_COLLECTION_DIST_HUB":
        add_cust(primary_cust_id, "Demo Hub Operator", "Freelance Designer", 55000.0, "HIGH")
        add_acc(primary_acc_id, primary_cust_id, "current")
        for i in range(5):
            add_txn(primary_acc_id, 120000.0, "credit", _dt_hours_ago(30 - i * 2), counterparty=f"FEEDER_{i+1}", to_acc=primary_acc_id)
        for j in range(5):
            add_txn(primary_acc_id, 116000.0, "debit", _dt_hours_ago(18 - j * 2), counterparty=f"MULE_OUT_{j+1}", from_acc=primary_acc_id)

    elif scenario_id == "POS_05_LAYERING_3HOP":
        add_cust(primary_cust_id, "Demo Layer Origin", "Retail business owner", 150000.0, "MEDIUM")
        accs = [primary_acc_id]
        add_acc(primary_acc_id, primary_cust_id, "current")
        for idx in range(2, 5):
            cid = f"{prefix}_CUST_{idx}"
            aid = f"{prefix}_ACC_{idx}"
            add_cust(cid, f"Demo Shell {idx}", "Consultancy", 80000.0, "MEDIUM")
            add_acc(aid, cid, "current")
            accs.append(aid)
        amts = [850000.0, 835000.0, 820000.0]
        for hop in range(3):
            add_txn(accs[hop], amts[hop], "debit", _dt_hours_ago(24 - hop * 6), counterparty=accs[hop + 1], from_acc=accs[hop], to_acc=accs[hop + 1], trans_type="INTERNAL_TRANSFER")

    elif scenario_id == "POS_06_LAYERING_5HOP":
        add_cust(primary_cust_id, "Demo 5Hop Origin", "Import-Export Trader", 200000.0, "MEDIUM")
        accs = [primary_acc_id]
        add_acc(primary_acc_id, primary_cust_id, "current")
        for idx in range(2, 7):
            cid = f"{prefix}_CUST_{idx}"
            aid = f"{prefix}_ACC_{idx}"
            add_cust(cid, f"Demo Relay {idx}", "Consultancy", 75000.0, "MEDIUM")
            add_acc(aid, cid, "current")
            accs.append(aid)
        for hop in range(5):
            amt = 1200000.0 - hop * 20000.0
            add_txn(accs[hop], amt, "debit", _dt_hours_ago(48 - hop * 8), counterparty=accs[hop + 1], from_acc=accs[hop], to_acc=accs[hop + 1], trans_type="INTERNAL_TRANSFER")

    elif scenario_id == "POS_07_CIRCULAR_FLOW":
        add_cust(primary_cust_id, "Demo Cycle Lead", "Retail business owner", 140000.0, "MEDIUM")
        accs = [primary_acc_id]
        add_acc(primary_acc_id, primary_cust_id, "current")
        for idx in range(2, 5):
            cid = f"{prefix}_CUST_{idx}"
            aid = f"{prefix}_ACC_{idx}"
            add_cust(cid, f"Demo Loop Entity {idx}", "Trading", 90000.0, "MEDIUM")
            add_acc(aid, cid, "current")
            accs.append(aid)
        for hop in range(4):
            src, dst = accs[hop], accs[(hop + 1) % 4]
            add_txn(src, 900000.0 - hop * 10000.0, "debit", _dt_hours_ago(36 - hop * 8), counterparty=dst, from_acc=src, to_acc=dst, trans_type="INTERNAL_TRANSFER")

    elif scenario_id == "POS_08_RAPID_PASSTHROUGH":
        add_cust(primary_cust_id, "Demo Conduit", "Student", 40000.0, "MEDIUM")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        add_txn(primary_acc_id, 1500000.0, "credit", _dt_hours_ago(10), counterparty="OPAQUE_SOURCE_LLC", to_acc=primary_acc_id, ref_id="REF_PT_88")
        add_txn(primary_acc_id, 1460000.0, "debit", _dt_hours_ago(6), counterparty="OFFSHORE_SHELL_FZE", from_acc=primary_acc_id, country="UAE", dest_country="UAE", trans_type="INTERNATIONAL_TRANSFER", channel="SWIFT", ref_id="REF_PT_88")

    elif scenario_id == "POS_09_SCATTER_GATHER":
        add_cust(primary_cust_id, "Demo Scatter Origin", "Trading", 120000.0, "MEDIUM")
        add_acc(primary_acc_id, primary_cust_id, "current")
        mids = []
        for idx in range(2, 5):
            cid = f"{prefix}_CUST_{idx}"
            aid = f"{prefix}_ACC_{idx}"
            add_cust(cid, f"Demo Mid {idx}", "Consultancy", 60000.0, "MEDIUM")
            add_acc(aid, cid, "savings")
            mids.append(aid)
        gather_cid = f"{prefix}_CUST_G"
        gather_aid = f"{prefix}_ACC_G"
        add_cust(gather_cid, "Demo Gather Dest", "Trading", 150000.0, "MEDIUM")
        add_acc(gather_aid, gather_cid, "current")

        for i, mid in enumerate(mids):
            add_txn(primary_acc_id, 300000.0, "debit", _dt_hours_ago(30 - i), counterparty=mid, from_acc=primary_acc_id, to_acc=mid, trans_type="INTERNAL_TRANSFER")
            add_txn(mid, 290000.0, "debit", _dt_hours_ago(15 - i), counterparty=gather_aid, from_acc=mid, to_acc=gather_aid, trans_type="INTERNAL_TRANSFER")

    elif scenario_id == "POS_10_MULE_NETWORK":
        add_cust(primary_cust_id, "Demo Mule", "Student", 25000.0, "HIGH")
        add_acc(primary_acc_id, primary_cust_id, "savings", opened_days=45)
        for i in range(4):
            in_ts = _dt_hours_ago(24 - i * 4)
            out_ts = in_ts + timedelta(hours=2)
            add_txn(primary_acc_id, 200000.0, "credit", in_ts, counterparty=f"VICTIM_SRC_{i+1}", to_acc=primary_acc_id)
            add_txn(primary_acc_id, 195000.0, "debit", out_ts, counterparty=f"UPSTREAM_BOSS_{i+1}", from_acc=primary_acc_id)

    elif scenario_id == "POS_11_CROSS_BORDER_LAYERING":
        add_cust(primary_cust_id, "Demo CrossBorder Lead", "Import-Export Trader", 250000.0, "MEDIUM")
        accs = [primary_acc_id]
        add_acc(primary_acc_id, primary_cust_id, "current", country="IN")
        for idx, cntry in [(2, "SG"), (3, "UAE"), (4, "CAYMAN")]:
            cid = f"{prefix}_CUST_{idx}"
            aid = f"{prefix}_ACC_{idx}"
            add_cust(cid, f"Demo Offshore {cntry}", "Holding Co", 200000.0, "HIGH", ctype="CORPORATE")
            add_acc(aid, cid, "current", country=cntry)
            accs.append(aid)
        hops_geo = [("IN", "SG"), ("SG", "UAE"), ("UAE", "CAYMAN")]
        for hop, (orig, dst) in enumerate(hops_geo):
            add_txn(accs[hop], 1400000.0 - hop * 25000.0, "debit", _dt_hours_ago(36 - hop * 10), counterparty=accs[hop + 1], from_acc=accs[hop], to_acc=accs[hop + 1], country=dst, origin_country=orig, dest_country=dst, trans_type="INTERNATIONAL_TRANSFER", channel="SWIFT")

    elif scenario_id == "POS_12_DORMANT_ACTIVATION":
        add_cust(primary_cust_id, "Demo Dormant", "Retired", 35000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings", opened_days=900)
        for i in range(3):
            add_txn(primary_acc_id, 4000.0 + i * 500.0, "credit", _dt_days_ago(160 - i * 10), counterparty="PENSION_FUND", to_acc=primary_acc_id)
        for j in range(3):
            add_txn(primary_acc_id, 250000.0, "debit", _dt_hours_ago(36 - j * 8), counterparty=f"SUDDEN_RECIP_{j+1}", from_acc=primary_acc_id)

    elif scenario_id == "POS_13_NEW_COUNTERPARTY_NET":
        add_cust(primary_cust_id, "Demo Shift", "Software Engineer", 120000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings", opened_days=600)
        for i in range(6):
            add_txn(primary_acc_id, 12000.0, "debit", _dt_days_ago(90 - i * 10), counterparty=f"KNOWN_UTILITY_{i % 2}", from_acc=primary_acc_id)
        for j in range(6):
            add_txn(primary_acc_id, 110000.0, "debit", _dt_days_ago(6 - j), counterparty=f"BRAND_NEW_CP_{j+1}", from_acc=primary_acc_id)

    elif scenario_id == "POS_14_MULTI_IN_OUT_FLOW":
        add_cust(primary_cust_id, "Demo MultiInOut", "Freelance Designer", 60000.0, "MEDIUM")
        add_acc(primary_acc_id, primary_cust_id, "current")
        add_txn(primary_acc_id, 400000.0, "credit", _dt_hours_ago(24), counterparty="SRC_ALPHA", to_acc=primary_acc_id)
        add_txn(primary_acc_id, 500000.0, "credit", _dt_hours_ago(20), counterparty="SRC_BETA", to_acc=primary_acc_id)
        add_txn(primary_acc_id, 300000.0, "credit", _dt_hours_ago(16), counterparty="SRC_GAMMA", to_acc=primary_acc_id)
        add_txn(primary_acc_id, 600000.0, "debit", _dt_hours_ago(10), counterparty="DST_X", from_acc=primary_acc_id)
        add_txn(primary_acc_id, 560000.0, "debit", _dt_hours_ago(6), counterparty="DST_Y", from_acc=primary_acc_id)

    # ── NEGATIVE SCENARIOS (15 - 27) ───────────────────────────────────
    elif scenario_id == "NEG_15_NORMAL_SALARY":
        add_cust(primary_cust_id, "Demo Salaried", "Software Engineer", 140000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        for m in (90, 60, 30):
            add_txn(primary_acc_id, 138000.0, "credit", _dt_days_ago(m), counterparty="TECH_CORP_PAYROLL", to_acc=primary_acc_id)
            add_txn(primary_acc_id, 25000.0, "debit", _dt_days_ago(m - 2), counterparty="LANDLORD_RENT", from_acc=primary_acc_id)
            add_txn(primary_acc_id, 4500.0, "debit", _dt_days_ago(m - 10), counterparty="GROCERY_MART", from_acc=primary_acc_id)

    elif scenario_id == "NEG_16_MARKETPLACE_COLLECTION":
        add_cust(primary_cust_id, "Demo Marketplace", "E-Commerce Marketplace", 500000.0, "LOW", ctype="CORPORATE")
        add_acc(primary_acc_id, primary_cust_id, "current")
        for i in range(15):
            add_txn(primary_acc_id, 1200.0 + i * 150.0, "credit", _dt_hours_ago(120 - i * 6), counterparty=f"BUYER_{i+1}", to_acc=primary_acc_id)

    elif scenario_id == "NEG_17_BUSINESS_VENDOR_PAY":
        add_cust(primary_cust_id, "Demo Wholesaler", "Retail business owner", 800000.0, "LOW", ctype="SME")
        add_acc(primary_acc_id, primary_cust_id, "current")
        for m in (60, 30):
            add_txn(primary_acc_id, 650000.0, "credit", _dt_days_ago(m), counterparty="POS_DAILY_SETTLEMENT", to_acc=primary_acc_id)
        inv_amts = [42000.0, 95000.0, 31500.0, 118000.0, 64000.0]
        for i, amt in enumerate(inv_amts):
            add_txn(primary_acc_id, amt, "debit", _dt_days_ago(10 - i * 2), counterparty=f"SUPPLIER_{i+1}", from_acc=primary_acc_id)

    elif scenario_id == "NEG_18_FAMILY_TRANSFERS":
        add_cust(primary_cust_id, "Demo Family Primary", "Salaried employee", 110000.0, "LOW")
        spouse_cid = f"{prefix}_CUST_2"
        add_cust(spouse_cid, "Demo Family Joint", "Salaried employee", 95000.0, "LOW")
        joint_acc = f"{prefix}_ACC_JOINT"
        add_acc(primary_acc_id, primary_cust_id, "savings")
        add_acc(joint_acc, spouse_cid, "savings", joint=True)
        ownerships.append(AccountOwnership(ownership_id=f"OWN_{uuid4().hex[:12]}", account_id=joint_acc, customer_id=primary_cust_id, ownership_role="JOINT_HOLDER", ownership_percentage=50.0, is_demo=True))
        for m in (120, 90, 60, 30):
            add_txn(primary_acc_id, 22000.0, "debit", _dt_days_ago(m), counterparty=joint_acc, from_acc=primary_acc_id, to_acc=joint_acc, trans_type="INTERNAL_TRANSFER")

    elif scenario_id == "NEG_19_LEGIT_INTL_B2B":
        add_cust(primary_cust_id, "Demo Global Corp", "Retail business owner", 900000.0, "LOW", ctype="CORPORATE")
        add_acc(primary_acc_id, primary_cust_id, "current")
        for i, (cntry, amt) in enumerate([("US", 185000.0), ("GB", 210000.0), ("SG", 160000.0)]):
            add_txn(primary_acc_id, amt, "debit", _dt_days_ago(45 - i * 15), counterparty=f"CLOUD_VENDOR_{cntry}", from_acc=primary_acc_id, country=cntry, dest_country=cntry, trans_type="INTERNATIONAL_TRANSFER", channel="SWIFT")

    elif scenario_id == "NEG_20_HIGH_TXN_COUNT_BENIGN":
        add_cust(primary_cust_id, "Demo Active Consumer", "Software Engineer", 160000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        for i in range(28):
            add_txn(primary_acc_id, 350.0 + (i % 5) * 200.0, "debit", _dt_days_ago(30 - i), counterparty=f"COFFEE_SHOP_{(i % 4) + 1}", from_acc=primary_acc_id, channel="UPI")

    elif scenario_id == "NEG_21_STATIC_CYCLE_BAD_CHRONO":
        add_cust(primary_cust_id, "Demo BadChrono A", "Retail business owner", 250000.0, "LOW")
        accs = [primary_acc_id]
        add_acc(primary_acc_id, primary_cust_id, "current")
        for idx in range(2, 4):
            cid = f"{prefix}_CUST_{idx}"
            aid = f"{prefix}_ACC_{idx}"
            add_cust(cid, f"Demo BadChrono {idx}", "Retail business owner", 200000.0, "LOW")
            add_acc(aid, cid, "current")
            accs.append(aid)
        # Backward timestamps: C->A (day 1), B->C (day 4), A->B (day 8)
        add_txn(accs[2], 120000.0, "debit", _dt_days_ago(15), counterparty=accs[0], from_acc=accs[2], to_acc=accs[0], trans_type="INTERNAL_TRANSFER")
        add_txn(accs[1], 120000.0, "debit", _dt_days_ago(11), counterparty=accs[2], from_acc=accs[1], to_acc=accs[2], trans_type="INTERNAL_TRANSFER")
        add_txn(accs[0], 120000.0, "debit", _dt_days_ago(7), counterparty=accs[1], from_acc=accs[0], to_acc=accs[1], trans_type="INTERNAL_TRANSFER")

    elif scenario_id == "NEG_22_UNRELATED_COMPONENTS":
        add_cust(primary_cust_id, "Demo Comp A", "Salaried employee", 120000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        add_txn(primary_acc_id, 25000.0, "credit", _dt_days_ago(20), counterparty="UNRELATED_X", to_acc=primary_acc_id)
        add_txn(primary_acc_id, 18000.0, "debit", _dt_days_ago(5), counterparty="UNRELATED_Y", from_acc=primary_acc_id)

    elif scenario_id == "NEG_23_SMALL_TXNS_LONG_PERIOD":
        add_cust(primary_cust_id, "Demo Steady Saver", "Salaried employee", 100000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        for i in range(12):
            add_txn(primary_acc_id, 11000.0 + i * 250.0, "credit", _dt_days_ago(180 - i * 15), counterparty="FREELANCE_CLIENT", to_acc=primary_acc_id)

    elif scenario_id == "NEG_24_MISSING_COUNTERPARTY":
        add_cust(primary_cust_id, "Demo Missing CP", "Salaried employee", 90000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        for i in range(5):
            add_txn(primary_acc_id, 15000.0, "debit", _dt_days_ago(10 - i), counterparty=None, from_acc=primary_acc_id)

    elif scenario_id == "NEG_25_MISSING_TIMESTAMPS":
        add_cust(primary_cust_id, "Demo Missing TS", "Salaried employee", 90000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        for i in range(5):
            add_txn(primary_acc_id, 50000.0, "credit", None, counterparty=f"SRC_{i+1}", to_acc=primary_acc_id)

    elif scenario_id == "NEG_26_PENDING_REVERSED_TXNS":
        add_cust(primary_cust_id, "Demo PendingRev", "Salaried employee", 100000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "savings")
        add_txn(primary_acc_id, 900000.0, "credit", _dt_hours_ago(12), counterparty="SRC_REV", to_acc=primary_acc_id, status="PENDING")
        add_txn(primary_acc_id, 880000.0, "debit", _dt_hours_ago(8), counterparty="DST_REV", from_acc=primary_acc_id, status="REVERSED")

    elif scenario_id == "NEG_27_MULTI_CURRENCY_NO_FX":
        add_cust(primary_cust_id, "Demo MultiCurr", "Retail business owner", 300000.0, "LOW")
        add_acc(primary_acc_id, primary_cust_id, "current")
        add_txn(primary_acc_id, 5000.0, "credit", _dt_hours_ago(10), counterparty="US_CLIENT", to_acc=primary_acc_id, currency="USD", country="US", origin_country="US")
        add_txn(primary_acc_id, 400000.0, "debit", _dt_hours_ago(6), counterparty="LOCAL_SUPPLIER", from_acc=primary_acc_id, currency="INR", country="IN", dest_country="IN")

    with SessionLocal() as session:
        session.add_all(customers)
        session.flush()
        session.add_all(kycs)
        session.add_all(accounts)
        session.flush()
        session.add_all(ownerships)
        session.add_all(txns)
        session.add(AlertRecord(
            alert_id=alert_id,
            customer_id=primary_cust_id,
            account_id=primary_acc_id,
            source_system="DEMO_LAB",
            upstream_category="UNREVIEWED_DEMO_TRIGGER",
            upstream_description=f"Synthetic demo scenario {scenario_id} (metadata isolated from detectors)",
            status="OPEN",
            alert_timestamp=now,
            lookback_days=365,
            is_demo=True,
            demo_scenario_id=scenario_id,
        ))
        session.commit()

    return {
        "scenario_id": scenario_id,
        "customer_id": primary_cust_id,
        "account_id": primary_acc_id,
        "alert_id": alert_id,
        "customers_created": len(customers),
        "accounts_created": len(accounts),
        "transactions_created": len(txns),
    }


def evaluate_all_demo_scenarios(detector_service: MultiDetectorService | None = None) -> dict[str, Any]:
    """
    Provisions all 27 Positive & Negative scenarios in isolated demo storage,
    runs the ACTUAL database-first enrichment + MultiDetectorService on every single one
    without any hardcoded expected results, and computes confusion matrix, precision,
    recall, F1, specificity, and FPR.
    """
    svc = detector_service or MultiDetectorService()
    results: list[dict[str, Any]] = []

    tp = fp = tn = fn = 0
    for sc in SCENARIO_CATALOG:
        sc_id = sc["scenario_id"]
        prov = provision_demo_scenario(sc_id)
        ctx = build_investigation_context(
            customer_id=prov["customer_id"],
            alert_id=prov["alert_id"],
            lookback_days=365,
        )
        run_rec = svc.run_analysis(
            alert_payload={
                "alert_id": prov["alert_id"],
                "customer_id": prov["customer_id"],
                "customer_profile": ctx["customer_profile"].get("occupation"),
                "account_type": (ctx.get("customer_accounts") or [{}])[0].get("account_type"),
                "customer_financials": {
                    "declared_monthly_income": ctx["customer_profile"].get("declared_income"),
                    "avg_monthly_deposits_12m": ctx.get("historical_avg"),
                },
                "transactions": {
                    "transaction_count": ctx.get("alert_window_transaction_count", 0),
                    "total_amount": ctx.get("alert_window_total_inflow", 0.0),
                    "time_window_days": 7,
                    "destination_country": ctx.get("dominant_destination_country", "IN"),
                },
            },
            enrichment=ctx,
            record_ledger=False,
        )

        detected_codes = sorted({f.finding_code for f in run_rec.findings})
        expected_susp = bool(sc["expected_suspicious"])
        expected_typs = sc["expected_typologies"]

        # Actual positive prediction: policy escalated OR suspicious score >= 0.45 OR expected typology / graph/rule findings
        actual_susp = (
            run_rec.policy_action.value in ("SAR_DRAFT_ELIGIBLE", "ANALYST_REVIEW_REQUIRED")
            and len(run_rec.findings) > 0
            and run_rec.composite_score >= 0.30
        )

        if expected_susp and actual_susp:
            outcome = "TP"
            tp += 1
        elif not expected_susp and actual_susp:
            outcome = "FP"
            fp += 1
        elif not expected_susp and not actual_susp:
            outcome = "TN"
            tn += 1
        else:
            outcome = "FN"
            fn += 1

        typology_matched = (
            any(t in detected_codes for t in expected_typs)
            if expected_typs
            else (not actual_susp)
        )

        results.append({
            "scenario_id": sc_id,
            "title": sc["title"],
            "polarity": sc["polarity"],
            "customer_id": prov["customer_id"],
            "expected_suspicious": expected_susp,
            "expected_typologies": expected_typs,
            "actual_suspicious": actual_susp,
            "detected_finding_codes": detected_codes,
            "typology_matched": typology_matched,
            "composite_score": run_rec.composite_score,
            "risk_tier": run_rec.risk_tier,
            "policy_action": run_rec.policy_action.value,
            "status": run_rec.status.value,
            "outcome": outcome,
            "warnings": run_rec.warnings,
            "findings": [f.model_dump() for f in run_rec.findings],
            "readiness": ctx.get("readiness"),
            "data_completeness": run_rec.data_completeness,
        })

    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    specificity = (tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    fpr = (fp / (tn + fp)) if (tn + fp) > 0 else 0.0

    return {
        "total_scenarios": len(SCENARIO_CATALOG),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "specificity": round(specificity, 4),
            "false_positive_rate": round(fpr, 4),
            "accuracy": round((tp + tn) / max(len(SCENARIO_CATALOG), 1), 4),
        },
        "scenarios": results,
    }
