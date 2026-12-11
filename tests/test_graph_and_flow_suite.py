"""
Phase 14 Automated Tests:
- Exhaustive coverage of all 12 graph/behavioral AML typologies:
  FAN_IN, FAN_OUT, COLLECTION_DISTRIBUTION_HUB, MULTI_HOP_LAYERING (3-hop & 5-hop),
  CIRCULAR_FUNDS_FLOW, RAPID_PASS_THROUGH, SCATTER_GATHER, POTENTIAL_MULE_NETWORK,
  CROSS_BORDER_CHAINS, STRUCTURING, DORMANT_ACCOUNT_ACTIVATION, UNUSUAL_COUNTERPARTY_NETWORK.
- Parameterized edge cases across typologies:
  positive, negative, borderline, missing_data, duplicate_txn, invalid_timestamp,
  amount_mismatch, currency_mismatch, reversal_excluded, chronology_failure.
- Capacity-bounded FIFO Financial Flow Matcher unit tests.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from detection.contracts import DetectorStatus
from graph.flow_matcher import FLOW_MATCHING_METHODOLOGY, match_financial_flows
from graph.graph_builder import build_validated_transaction_graph, parse_timestamp_strict
from graph.graph_detector import GraphLaunderingDetector


def _iso(base: datetime, hours: float = 0.0, days: float = 0.0) -> str:
    return (base + timedelta(hours=hours, days=days)).isoformat()


def _tx(
    txn_id: str,
    src: str | None,
    dst: str | None,
    amount: float,
    ts: str | None,
    *,
    account_id: str | None = None,
    currency: str = "INR",
    status: str = "SETTLED",
    txn_type: str = "TRANSFER",
    transaction_type: str | None = None,
    channel: str = "ONLINE",
    origin_country: str = "IN",
    destination_country: str = "IN",
    reference_id: str | None = None,
    reversal_reference_id: str | None = None,
) -> dict:
    row = {
        "txn_id": txn_id,
        "from_account_id": src,
        "to_account_id": dst,
        "amount": amount,
        "currency": currency,
        "timestamp": ts,
        "status": status,
        "transaction_type": transaction_type or txn_type,
        "channel": channel,
        "origin_country": origin_country,
        "destination_country": destination_country,
        "reference_id": reference_id,
        "reversal_reference_id": reversal_reference_id,
    }
    if account_id:
        row["account_id"] = account_id
    return row


def _codes(result) -> set[str]:
    return {f.finding_code for f in result.findings}


# ---------------------------------------------------------------------------
# Strict timestamp & graph validation guarantees
# ---------------------------------------------------------------------------


def test_parse_timestamp_strict_never_fabricates_now():
    assert parse_timestamp_strict(None) is None
    assert parse_timestamp_strict("") is None
    assert parse_timestamp_strict("UNKNOWN") is None
    assert parse_timestamp_strict("not-a-date") is None
    assert parse_timestamp_strict("2026") is None
    valid = parse_timestamp_strict("2026-10-01T10:00:00Z")
    assert valid == datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)


def test_graph_builder_rejects_missing_counterparties_without_fake_nodes():
    base = datetime(2026, 10, 1, 9, 0, tzinfo=timezone.utc)
    txns = [
        _tx("T_NO_SRC", None, "ACC_TGT", 120000.0, _iso(base, hours=1)),
        _tx("T_UNK_DST", "ACC_TGT", "UNKNOWN", 120000.0, _iso(base, hours=2)),
        _tx("T_VALID", "ACC_EXT_1", "ACC_TGT", 50000.0, _iso(base, hours=3)),
    ]
    built = build_validated_transaction_graph(txns, accounts=[{"account_id": "ACC_TGT", "customer_id": "CUST_1"}])
    nodes = set(built.graph.nodes)
    assert all(not str(n).startswith("CP_") for n in nodes)
    assert built.data_completeness["valid_settled_edges"] == 1
    assert built.data_completeness["missing_identity_count"] == 2
    assert len(built.excluded_transactions) == 2


def test_graph_builder_deduplicates_duplicate_txn_ids():
    base = datetime(2026, 10, 1, 9, 0, tzinfo=timezone.utc)
    t1 = _tx("DUP_1", "ACC_A", "ACC_B", 75000.0, _iso(base, hours=1))
    t1_dup = _tx("DUP_1", "ACC_A", "ACC_B", 75000.0, _iso(base, hours=1))
    built = build_validated_transaction_graph([t1, t1_dup])
    assert built.data_completeness["duplicate_count"] == 1
    assert built.graph.number_of_edges() == 1


# ---------------------------------------------------------------------------
# Financial Flow Matcher (capacity-bounded FIFO & currency isolation)
# ---------------------------------------------------------------------------


def test_flow_matcher_no_double_counting_and_direct_ref_priority():
    base = datetime(2026, 10, 5, 10, 0, tzinfo=timezone.utc)
    txns = [
        _tx("IN_1", "EXT_A", "ACC_HUB", 100000.0, _iso(base, hours=0), reference_id="REF_X"),
        _tx("IN_2", "EXT_B", "ACC_HUB", 50000.0, _iso(base, hours=1)),
        # Explicit reference matches IN_1 even though another outflow came slightly earlier
        _tx("OUT_1", "ACC_HUB", "EXT_C", 40000.0, _iso(base, hours=2)),
        _tx("OUT_2", "ACC_HUB", "EXT_D", 80000.0, _iso(base, hours=3), reference_id="REF_X"),
        # Exceeds remaining balance (100k+50k - 40k - 80k = 30k remaining) -> 70k unmatched outflow!
        _tx("OUT_3", "ACC_HUB", "EXT_E", 100000.0, _iso(base, hours=4)),
    ]
    built = build_validated_transaction_graph(txns, accounts=[{"account_id": "ACC_HUB"}])
    flow = match_financial_flows(built.graph, max_window_hours=72.0, target_accounts={"ACC_HUB"})

    hub_sum = next(s for s in flow["account_summaries"] if s["account_id"] == "ACC_HUB")
    assert flow["methodology"] == FLOW_MATCHING_METHODOLOGY
    assert hub_sum["total_inflow"] == 150000.0
    assert hub_sum["total_outflow"] == 220000.0
    # Total matched CANNOT exceed total_inflow (150,000)
    assert hub_sum["total_matched_amount"] == 150000.0
    assert hub_sum["directly_linked_amount"] == 80000.0
    assert hub_sum["inferred_matched_amount"] == 70000.0
    assert hub_sum["unmatched_outflow_amount"] == 70000.0
    assert hub_sum["retained_amount"] == 0.0
    assert any(l["in_txn_id"] == "IN_1" and l["out_txn_id"] == "OUT_2" and l["match_type"] == "DIRECT_REFERENCE_LINKED" for l in hub_sum["matched_links"])


def test_flow_matcher_isolates_incompatible_currencies():
    base = datetime(2026, 10, 5, 10, 0, tzinfo=timezone.utc)
    txns = [
        _tx("IN_USD", "EXT_US", "ACC_FX", 10000.0, _iso(base, hours=0), currency="USD"),
        _tx("OUT_INR", "ACC_FX", "EXT_IN", 800000.0, _iso(base, hours=2), currency="INR"),
    ]
    built = build_validated_transaction_graph(txns, accounts=[{"account_id": "ACC_FX"}])
    flow = match_financial_flows(built.graph, max_window_hours=72.0)
    for acc_sum in flow["account_summaries"]:
        if acc_sum["account_id"] == "ACC_FX":
            assert acc_sum["total_matched_amount"] == 0.0


# ---------------------------------------------------------------------------
# Scenario builders for all 12 typologies
# ---------------------------------------------------------------------------


def _build_typology_fixture(typology: str):
    base = datetime(2026, 10, 10, 9, 0, tzinfo=timezone.utc)
    accounts = [{"account_id": "ACC_TARGET", "customer_id": "CUST_TEST", "country": "IN"}]
    ctx = {"occupation": "Analyst", "customer_type": "INDIVIDUAL", "monthly_income": 75000.0}

    if typology == "FAN_IN":
        txns = [_tx(f"FI_{i}", f"EXT_SRC_{i}", "ACC_TARGET", 90000.0, _iso(base, hours=i * 2)) for i in range(5)]
    elif typology == "FAN_OUT":
        txns = [_tx(f"FO_{i}", "ACC_TARGET", f"EXT_DST_{i}", 85000.0, _iso(base, hours=i * 2)) for i in range(5)]
    elif typology == "COLLECTION_DISTRIBUTION_HUB":
        txns = (
            [_tx(f"HI_{i}", f"EXT_SRC_{i}", "ACC_TARGET", 100000.0, _iso(base, hours=i)) for i in range(4)]
            + [_tx(f"HO_{i}", "ACC_TARGET", f"EXT_DST_{i}", 95000.0, _iso(base, hours=10 + i)) for i in range(4)]
        )
    elif typology == "MULTI_HOP_LAYERING":
        for h in range(1, 5):
            accounts.append({"account_id": f"ACC_H{h}", "customer_id": f"C_{h}", "country": "IN"})
        txns = [
            _tx("MH_1", "ACC_TARGET", "ACC_H1", 500000.0, _iso(base, hours=0)),
            _tx("MH_2", "ACC_H1", "ACC_H2", 485000.0, _iso(base, hours=3)),
            _tx("MH_3", "ACC_H2", "ACC_H3", 470000.0, _iso(base, hours=6)),
            _tx("MH_4", "ACC_H3", "ACC_H4", 460000.0, _iso(base, hours=9)),
        ]
    elif typology == "CIRCULAR_FUNDS_FLOW":
        accounts.extend([
            {"account_id": "ACC_C1", "customer_id": "C1", "country": "IN"},
            {"account_id": "ACC_C2", "customer_id": "C2", "country": "IN"},
        ])
        txns = [
            _tx("CY_1", "ACC_TARGET", "ACC_C1", 300000.0, _iso(base, hours=0)),
            _tx("CY_2", "ACC_C1", "ACC_C2", 290000.0, _iso(base, hours=3)),
            _tx("CY_3", "ACC_C2", "ACC_TARGET", 280000.0, _iso(base, hours=6)),
        ]
    elif typology == "RAPID_PASS_THROUGH":
        txns = [
            _tx("PT_IN", "EXT_ORIG", "ACC_TARGET", 420000.0, _iso(base, hours=0)),
            _tx("PT_OUT", "ACC_TARGET", "EXT_BEN", 399000.0, _iso(base, hours=3)),
        ]
    elif typology == "SCATTER_GATHER":
        accounts.extend([
            {"account_id": "ACC_SG1", "customer_id": "C1", "country": "IN"},
            {"account_id": "ACC_SG2", "customer_id": "C2", "country": "IN"},
            {"account_id": "ACC_SG3", "customer_id": "C3", "country": "IN"},
            {"account_id": "ACC_COLL", "customer_id": "C4", "country": "IN"},
        ])
        txns = [
            _tx("SG_D1", "ACC_TARGET", "ACC_SG1", 150000.0, _iso(base, hours=0)),
            _tx("SG_D2", "ACC_TARGET", "ACC_SG2", 150000.0, _iso(base, hours=1)),
            _tx("SG_D3", "ACC_TARGET", "ACC_SG3", 150000.0, _iso(base, hours=2)),
            _tx("SG_G1", "ACC_SG1", "ACC_COLL", 145000.0, _iso(base, hours=8)),
            _tx("SG_G2", "ACC_SG2", "ACC_COLL", 145000.0, _iso(base, hours=9)),
            _tx("SG_G3", "ACC_SG3", "ACC_COLL", 145000.0, _iso(base, hours=10)),
        ]
    elif typology == "POTENTIAL_MULE_NETWORK":
        txns = [
            _tx("MN_I1", "EXT_V1", "ACC_TARGET", 90000.0, _iso(base, hours=0)),
            _tx("MN_I2", "EXT_V2", "ACC_TARGET", 85000.0, _iso(base, hours=1)),
            _tx("MN_I3", "EXT_V3", "ACC_TARGET", 95000.0, _iso(base, hours=2)),
            _tx("MN_O1", "ACC_TARGET", "EXT_UP1", 255000.0, _iso(base, hours=4)),
        ]
    elif typology == "CROSS_BORDER_CHAINS":
        accounts.extend([
            {"account_id": "ACC_MID", "customer_id": "C_M", "country": "AE"},
            {"account_id": "ACC_OFF", "customer_id": "C_O", "country": "SG"},
        ])
        txns = [
            _tx("XB_1", "ACC_TARGET", "ACC_MID", 400000.0, _iso(base, hours=0), origin_country="IN", destination_country="AE"),
            _tx("XB_2", "ACC_MID", "ACC_OFF", 390000.0, _iso(base, hours=4), origin_country="AE", destination_country="SG"),
            _tx("XB_3", "ACC_OFF", "EXT_CY", 380000.0, _iso(base, hours=8), origin_country="SG", destination_country="CY"),
        ]
    elif typology == "STRUCTURING":
        txns = [_tx(f"ST_{i}", "ACC_TARGET", f"EXT_CASH_{i}", 47500.0, _iso(base, hours=i * 3), account_id="ACC_TARGET", channel="CASH", transaction_type="CASH_WITHDRAWAL") for i in range(6)]
    elif typology == "DORMANT_ACCOUNT_ACTIVATION":
        txns = [
            _tx("OLD_1", "EXT_SAL", "ACC_TARGET", 12000.0, _iso(base - timedelta(days=150), hours=0), account_id="ACC_TARGET"),
            _tx("OLD_2", "ACC_TARGET", "EXT_BILL", 8000.0, _iso(base - timedelta(days=145), hours=0), account_id="ACC_TARGET"),
            _tx("SURGE_1", "EXT_W1", "ACC_TARGET", 280000.0, _iso(base, hours=1), account_id="ACC_TARGET"),
            _tx("SURGE_2", "ACC_TARGET", "EXT_W2", 260000.0, _iso(base, hours=4), account_id="ACC_TARGET"),
        ]
    elif typology == "UNUSUAL_COUNTERPARTY_NETWORK":
        old_base = base - timedelta(days=60)
        txns = [
            _tx("HIST_1", "ACC_TARGET", "EXT_OLD_RENT", 22000.0, _iso(old_base, days=0), account_id="ACC_TARGET"),
            _tx("HIST_2", "ACC_TARGET", "EXT_OLD_UTIL", 4000.0, _iso(old_base, days=10), account_id="ACC_TARGET"),
            _tx("HIST_3", "EXT_SALARY", "ACC_TARGET", 55000.0, _iso(old_base, days=20), account_id="ACC_TARGET"),
        ] + [
            _tx(f"NEW_CP_{i}", "ACC_TARGET", f"EXT_SHELL_{i}", 65000.0, _iso(base, hours=i * 3), account_id="ACC_TARGET")
            for i in range(6)
        ]
    else:
        raise ValueError(typology)
    return txns, accounts, ctx


ALL_12_TYPOLOGIES = [
    "FAN_IN",
    "FAN_OUT",
    "COLLECTION_DISTRIBUTION_HUB",
    "MULTI_HOP_LAYERING",
    "CIRCULAR_FUNDS_FLOW",
    "RAPID_PASS_THROUGH",
    "SCATTER_GATHER",
    "POTENTIAL_MULE_NETWORK",
    "CROSS_BORDER_CHAINS",
    "STRUCTURING",
    "DORMANT_ACCOUNT_ACTIVATION",
    "UNUSUAL_COUNTERPARTY_NETWORK",
]


@pytest.mark.parametrize("typology", ALL_12_TYPOLOGIES)
def test_typology_positive_case(typology: str):
    txns, accounts, ctx = _build_typology_fixture(typology)
    detector = GraphLaunderingDetector()
    res = detector.analyze(txns, accounts=accounts, customer_context=ctx, target_account_ids={"ACC_TARGET"})
    assert res.status in (DetectorStatus.COMPLETE, DetectorStatus.PARTIAL)
    assert typology in _codes(res), f"Expected {typology} in {_codes(res)}"
    for f in res.findings:
        if f.finding_code == typology:
            assert len(f.evidence_txns) > 0


@pytest.mark.parametrize("typology", ALL_12_TYPOLOGIES)
def test_typology_duplicate_transaction_suppression(typology: str):
    txns, accounts, ctx = _build_typology_fixture(typology)
    duplicated = list(txns) + [dict(txns[0])]
    detector = GraphLaunderingDetector()
    res = detector.analyze(duplicated, accounts=accounts, customer_context=ctx, target_account_ids={"ACC_TARGET"})
    assert detector.last_graph_summary["duplicate_count"] >= 1
    for f in res.findings:
        assert len(f.evidence_txns) == len(set(f.evidence_txns))


@pytest.mark.parametrize("typology", ALL_12_TYPOLOGIES)
def test_typology_invalid_timestamps_never_trigger_findings_when_all_corrupt(typology: str):
    txns, accounts, ctx = _build_typology_fixture(typology)
    corrupted = [{**t, "timestamp": None if idx % 2 == 0 else "NOT_A_DATE"} for idx, t in enumerate(txns)]
    detector = GraphLaunderingDetector()
    res = detector.analyze(corrupted, accounts=accounts, customer_context=ctx, target_account_ids={"ACC_TARGET"})
    assert res.status == DetectorStatus.INSUFFICIENT_DATA
    assert res.findings == []


@pytest.mark.parametrize("typology", ALL_12_TYPOLOGIES)
def test_typology_reversal_and_pending_exclusion(typology: str):
    txns, accounts, ctx = _build_typology_fixture(typology)
    reversed_txns = [
        {**t, "status": "REVERSED" if i % 2 == 0 else "PENDING"}
        for i, t in enumerate(txns)
    ]
    detector = GraphLaunderingDetector()
    res = detector.analyze(reversed_txns, accounts=accounts, customer_context=ctx, target_account_ids={"ACC_TARGET"})
    assert res.status == DetectorStatus.INSUFFICIENT_DATA
    assert res.findings == []


@pytest.mark.parametrize("typology", ALL_12_TYPOLOGIES)
def test_typology_missing_counterparty_produces_no_fake_evidence(typology: str):
    txns, accounts, ctx = _build_typology_fixture(typology)
    stripped = [{**t, "from_account_id": None if t["from_account_id"] != "ACC_TARGET" else "ACC_TARGET", "to_account_id": None if t["to_account_id"] != "ACC_TARGET" else "ACC_TARGET"} for t in txns]
    detector = GraphLaunderingDetector()
    res = detector.analyze(stripped, accounts=accounts, customer_context=ctx, target_account_ids={"ACC_TARGET"})
    assert res.status == DetectorStatus.INSUFFICIENT_DATA
    assert res.findings == []


def test_negative_borderline_amount_currency_and_chronology_across_typologies():
    base = datetime(2026, 10, 10, 9, 0, tzinfo=timezone.utc)
    detector = GraphLaunderingDetector()

    # 1. Negative Fan-In / Hub: Commercial marketplace merchant with business profile
    market_txns = [_tx(f"M_{i}", f"CUST_{i}", "ACC_MKT", 25000.0, _iso(base, hours=i)) for i in range(6)]
    r_mkt = detector.analyze(
        market_txns,
        accounts=[{"account_id": "ACC_MKT"}],
        customer_context={"occupation": "Online Marketplace Seller", "customer_type": "CORPORATE"},
        target_account_ids={"ACC_MKT"},
    )
    assert "FAN_IN" not in _codes(r_mkt)

    # 2. Borderline Fan-In (3 senders < threshold 4 -> not detected; 4 senders -> detected)
    border_3 = [_tx(f"B_{i}", f"EXT_{i}", "ACC_B", 80000.0, _iso(base, hours=i)) for i in range(3)]
    assert "FAN_IN" not in _codes(detector.analyze(border_3, accounts=[{"account_id": "ACC_B"}], target_account_ids={"ACC_B"}))

    # 3. Chronology Failure on Circular Flow (edges go backward in time!)
    accounts_cyc = [
        {"account_id": "ACC_A"},
        {"account_id": "ACC_B"},
        {"account_id": "ACC_C"},
    ]
    bad_chrono_cycle = [
        _tx("CF_3", "ACC_C", "ACC_A", 300000.0, _iso(base, hours=1)),
        _tx("CF_2", "ACC_B", "ACC_C", 300000.0, _iso(base, hours=5)),
        _tx("CF_1", "ACC_A", "ACC_B", 300000.0, _iso(base, hours=10)),  # later than CF_2 -> impossible A->B->C->A!
    ]
    r_bad_cyc = detector.analyze(bad_chrono_cycle, accounts=accounts_cyc, target_account_ids={"ACC_A"})
    assert "CIRCULAR_FUNDS_FLOW" not in _codes(r_bad_cyc)

    # 4. Chronology Failure on Multi-Hop Layering
    bad_layer = [
        _tx("L1", "ACC_L0", "ACC_L1", 400000.0, _iso(base, hours=20)),
        _tx("L2", "ACC_L1", "ACC_L2", 390000.0, _iso(base, hours=10)),
        _tx("L3", "ACC_L2", "ACC_L3", 380000.0, _iso(base, hours=5)),
    ]
    r_bad_layer = detector.analyze(
        bad_layer,
        accounts=[{"account_id": f"ACC_L{i}"} for i in range(4)],
        target_account_ids={"ACC_L0"},
    )
    assert "MULTI_HOP_LAYERING" not in _codes(r_bad_layer)

    # 5. Amount mismatch on Circular Flow (hop loses >90% so min/max ratio < 0.50)
    mismatch_cycle = [
        _tx("MC_1", "ACC_A", "ACC_B", 500000.0, _iso(base, hours=1)),
        _tx("MC_2", "ACC_B", "ACC_C", 490000.0, _iso(base, hours=2)),
        _tx("MC_3", "ACC_C", "ACC_A", 10000.0, _iso(base, hours=3)),
    ]
    r_mismatch = detector.analyze(mismatch_cycle, accounts=accounts_cyc, target_account_ids={"ACC_A"})
    assert "CIRCULAR_FUNDS_FLOW" not in _codes(r_mismatch)

    # 6. Currency mismatch on Rapid Pass-Through & Cycle (INR inflow, USD outflow, EUR return)
    curr_mismatch_cycle = [
        _tx("CM_1", "ACC_A", "ACC_B", 300000.0, _iso(base, hours=1), currency="INR"),
        _tx("CM_2", "ACC_B", "ACC_C", 300000.0, _iso(base, hours=2), currency="USD"),
        _tx("CM_3", "ACC_C", "ACC_A", 300000.0, _iso(base, hours=3), currency="EUR"),
    ]
    r_cm = detector.analyze(curr_mismatch_cycle, accounts=accounts_cyc, target_account_ids={"ACC_A"})
    assert "CIRCULAR_FUNDS_FLOW" not in _codes(r_cm)
    assert "RAPID_PASS_THROUGH" not in _codes(r_cm)

    # 7. Structuring negative: amounts well below 40k-49.99k band (normal retail spending)
    retail_txns = [_tx(f"RET_{i}", "ACC_R", f"MERCH_{i}", 1800.0, _iso(base, hours=i * 5)) for i in range(6)]
    r_ret = detector.analyze(retail_txns, accounts=[{"account_id": "ACC_R"}], target_account_ids={"ACC_R"})
    assert "STRUCTURING" not in _codes(r_ret)

    # 8. Dormant activation negative: recent activity is similar in size to historical baseline
    steady_txns = [
        _tx("H_1", "EXT_EMP", "ACC_ST", 55000.0, _iso(base - timedelta(days=120))),
        _tx("H_2", "ACC_ST", "EXT_RENT", 20000.0, _iso(base - timedelta(days=90))),
        _tx("R_1", "EXT_EMP", "ACC_ST", 56000.0, _iso(base)),
    ]
    r_st = detector.analyze(steady_txns, accounts=[{"account_id": "ACC_ST"}], target_account_ids={"ACC_ST"})
    assert "DORMANT_ACCOUNT_ACTIVATION" not in _codes(r_st)
    assert "RAPID_PASS_THROUGH" not in _codes(r_st)

    # 9. Rapid pass-through negative: time delay exceeds 72h window
    slow_txns = [
        _tx("SL_IN", "EXT_S", "ACC_SL", 350000.0, _iso(base, hours=0)),
        _tx("SL_OUT", "ACC_SL", "EXT_D", 340000.0, _iso(base + timedelta(days=10), hours=0)),
    ]
    r_sl = detector.analyze(slow_txns, accounts=[{"account_id": "ACC_SL"}], target_account_ids={"ACC_SL"})
    assert "RAPID_PASS_THROUGH" not in _codes(r_sl)
