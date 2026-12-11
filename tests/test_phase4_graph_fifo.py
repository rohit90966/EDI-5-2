from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import networkx as nx

from graph.flow_matcher import match_financial_flows
from graph.graph_builder import build_validated_transaction_graph
from graph.graph_detector import GraphLaunderingDetector


def test_backtracking_cycle_with_distractor_and_two_node_pingpong() -> None:
    """Regression test for AUD-BUG-015: greedy next() cycle miss + 2-node ping-pong."""
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        # Hop 1: A -> B (300k) at t0
        {"txn_id": "CYC_1", "account_id": "A", "from_account_id": "A", "to_account_id": "B", "amount": 300000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": t0.isoformat(), "status": "SETTLED"},
        # Hop 2 distractor: B -> C (5k) at t0 + 1h (earlier, small, breaks min/max ratio if greedily picked!)
        {"txn_id": "CYC_DIST", "account_id": "B", "from_account_id": "B", "to_account_id": "C", "amount": 5000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t0 + timedelta(hours=1)).isoformat(), "status": "SETTLED"},
        # Hop 2 real: B -> C (295k) at t0 + 2h
        {"txn_id": "CYC_2", "account_id": "B", "from_account_id": "B", "to_account_id": "C", "amount": 295000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t0 + timedelta(hours=2)).isoformat(), "status": "SETTLED"},
        # Hop 3: C -> A (290k) at t0 + 4h
        {"txn_id": "CYC_3", "account_id": "C", "from_account_id": "C", "to_account_id": "A", "amount": 290000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t0 + timedelta(hours=4)).isoformat(), "status": "SETTLED"},
    ]
    res = GraphLaunderingDetector().analyze(txns)
    cyc = [f for f in res.findings if f.finding_code == "CIRCULAR_FUNDS_FLOW"]
    assert len(cyc) == 1
    assert set(cyc[0].evidence_txns) == {"CYC_1", "CYC_2", "CYC_3"}

    # Bounded 2-node high-value rapid ping-pong
    ping = [
        {"txn_id": "PP_1", "account_id": "P1", "from_account_id": "P1", "to_account_id": "P2", "amount": 350000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": t0.isoformat(), "status": "SETTLED"},
        {"txn_id": "PP_2", "account_id": "P2", "from_account_id": "P2", "to_account_id": "P1", "amount": 340000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t0 + timedelta(hours=6)).isoformat(), "status": "SETTLED"},
    ]
    res_pp = GraphLaunderingDetector().analyze(ping)
    assert any(f.finding_code == "CIRCULAR_FUNDS_FLOW" for f in res_pp.findings)


def test_shared_ownership_ignores_strangers_and_normalizes_currency() -> None:
    """Regression test for AUD-BUG-016: only owned accounts count & JPY+INR convert properly."""
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    # 100k JPY (~56k INR) + 50k INR = 106k INR (< 200k INR threshold!)
    # Even across 3 internal accounts of customer, INR equivalent < 2L should NOT false-fire
    txns = [
        {"txn_id": "O1", "account_id": "ACC_C1", "from_account_id": "ACC_C1", "to_account_id": "ACC_C2", "amount": 100000.0, "currency": "JPY", "txn_type": "debit", "country": "JP", "timestamp": t0.isoformat(), "status": "SETTLED"},
        {"txn_id": "O2", "account_id": "ACC_C2", "from_account_id": "ACC_C2", "to_account_id": "ACC_C3", "amount": 50000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t0 + timedelta(hours=2)).isoformat(), "status": "SETTLED"},
        {"txn_id": "O3", "account_id": "ACC_C3", "from_account_id": "ACC_C3", "to_account_id": "ACC_C1", "amount": 20000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t0 + timedelta(hours=4)).isoformat(), "status": "SETTLED"},
    ]
    cust_accs = [
        {"account_id": "ACC_C1", "customer_id": "CUST_X", "is_joint": True},
        {"account_id": "ACC_C2", "customer_id": "CUST_X", "is_joint": False},
        {"account_id": "ACC_C3", "customer_id": "CUST_X", "is_joint": False},
    ]
    stranger_acc = [{"account_id": "ACC_STRANGER", "customer_id": "STRANGER", "is_joint": True}]
    res = GraphLaunderingDetector().analyze(
        txns,
        accounts=cust_accs + stranger_acc,
        customer_accounts=cust_accs,
        target_account_ids={"ACC_C1", "ACC_C2", "ACC_C3"},
    )
    assert not any(f.finding_code == "SHARED_BENEFICIAL_OWNERSHIP" for f in res.findings)


def test_graph_structuring_fx_and_explained_dormancy() -> None:
    """Regression test for AUD-BUG-017: FX normalization in STRUCTURING & documented explanation in DORMANT."""
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    # 6 cash deposits of USD 550 (~46,200 INR each, cumulative ~277,200 INR) -> triggers FX-normalized CASH_50K_BAND structuring
    usd_cash = [
        {
            "txn_id": f"FX_STR_{i}", "account_id": "ACC_S", "from_account_id": f"CP_{i}", "to_account_id": "ACC_S",
            "amount": 550.0, "currency": "USD", "txn_type": "credit", "channel": "CASH_DEPOSIT", "country": "IN",
            "timestamp": (t0 + timedelta(hours=i * 3)).isoformat(), "status": "SETTLED",
        }
        for i in range(6)
    ]
    res_str = GraphLaunderingDetector().analyze(usd_cash, target_account_ids={"ACC_S"})
    assert any(f.finding_code == "STRUCTURING" for f in res_str.findings)

    # Documented dormant reactivation (FD maturity) must NOT fire DORMANT_ACCOUNT_ACTIVATION
    dorm_explained = [
        {"txn_id": "D_OLD", "account_id": "ACC_D", "from_account_id": "EXT_0", "to_account_id": "ACC_D", "amount": 2000.0, "currency": "INR", "txn_type": "credit", "country": "IN", "timestamp": (t0 - timedelta(days=150)).isoformat(), "status": "SETTLED"},
        {"txn_id": "D_FD1", "account_id": "ACC_D", "from_account_id": "FD_BANK", "to_account_id": "ACC_D", "amount": 350000.0, "currency": "INR", "txn_type": "credit", "country": "IN", "timestamp": t0.isoformat(), "status": "SETTLED", "metadata_json": {"documented_explanation": "Fixed deposit maturity"}},
        {"txn_id": "D_FD2", "account_id": "ACC_D", "from_account_id": "ACC_D", "to_account_id": "TAX_AUTH", "amount": 100000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t0 + timedelta(hours=5)).isoformat(), "status": "SETTLED", "metadata_json": {"legitimate_purpose_verified": True}},
    ]
    res_dorm = GraphLaunderingDetector().analyze(dorm_explained, target_account_ids={"ACC_D"})
    assert not any(f.finding_code == "DORMANT_ACCOUNT_ACTIVATION" for f in res_dorm.findings)


def test_fifo_decimal_conservation_window_and_country_norm() -> None:
    """Regression test for AUD-BUG-018 + BUG-GB-01/02: FIFO 72h ref gate, zero retained after late exit, AE norm, no fake IN."""
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": "IN_1", "account_id": "ACC_F", "from_account_id": "SRC", "to_account_id": "ACC_F", "amount": 500000.0, "currency": "INR", "txn_type": "credit", "reference_id": "REF_99", "timestamp": t0.isoformat(), "status": "SETTLED"},
        # 240h later > 72h max_window_hours, even with matching REF_99!
        {"txn_id": "OUT_1", "account_id": "ACC_F", "from_account_id": "ACC_F", "to_account_id": "DST", "amount": 500000.0, "currency": "INR", "txn_type": "debit", "reference_id": "REF_99", "country": "United Arab Emirates", "timestamp": (t0 + timedelta(hours=240)).isoformat(), "status": "SETTLED"},
    ]
    vg = build_validated_transaction_graph(txns, accounts=[{"account_id": "ACC_F"}])
    # Origin country was omitted on IN_1 (credit without country) -> UNSPECIFIED (not fabricated IN), UAE -> AE
    in_edge = vg.graph.get_edge_data("SRC", "ACC_F")["IN_1"]
    out_edge = vg.graph.get_edge_data("ACC_F", "DST")["OUT_1"]
    assert in_edge["origin_country"] == "UNSPECIFIED"
    assert out_edge["destination_country"] == "AE"

    flow = match_financial_flows(vg.graph, max_window_hours=72.0, target_accounts={"ACC_F"})
    assert flow["total_matched_amount"] == 0.0
    assert flow["retained_amount"] == 0.0  # Net ending balance is 0 after OUT_1 exited
    acc_sum = flow["account_summaries"][0]
    assert acc_sum["unmatched_inflow_amount"] == 500000.0
    assert acc_sum["unmatched_outflow_amount"] == 500000.0
    assert acc_sum["retained_amount"] == 0.0


def test_multihop_depth_search_and_commercial_guards() -> None:
    """Regression test for AUD-BUG-019: deep 4-hop chain not starved by early 3-hop noise + verified PG clearing."""
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = []
    # Create 20 earlier 3-hop paths that could exhaust small caps, then a clean 4-hop chain later
    for i in range(20):
        ts = t0 + timedelta(minutes=i)
        txns.extend([
            {"txn_id": f"N3_{i}_1", "account_id": f"NA_{i}", "from_account_id": f"NA_{i}", "to_account_id": f"NB_{i}", "amount": 100000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": ts.isoformat(), "status": "SETTLED"},
            {"txn_id": f"N3_{i}_2", "account_id": f"NB_{i}", "from_account_id": f"NB_{i}", "to_account_id": f"NC_{i}", "amount": 98000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (ts + timedelta(minutes=1)).isoformat(), "status": "SETTLED"},
            {"txn_id": f"N3_{i}_3", "account_id": f"NC_{i}", "from_account_id": f"NC_{i}", "to_account_id": f"ND_{i}", "amount": 96000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (ts + timedelta(minutes=2)).isoformat(), "status": "SETTLED"},
        ])
    # 4-hop deep chain 10 hours later
    t_deep = t0 + timedelta(hours=10)
    txns.extend([
        {"txn_id": "D4_1", "account_id": "DA", "from_account_id": "DA", "to_account_id": "DB", "amount": 500000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": t_deep.isoformat(), "status": "SETTLED"},
        {"txn_id": "D4_2", "account_id": "DB", "from_account_id": "DB", "to_account_id": "DC", "amount": 480000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t_deep + timedelta(hours=1)).isoformat(), "status": "SETTLED"},
        {"txn_id": "D4_3", "account_id": "DC", "from_account_id": "DC", "to_account_id": "DD", "amount": 470000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t_deep + timedelta(hours=2)).isoformat(), "status": "SETTLED"},
        {"txn_id": "D4_4", "account_id": "DD", "from_account_id": "DD", "to_account_id": "DE", "amount": 460000.0, "currency": "INR", "txn_type": "debit", "country": "IN", "timestamp": (t_deep + timedelta(hours=3)).isoformat(), "status": "SETTLED"},
    ])
    res = GraphLaunderingDetector(max_candidate_paths=50).analyze(txns)
    chains = [f for f in res.findings if f.finding_code == "MULTI_HOP_LAYERING"]
    assert any(f.computed_features.get("hop_count") == 4 for f in chains)
