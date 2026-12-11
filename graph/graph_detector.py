from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
import math
import statistics
import time
from typing import Any
from uuid import uuid4

import networkx as nx

from detection.contracts import (
    DetectionFinding,
    DetectorExecutionResult,
    DetectorStatus,
    Severity,
)
from detection.fx_rates import convert_to_inr
from detection.jurisdiction_risk import (
    JURISDICTION_RISK_VERSION,
    classify_jurisdiction_risk,
    is_foreign_country,
    normalize_country_code,
)
from detection.purpose_normalizer import is_cash_transaction, normalize_purpose
from graph.flow_matcher import match_financial_flows
from graph.graph_builder import build_validated_transaction_graph, parse_timestamp_strict

GRAPH_DETECTOR_VERSION = "networkx-multigraph-v2.0-causal"


def _parse_ts(val: Any):
    """Strict timestamp parser wrapper (kept for compatibility; returns None if invalid)."""
    return parse_timestamp_strict(val)


def _find_causal_flow_conserving_cycle(
    subG: nx.MultiDiGraph,
    cycle: list[Any],
    max_duration_hours: float,
    min_flow_ratio: float,
    max_states_per_rotation: int = 500,
) -> tuple[list[str], dict[str, Any]] | None:
    """
    Bounded causal backtracking search checking whether topological cycle [v_0, ..., v_{k-1}]
    admits a time-respecting (causally ordered), same-currency sequence of edges
    e_0 -> e_1 -> ... -> e_{k-1} such that:
      1. t(e_0) <= t(e_1) <= ... <= t(e_{k-1})
      2. (t(e_{k-1}) - t(e_0)) <= max_duration_hours
      3. All hops share a compatible currency (unless single unspecified)
      4. min(amount) / max(amount) >= min_flow_ratio
    """
    k = len(cycle)
    if k < 2:
        return None

    hop_edges: list[list[dict[str, Any]]] = []
    for i in range(k):
        u, v = cycle[i], cycle[(i + 1) % k]
        edge_dict = subG.get_edge_data(u, v)
        if not edge_dict:
            return None
        edges = sorted(edge_dict.values(), key=lambda e: (e["timestamp"], e["txn_id"]))
        hop_edges.append(edges)

    for start_idx in range(k):
        rotated_hops = [hop_edges[(start_idx + offset) % k] for offset in range(k)]
        rotated_nodes = [str(cycle[(start_idx + offset) % k]) for offset in range(k)]
        states_visited = 0

        def _backtrack(
            step: int,
            start_ts: Any,
            curr_ts: Any,
            curr_currency: str,
            chosen: list[dict[str, Any]],
        ) -> tuple[list[str], dict[str, Any]] | None:
            nonlocal states_visited
            if states_visited >= max_states_per_rotation:
                return None
            states_visited += 1

            if step == k:
                duration_hours = (chosen[-1]["timestamp"] - start_ts).total_seconds() / 3600.0
                if duration_hours > max_duration_hours:
                    return None
                amounts = [float(e["amount"]) for e in chosen]
                max_amt = max(amounts) if amounts else 0.0
                min_amt = min(amounts) if amounts else 0.0
                if max_amt <= 0.0:
                    return None
                flow_ratio = min_amt / max_amt
                if flow_ratio < min_flow_ratio:
                    return None
                txns = [str(e["txn_id"]) for e in chosen]
                features = {
                    "cycle_length": k,
                    "cycle_duration_hours": round(duration_hours, 2),
                    "flow_conservation_ratio": round(flow_ratio, 4),
                    "min_hop_amount": round(min_amt, 2),
                    "max_hop_amount": round(max_amt, 2),
                    "currency": curr_currency,
                    "is_time_respecting": True,
                    "origin_node": rotated_nodes[0],
                }
                return txns, features

            for edge in rotated_hops[step]:
                if edge["timestamp"] < curr_ts:
                    continue
                if str(edge.get("currency") or "UNSPECIFIED") != curr_currency:
                    continue
                if (edge["timestamp"] - start_ts).total_seconds() / 3600.0 > max_duration_hours:
                    break
                res = _backtrack(step + 1, start_ts, edge["timestamp"], curr_currency, chosen + [edge])
                if res is not None:
                    return res
            return None

        for first_edge in rotated_hops[0]:
            first_curr = str(first_edge.get("currency") or "UNSPECIFIED")
            match = _backtrack(1, first_edge["timestamp"], first_edge["timestamp"], first_curr, [first_edge])
            if match is not None:
                return match

    return None


class GraphLaunderingDetector:
    def __init__(
        self,
        max_transactions: int = 2000,
        max_nodes: int = 400,
        max_cycle_length: int = 5,
        max_layering_hops: int = 6,
        max_candidate_paths: int = 50,
        time_budget_sec: float = 4.0,
        fan_threshold: int = 4,
        hub_threshold: int = 3,
        fan_window_hours: float = 168.0,
        min_fan_amount: float = 200000.0,
        pass_through_hours: float = 72.0,
        min_pass_through_amount: float = 200000.0,
        cycle_max_hours: float = 168.0,
        min_cycle_flow_ratio: float = 0.50,
        layering_max_hours: float = 168.0,
        scatter_gather_hours: float = 120.0,
        dormancy_days: float = 90.0,
        new_cp_threshold: int = 4,
    ) -> None:
        self.max_transactions = max_transactions
        self.max_nodes = max_nodes
        self.max_cycle_length = max_cycle_length
        self.max_layering_hops = max_layering_hops
        self.max_candidate_paths = max_candidate_paths
        self.time_budget_sec = time_budget_sec
        self.fan_threshold = fan_threshold
        self.hub_threshold = hub_threshold
        self.fan_window_hours = fan_window_hours
        self.min_fan_amount = min_fan_amount
        self.pass_through_hours = pass_through_hours
        self.min_pass_through_amount = min_pass_through_amount
        self.cycle_max_hours = cycle_max_hours
        self.min_cycle_flow_ratio = min_cycle_flow_ratio
        self.layering_max_hours = layering_max_hours
        self.scatter_gather_hours = scatter_gather_hours
        self.dormancy_days = dormancy_days
        self.new_cp_threshold = new_cp_threshold

        # Populated during analyze() so callers/API can inspect graph & flow matching
        self.last_graph_summary: dict[str, Any] = {}
        self.last_flow_matching: dict[str, Any] = {}

    def build_graph(
        self,
        transactions: list[dict[str, Any]],
        accounts: list[dict[str, Any]] | None = None,
    ) -> nx.MultiDiGraph:
        """Constructs a strictly validated directed multigraph from transaction records."""
        validated = build_validated_transaction_graph(
            transactions=transactions,
            accounts=accounts,
            max_transactions=self.max_transactions,
        )
        self.last_graph_summary = validated.data_completeness
        return validated.graph

    def _time_exceeded(self, start_time: float) -> bool:
        return (time.perf_counter() - start_time) > self.time_budget_sec

    def analyze(
        self,
        transactions: list[dict[str, Any]],
        accounts: list[dict[str, Any]] | None = None,
        customer_context: dict[str, Any] | None = None,
        target_account_ids: set[str] | None = None,
        customer_accounts: list[dict[str, Any]] | None = None,
    ) -> DetectorExecutionResult:
        start_time = time.perf_counter()
        self.last_graph_summary = {}
        self.last_flow_matching = {}

        if not transactions:
            return DetectorExecutionResult(
                detector_name="graph_detector",
                detector_version=GRAPH_DETECTOR_VERSION,
                status=DetectorStatus.INSUFFICIENT_DATA,
                raw_score=0.0,
                normalized_score=0.0,
                weight=0.40,
                score_contribution=0.0,
                findings=[],
                execution_time_ms=0.0,
                caveats=["No transactions available to construct graph."],
            )

        validated = build_validated_transaction_graph(
            transactions=transactions,
            accounts=accounts,
            max_transactions=self.max_transactions,
        )
        G = validated.graph
        settled_txns = validated.settled_transactions
        completeness = validated.data_completeness
        self.last_graph_summary = completeness

        caveats: list[str] = list(validated.limitations)
        is_partial = bool(validated.was_truncated)

        if len(settled_txns) == 0:
            elapsed = (time.perf_counter() - start_time) * 1000
            if not caveats:
                caveats.append("No valid settled transactions remained after validation.")
            return DetectorExecutionResult(
                detector_name="graph_detector",
                detector_version=GRAPH_DETECTOR_VERSION,
                status=DetectorStatus.INSUFFICIENT_DATA,
                raw_score=0.0,
                normalized_score=0.0,
                weight=0.40,
                score_contribution=0.0,
                findings=[],
                execution_time_ms=round(elapsed, 2),
                caveats=caveats,
            )

        if len(settled_txns) == 1:
            elapsed = (time.perf_counter() - start_time) * 1000
            caveats.append("Single settled transaction cannot form a multi-node graph pattern; graph analysis not applicable (does not imply low risk).")
            return DetectorExecutionResult(
                detector_name="graph_detector",
                detector_version=GRAPH_DETECTOR_VERSION,
                status=DetectorStatus.INSUFFICIENT_DATA,
                raw_score=0.0,
                normalized_score=0.0,
                weight=0.40,
                score_contribution=0.0,
                findings=[],
                execution_time_ms=round(elapsed, 2),
                caveats=caveats,
            )

        if len(G.nodes) > self.max_nodes:
            caveats.append(f"Node count ({len(G.nodes)}) exceeds safety budget ({self.max_nodes}); subgraph bounded.")
            is_partial = True
            # Bound deterministically around highest-degree / target nodes
            priority_nodes = set(target_account_ids or set())
            ranked = sorted(G.nodes, key=lambda n: (n in priority_nodes, G.degree(n)), reverse=True)
            G = G.subgraph(ranked[: self.max_nodes]).copy()

        # Run FIFO flow matching once cleanly (no double-counting)
        flow_result = match_financial_flows(
            G,
            max_window_hours=self.pass_through_hours,
            target_accounts=target_account_ids,
        )
        self.last_flow_matching = flow_result

        findings: list[DetectionFinding] = []
        occ_lower = str((customer_context or {}).get("occupation") or "").lower()
        cust_type = str((customer_context or {}).get("customer_type") or "").upper()
        is_commercial_profile = any(
            k in occ_lower for k in (
                "business", "retail", "trader", "import", "export", "wholesale",
                "corporate", "marketplace", "company", "payment gateway", "gateway", "clearing", "aggregator",
            )
        ) or cust_type in ("CORPORATE", "SME", "BUSINESS")

        # ── 1. RAPID PASS-THROUGH & MULE INDICATORS (from FIFO Flow Matcher) ──
        for acc_sum in flow_result["account_summaries"]:
            if self._time_exceeded(start_time):
                caveats.append("Execution time budget reached during pass-through analysis.")
                is_partial = True
                break

            node = acc_sum["account_id"]
            if target_account_ids and node not in target_account_ids:
                # Still check if it's an internal account in graph
                if not G.nodes[node].get("is_internal_account", False) and not node.startswith("ACC_"):
                    continue

            total_in = acc_sum["total_inflow"]
            matched_amt = acc_sum["total_matched_amount"]
            pt_ratio = acc_sum["pass_through_ratio"]
            links = acc_sum["matched_links"]
            curr = acc_sum["currency"]

            if total_in <= 0 or not links:
                continue

            if matched_amt >= self.min_pass_through_amount and pt_ratio >= 0.70:
                in_ids = list(dict.fromkeys(l["in_txn_id"] for l in links))
                out_ids = list(dict.fromkeys(l["out_txn_id"] for l in links))
                med_delay = acc_sum["median_delay_hours"] if acc_sum["median_delay_hours"] is not None else 0.0

                if len(in_ids) == 1 and len(out_ids) == 1:
                    subtype = "DIRECT_1_TO_1"
                elif len(in_ids) == 1 and len(out_ids) >= 2:
                    subtype = "ONE_TO_MANY_SPLIT_DISSIPATION"
                elif len(in_ids) >= 2 and len(out_ids) == 1:
                    subtype = "MANY_TO_ONE_SMURF_AGGREGATION"
                else:
                    subtype = "MULTI_HOP_CONDUIT_FLOW"

                ev_txns = (in_ids[:6] + out_ids[:6])
                sample_src = links[0]["source_entity"]
                sample_dst = links[0]["destination_entity"]

                findings.append(
                    DetectionFinding(
                        finding_id=f"FIND_GRAPH_PT_{uuid4().hex[:8]}",
                        run_id="",
                        detector_id="graph_detector",
                        detector_version=GRAPH_DETECTOR_VERSION,
                        finding_code="RAPID_PASS_THROUGH",
                        typology="Pass-Through / Layering",
                        severity=Severity.HIGH if pt_ratio < 0.90 else Severity.CRITICAL,
                        score=round(min(0.95, 0.78 + 0.17 * min(pt_ratio, 1.0)), 4),
                        raw_score=round(pt_ratio, 4),
                        confidence_or_quality=0.92,
                        reason=(
                            f"Account {node} ({curr}) received {curr} {total_in:,.2f} across {len(in_ids)} credit(s) "
                            f"and dissipated {curr} {matched_amt:,.2f} ({pt_ratio*100:.1f}% FIFO-matched flow conservation, "
                            f"median retention {med_delay:.1f}h) across {len(out_ids)} debit(s) ({subtype})."
                        ),
                        reason_code="RAPID_PASS_THROUGH_MOTIF",
                        evidence_txns=ev_txns,
                        evidence_entities=[str(node), sample_src, sample_dst],
                        computed_features={
                            "currency": curr,
                            "inbound_amount": round(total_in, 2),
                            "matched_outbound_amount": round(matched_amt, 2),
                            "directly_linked_amount": acc_sum["directly_linked_amount"],
                            "inferred_matched_amount": acc_sum["inferred_matched_amount"],
                            "unmatched_inflow_amount": acc_sum["unmatched_inflow_amount"],
                            "retained_amount": acc_sum["retained_amount"],
                            "inflow_count": len(in_ids),
                            "outflow_count": len(out_ids),
                            "flow_conservation_ratio": round(pt_ratio, 4),
                            "retention_hours": round(med_delay, 2),
                            "motif_subtype": subtype,
                        },
                        graph_path=[sample_src, str(node), sample_dst],
                        data_quality_caveats=caveats[:3],
                        safe_evidence_summary=(
                            f"FIFO pass-through ({subtype}): {curr} {matched_amt:,.2f} of {curr} {total_in:,.2f} "
                            f"({pt_ratio*100:.1f}%) exited within median {med_delay:.1f}h."
                        ),
                    )
                )

                # Potential Mule Network indicator when fast transit + multiple counterparties
                unique_cps = len({l["source_entity"] for l in links} | {l["destination_entity"] for l in links})
                if unique_cps >= 3 and med_delay <= 24.0 and pt_ratio >= 0.75:
                    findings.append(
                        DetectionFinding(
                            finding_id=f"FIND_GRAPH_MULE_{uuid4().hex[:8]}",
                            run_id="",
                            detector_id="graph_detector",
                            detector_version=GRAPH_DETECTOR_VERSION,
                            finding_code="POTENTIAL_MULE_NETWORK",
                            typology="Money Mule Network",
                            severity=Severity.HIGH,
                            score=0.86,
                            raw_score=round(pt_ratio, 4),
                            confidence_or_quality=0.87,
                            reason=(
                                f"Account {node} exhibits collection-and-transit mule indicators: {unique_cps} distinct "
                                f"counterparties, {pt_ratio*100:.1f}% pass-through, and {med_delay:.1f}h median holding time."
                            ),
                            reason_code="MULE_TRANSIT_INDICATOR",
                            evidence_txns=ev_txns,
                            evidence_entities=sorted({str(node)} | {l["source_entity"] for l in links[:4]} | {l["destination_entity"] for l in links[:4]}),
                            computed_features={
                                "currency": curr,
                                "unique_counterparties": unique_cps,
                                "median_holding_hours": round(med_delay, 2),
                                "pass_through_ratio": round(pt_ratio, 4),
                                "transit_volume": round(matched_amt, 2),
                            },
                            safe_evidence_summary=(
                                f"Potential mule transit behavior on {node}: {pt_ratio*100:.1f}% pass-through across "
                                f"{unique_cps} counterparties within {med_delay:.1f}h."
                            ),
                        )
                    )

        # ── 2. CHRONOLOGICALLY VALID CIRCULAR FLOW (cycles k>=3 + bounded 2-node high-value ping-pong) ──
        sccs_all = list(nx.strongly_connected_components(G))
        sccs = [c for c in sccs_all if len(c) >= 3]
        seen_cycle_sets: set[frozenset[str]] = set()
        for scc in sccs:
            if self._time_exceeded(start_time):
                caveats.append("Execution time budget reached during cycle search.")
                is_partial = True
                break

            subG = G.subgraph(scc)
            try:
                cycles_found = 0
                for cycle in nx.simple_cycles(subG):
                    if self._time_exceeded(start_time):
                        caveats.append("Execution time budget reached during cycle search.")
                        is_partial = True
                        break
                    if 3 <= len(cycle) <= self.max_cycle_length:
                        causal_match = _find_causal_flow_conserving_cycle(
                            subG=subG,
                            cycle=cycle,
                            max_duration_hours=self.cycle_max_hours,
                            min_flow_ratio=self.min_cycle_flow_ratio,
                        )
                        if causal_match is None:
                            continue

                        cycle_txns, cyc_features = causal_match
                        cyc_key = frozenset(cycle_txns)
                        if cyc_key in seen_cycle_sets:
                            continue
                        seen_cycle_sets.add(cyc_key)

                        findings.append(
                            DetectionFinding(
                                finding_id=f"FIND_GRAPH_CYC_{uuid4().hex[:8]}",
                                run_id="",
                                detector_id="graph_detector",
                                detector_version=GRAPH_DETECTOR_VERSION,
                                finding_code="CIRCULAR_FUNDS_FLOW",
                                typology="Circular Flow / Round-Tripping",
                                severity=Severity.CRITICAL,
                                score=0.95,
                                raw_score=float(len(cycle)),
                                confidence_or_quality=0.93,
                                reason=(
                                    f"Time-respecting circular funds loop detected across {len(cycle)} entities "
                                    f"({' -> '.join(str(n) for n in cycle)} -> {cycle[0]}) completing in "
                                    f"{cyc_features['cycle_duration_hours']}h ({cyc_features['currency']}) with "
                                    f"{cyc_features['flow_conservation_ratio']*100:.1f}% flow conservation."
                                ),
                                reason_code="CIRCULAR_FLOW_MOTIF",
                                evidence_txns=cycle_txns,
                                evidence_entities=[str(n) for n in cycle],
                                computed_features=cyc_features,
                                graph_path=[str(n) for n in cycle] + [str(cycle[0])],
                                safe_evidence_summary=(
                                    f"Circular funds flow cycling back to origin across {len(cycle)} accounts "
                                    f"in {cyc_features['cycle_duration_hours']}h."
                                ),
                            )
                        )
                        cycles_found += 1
                        if cycles_found >= 5:
                            break
            except Exception as exc:
                caveats.append(f"Cycle enumeration warning on SCC of size {len(scc)}: {exc}")
                is_partial = True

        # Bounded 2-node high-value rapid ping-pong cycle check (A -> B -> A)
        if not is_commercial_profile:
            for pair in [sorted(c) for c in sccs_all if len(c) == 2]:
                if self._time_exceeded(start_time):
                    break
                sub2 = G.subgraph(pair)
                causal_2 = _find_causal_flow_conserving_cycle(
                    subG=sub2,
                    cycle=pair,
                    max_duration_hours=min(self.cycle_max_hours, 72.0),
                    min_flow_ratio=max(self.min_cycle_flow_ratio, 0.85),
                )
                if causal_2 is None:
                    continue
                cyc2_txns, cyc2_feats = causal_2
                min_inr, fx_ok = convert_to_inr(cyc2_feats["min_hop_amount"], cyc2_feats["currency"])
                if not fx_ok or min_inr is None or min_inr < 200000.0:
                    continue
                cyc2_key = frozenset(cyc2_txns)
                if cyc2_key in seen_cycle_sets:
                    continue
                seen_cycle_sets.add(cyc2_key)
                findings.append(
                    DetectionFinding(
                        finding_id=f"FIND_GRAPH_CYC2_{uuid4().hex[:8]}",
                        run_id="",
                        detector_id="graph_detector",
                        detector_version=GRAPH_DETECTOR_VERSION,
                        finding_code="CIRCULAR_FUNDS_FLOW",
                        typology="Circular Flow / Rapid 2-Node Round-Tripping",
                        severity=Severity.HIGH,
                        score=0.88,
                        raw_score=2.0,
                        confidence_or_quality=0.88,
                        reason=(
                            f"Rapid 2-node round-trip flow detected ({pair[0]} -> {pair[1]} -> {pair[0]}) "
                            f"within {cyc2_feats['cycle_duration_hours']}h ({cyc2_feats['currency']}) with "
                            f"{cyc2_feats['flow_conservation_ratio']*100:.1f}% flow conservation."
                        ),
                        reason_code="CIRCULAR_2NODE_PINGPONG",
                        evidence_txns=cyc2_txns,
                        evidence_entities=[str(n) for n in pair],
                        computed_features=cyc2_feats,
                        graph_path=[str(pair[0]), str(pair[1]), str(pair[0])],
                        safe_evidence_summary=(
                            f"Rapid 2-node round-trip across {pair[0]} <-> {pair[1]} in {cyc2_feats['cycle_duration_hours']}h."
                        ),
                    )
                )

        # ── 3. INDEPENDENT FAN-IN, FAN-OUT & COLLECTION-DISTRIBUTION HUB ──
        flow_by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for s in flow_result["account_summaries"]:
            flow_by_node[s["account_id"]].append(s)

        for node in sorted(G.nodes):
            if self._time_exceeded(start_time):
                caveats.append("Execution time budget reached during fan-in/fan-out analysis.")
                is_partial = True
                break

            in_edges = sorted([d for _, _, d in G.in_edges(node, data=True) if d.get("source") != node], key=lambda e: (e["timestamp"], e["txn_id"]))
            out_edges = sorted([d for _, _, d in G.out_edges(node, data=True) if d.get("target") != node], key=lambda e: (e["timestamp"], e["txn_id"]))

            # Group by currency to avoid cross-currency summation
            in_by_curr: dict[str, list[dict[str, Any]]] = defaultdict(list)
            out_by_curr: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for e in in_edges:
                in_by_curr[str(e.get("currency") or "UNSPECIFIED")].append(e)
            for e in out_edges:
                out_by_curr[str(e.get("currency") or "UNSPECIFIED")].append(e)

            for curr in sorted(set(in_by_curr.keys()) | set(out_by_curr.keys())):
                c_in = in_by_curr[curr]
                c_out = out_by_curr[curr]

                # Best window for unique senders (FAN_IN)
                best_in_win: list[dict[str, Any]] = []
                best_in_senders: set[str] = set()
                for anchor in c_in:
                    w_end = anchor["timestamp"] + timedelta(hours=self.fan_window_hours)
                    win = [e for e in c_in if anchor["timestamp"] <= e["timestamp"] <= w_end]
                    senders = {str(e["source"]) for e in win}
                    if len(senders) > len(best_in_senders):
                        best_in_senders = senders
                        best_in_win = win

                # Best window for unique receivers (FAN_OUT)
                best_out_win: list[dict[str, Any]] = []
                best_out_receivers: set[str] = set()
                for anchor in c_out:
                    w_end = anchor["timestamp"] + timedelta(hours=self.fan_window_hours)
                    win = [e for e in c_out if anchor["timestamp"] <= e["timestamp"] <= w_end]
                    receivers = {str(e["target"]) for e in win}
                    if len(receivers) > len(best_out_receivers):
                        best_out_receivers = receivers
                        best_out_win = win

                in_vol = sum(float(e["amount"]) for e in best_in_win)
                out_vol = sum(float(e["amount"]) for e in best_out_win)
                avg_in_ticket = (in_vol / len(best_in_win)) if best_in_win else 0.0

                node_flows = [f for f in flow_by_node.get(str(node), []) if f["currency"] == curr]
                matched_flow_amt = sum(f["total_matched_amount"] for f in node_flows)
                node_pt_ratio = max((f["pass_through_ratio"] for f in node_flows), default=0.0)

                # Check Collection-Distribution Hub first (fan-in chronologically followed by fan-out)
                is_hub = False
                if len(best_in_senders) >= self.hub_threshold and len(best_out_receivers) >= self.hub_threshold:
                    med_in_ts = best_in_win[len(best_in_win) // 2]["timestamp"]
                    med_out_ts = best_out_win[len(best_out_win) // 2]["timestamp"]
                    hub_in_purposes = [normalize_purpose(e.get("purpose"), e.get("purpose_code")) for e in best_in_win]
                    hub_out_purposes = [normalize_purpose(e.get("purpose"), e.get("purpose_code")) for e in best_out_win]
                    commercial_in = bool(hub_in_purposes) and all(
                        p in ("PG_SETTLEMENT", "MERCHANT_SETTLEMENT", "MARKETPLACE_ORDER", "RETAIL_SALE")
                        for p in hub_in_purposes
                    )
                    commercial_out = bool(hub_out_purposes) and all(
                        p in ("PG_SETTLEMENT", "MERCHANT_SETTLEMENT", "VENDOR_INVOICE", "PAYROLL", "SALARY")
                        for p in hub_out_purposes
                    )
                    hub_hr_risk = any(
                        classify_jurisdiction_risk(e.get("origin_country") or e.get("destination_country") or e.get("country")) == "HIGH"
                        for e in (best_in_win + best_out_win)
                    )
                    is_verified_clearing_hub = is_commercial_profile and commercial_in and commercial_out and not hub_hr_risk
                    if not is_verified_clearing_hub and med_out_ts >= med_in_ts and matched_flow_amt >= 150000.0 and node_pt_ratio >= 0.50:
                        is_hub = True
                        ev_txns = [str(e["txn_id"]) for e in best_in_win[:6]] + [str(e["txn_id"]) for e in best_out_win[:6]]
                        findings.append(
                            DetectionFinding(
                                finding_id=f"FIND_GRAPH_HUB_{uuid4().hex[:8]}",
                                run_id="",
                                detector_id="graph_detector",
                                detector_version=GRAPH_DETECTOR_VERSION,
                                finding_code="COLLECTION_DISTRIBUTION_HUB",
                                typology="Collection-Distribution Hub",
                                severity=Severity.HIGH,
                                score=0.89,
                                raw_score=float(len(best_in_senders) + len(best_out_receivers)),
                                confidence_or_quality=0.90,
                                reason=(
                                    f"Account {node} ({curr}) operated as a collection-distribution hub: "
                                    f"{len(best_in_senders)} unique senders remitted {curr} {in_vol:,.2f}, followed by "
                                    f"disbursements of {curr} {out_vol:,.2f} to {len(best_out_receivers)} unique receivers "
                                    f"({node_pt_ratio*100:.1f}% FIFO flow conservation)."
                                ),
                                reason_code="COLLECTION_DISTRIBUTION_HUB_MOTIF",
                                evidence_txns=ev_txns,
                                evidence_entities=[str(node)] + sorted(best_in_senders)[:4] + sorted(best_out_receivers)[:4],
                                computed_features={
                                    "currency": curr,
                                    "unique_senders": len(best_in_senders),
                                    "unique_receivers": len(best_out_receivers),
                                    "total_incoming_amount": round(in_vol, 2),
                                    "total_outgoing_amount": round(out_vol, 2),
                                    "matched_flow_amount": round(matched_flow_amt, 2),
                                    "flow_conservation_ratio": round(node_pt_ratio, 4),
                                },
                                safe_evidence_summary=(
                                    f"Collection-distribution hub on {node}: {len(best_in_senders)} unique senders -> "
                                    f"{len(best_out_receivers)} unique receivers ({curr} {matched_flow_amt:,.2f} matched)."
                                ),
                            )
                        )

                # Standalone FAN_IN (with context-aware commercial settlement guard)
                if not is_hub and len(best_in_senders) >= self.fan_threshold and in_vol >= self.min_fan_amount:
                    in_span_h = (best_in_win[-1]["timestamp"] - best_in_win[0]["timestamp"]).total_seconds() / 3600.0
                    in_purposes = [normalize_purpose(e.get("purpose"), e.get("purpose_code")) for e in best_in_win]
                    has_legit_inflow_purpose = bool(in_purposes) and all(
                        p in ("POS_SETTLEMENT", "MARKETPLACE_ORDER", "RETAIL_SALE", "PG_SETTLEMENT", "MERCHANT_SETTLEMENT", "VENDOR_INVOICE")
                        for p in in_purposes
                    )
                    has_high_risk_origin = any(classify_jurisdiction_risk(e.get("origin_country") or e.get("country")) == "HIGH" for e in best_in_win)
                    is_micro_retail = (avg_in_ticket < 10000.0) and (node_pt_ratio < 0.40) and (
                        is_commercial_profile or has_legit_inflow_purpose
                    )
                    is_legit_commercial_collection = (
                        is_commercial_profile and has_legit_inflow_purpose and not has_high_risk_origin and node_pt_ratio < 0.30
                    )
                    if not is_micro_retail and not is_legit_commercial_collection and (avg_in_ticket >= 15000.0 or (in_span_h <= 48.0 and node_pt_ratio >= 0.40)):
                        ev_txns = [str(e["txn_id"]) for e in best_in_win]
                        findings.append(
                            DetectionFinding(
                                finding_id=f"FIND_GRAPH_FANIN_{uuid4().hex[:8]}",
                                run_id="",
                                detector_id="graph_detector",
                                detector_version=GRAPH_DETECTOR_VERSION,
                                finding_code="FAN_IN",
                                typology="Fan-In Aggregation",
                                severity=Severity.HIGH,
                                score=round(min(0.92, 0.72 + 0.03 * len(best_in_senders)), 4),
                                raw_score=float(len(best_in_senders)),
                                confidence_or_quality=0.89,
                                reason=(
                                    f"{len(best_in_senders)} distinct sending accounts transferred {curr} {in_vol:,.2f} "
                                    f"(avg ticket {curr} {avg_in_ticket:,.2f}) into {node} within {in_span_h:.1f} hours."
                                ),
                                reason_code="FAN_IN_AGGREGATION_MOTIF",
                                evidence_txns=ev_txns[:15],
                                evidence_entities=[str(node)] + sorted(best_in_senders)[:6],
                                computed_features={
                                    "primary_account": str(node),
                                    "currency": curr,
                                    "unique_senders": len(best_in_senders),
                                    "total_incoming_amount": round(in_vol, 2),
                                    "avg_ticket_amount": round(avg_in_ticket, 2),
                                    "window_hours": round(in_span_h, 2),
                                },
                                safe_evidence_summary=(
                                    f"Fan-in aggregation: {len(best_in_senders)} unique senders transferred "
                                    f"{curr} {in_vol:,.2f} to {node} in {in_span_h:.1f}h."
                                ),
                            )
                        )

                # Standalone FAN_OUT (with anti-vendor/payroll false-positive guard)
                if not is_hub and len(best_out_receivers) >= self.fan_threshold and out_vol >= self.min_fan_amount:
                    out_span_h = (best_out_win[-1]["timestamp"] - best_out_win[0]["timestamp"]).total_seconds() / 3600.0
                    out_amts = [float(e["amount"]) for e in best_out_win]
                    out_mean = sum(out_amts) / len(out_amts)
                    out_cv = (statistics.pstdev(out_amts) / out_mean) if (len(out_amts) > 1 and out_mean > 0) else 0.0
                    has_high_risk_dest = any(classify_jurisdiction_risk(e.get("destination_country") or e.get("country")) == "HIGH" for e in best_out_win)
                    out_purposes = [normalize_purpose(e.get("purpose"), e.get("purpose_code")) for e in best_out_win]
                    has_vendor_purpose = bool(out_purposes) and all(
                        p in ("VENDOR_INVOICE", "SUPPLIER", "PAYROLL", "SALARY", "TAX", "MERCHANT_SETTLEMENT")
                        for p in out_purposes
                    )

                    corroborated = (
                        (out_cv <= 0.18)
                        or (node_pt_ratio >= 0.50)
                        or has_high_risk_dest
                        or (out_span_h <= 24.0 and not is_commercial_profile and not has_vendor_purpose)
                    )
                    if corroborated and not (has_vendor_purpose and is_commercial_profile and not has_high_risk_dest and node_pt_ratio < 0.30):
                        ev_txns = [str(e["txn_id"]) for e in best_out_win]
                        findings.append(
                            DetectionFinding(
                                finding_id=f"FIND_GRAPH_FANOUT_{uuid4().hex[:8]}",
                                run_id="",
                                detector_id="graph_detector",
                                detector_version=GRAPH_DETECTOR_VERSION,
                                finding_code="FAN_OUT",
                                typology="Fan-Out Layering / Disbursement",
                                severity=Severity.HIGH,
                                score=round(min(0.91, 0.70 + 0.03 * len(best_out_receivers)), 4),
                                raw_score=float(len(best_out_receivers)),
                                confidence_or_quality=0.88,
                                reason=(
                                    f"Account {node} dispersed {curr} {out_vol:,.2f} across {len(best_out_receivers)} unique "
                                    f"receiving accounts within {out_span_h:.1f} hours (amount CV={out_cv:.2f}, "
                                    f"inflow-funded ratio={node_pt_ratio*100:.1f}%)."
                                ),
                                reason_code="FAN_OUT_DISPERSAL_MOTIF",
                                evidence_txns=ev_txns[:15],
                                evidence_entities=[str(node)] + sorted(best_out_receivers)[:6],
                                computed_features={
                                    "primary_account": str(node),
                                    "currency": curr,
                                    "unique_receivers": len(best_out_receivers),
                                    "total_outgoing_amount": round(out_vol, 2),
                                    "amount_cv": round(out_cv, 4),
                                    "inflow_funded_ratio": round(node_pt_ratio, 4),
                                    "window_hours": round(out_span_h, 2),
                                },
                                safe_evidence_summary=(
                                    f"Fan-out dispersal: {node} sent {curr} {out_vol:,.2f} to "
                                    f"{len(best_out_receivers)} unique recipients in {out_span_h:.1f}h."
                                ),
                            )
                        )

        # ── 4. MULTI-HOP LAYERING (Chronological >= 3-hop paths, balanced per-root budget + maximal deduplication) ──
        candidate_chains: list[tuple[list[str], list[dict[str, Any]]]] = []
        max_depth = max(3, min(self.max_layering_hops, 6))
        max_global_paths = max(self.max_candidate_paths, 250)
        layering_truncated = False

        def _dfs_layering(curr_node: str, path_nodes: list[str], path_edges: list[dict[str, Any]], root_count: list[int]) -> None:
            nonlocal layering_truncated
            if len(candidate_chains) >= max_global_paths:
                layering_truncated = True
                return
            if self._time_exceeded(start_time) or root_count[0] >= 15:
                return
            if len(path_edges) >= 3:
                candidate_chains.append((list(path_nodes), list(path_edges)))
                root_count[0] += 1
            if len(path_edges) >= max_depth:
                return

            last_edge = path_edges[-1]
            last_ts = last_edge["timestamp"]
            last_amt = float(last_edge["amount"])
            curr_val = str(last_edge.get("currency") or "UNSPECIFIED")

            for _, nxt, edata in G.out_edges(curr_node, data=True):
                if nxt in path_nodes:
                    continue
                if str(edata.get("currency") or "UNSPECIFIED") != curr_val:
                    continue
                if edata["timestamp"] < last_ts:
                    continue
                if (edata["timestamp"] - path_edges[0]["timestamp"]).total_seconds() / 3600.0 > self.layering_max_hours:
                    continue
                nxt_amt = float(edata["amount"])
                if last_amt <= 0 or nxt_amt <= 0:
                    continue
                hop_ratio = nxt_amt / last_amt
                if not (0.45 <= hop_ratio <= 1.10):
                    continue
                _dfs_layering(str(nxt), path_nodes + [str(nxt)], path_edges + [edata], root_count)

        for u, v, edata in sorted(G.edges(data=True), key=lambda x: (x[2]["timestamp"], x[2]["txn_id"])):
            if len(candidate_chains) >= max_global_paths:
                layering_truncated = True
                break
            if self._time_exceeded(start_time):
                caveats.append("Execution time budget reached during multi-hop layering search.")
                is_partial = True
                break
            if str(u) == str(v) or float(edata["amount"]) < 50000.0:
                continue
            _dfs_layering(str(v), [str(u), str(v)], [edata], [0])

        if layering_truncated:
            caveats.append(f"Multi-hop layering search reached global path cap ({max_global_paths}); longer chains prioritized within cap.")
            is_partial = True

        # Keep maximal chains (suppress strict sub-paths of longer chains)
        candidate_chains.sort(key=lambda item: len(item[1]), reverse=True)
        emitted_chain_edge_sets: list[set[str]] = []
        for path_nodes, path_edges in candidate_chains:
            edge_id_set = {str(e["txn_id"]) for e in path_edges}
            if any(edge_id_set.issubset(existing) for existing in emitted_chain_edge_sets):
                continue
            emitted_chain_edge_sets.append(edge_id_set)

            amounts = [float(e["amount"]) for e in path_edges]
            flow_cons = min(amounts) / max(amounts)
            if flow_cons < 0.45:
                continue
            duration_h = (path_edges[-1]["timestamp"] - path_edges[0]["timestamp"]).total_seconds() / 3600.0
            curr = str(path_edges[0].get("currency") or "UNSPECIFIED")
            hops = len(path_edges)
            chain_txns = [str(e["txn_id"]) for e in path_edges]

            findings.append(
                DetectionFinding(
                    finding_id=f"FIND_GRAPH_LAY_{uuid4().hex[:8]}",
                    run_id="",
                    detector_id="graph_detector",
                    detector_version=GRAPH_DETECTOR_VERSION,
                    finding_code="MULTI_HOP_LAYERING",
                    typology="Multi-Hop Layering",
                    severity=Severity.CRITICAL if hops >= 5 else Severity.HIGH,
                    score=round(min(0.95, 0.78 + 0.03 * hops), 4),
                    raw_score=float(hops),
                    confidence_or_quality=0.91,
                    reason=(
                        f"Chronological {hops}-hop layering chain ({' -> '.join(path_nodes)}) moved "
                        f"{curr} {amounts[0]:,.2f} to {curr} {amounts[-1]:,.2f} across {len(path_nodes)} entities "
                        f"in {duration_h:.1f} hours ({flow_cons*100:.1f}% flow conservation)."
                    ),
                    reason_code=f"MULTI_HOP_LAYERING_{hops}HOP",
                    evidence_txns=chain_txns,
                    evidence_entities=path_nodes,
                    computed_features={
                        "hop_count": hops,
                        "currency": curr,
                        "origin_amount": round(amounts[0], 2),
                        "terminal_amount": round(amounts[-1], 2),
                        "flow_conservation_ratio": round(flow_cons, 4),
                        "duration_hours": round(duration_h, 2),
                    },
                    graph_path=path_nodes,
                    safe_evidence_summary=(
                        f"{hops}-hop chronological layering chain across {len(path_nodes)} entities over {duration_h:.1f}h."
                    ),
                )
            )
            if len(emitted_chain_edge_sets) >= 5:
                break

        # ── 5. SCATTER-GATHER DETECTION (S -> {M_i} -> D, D != S) ──
        for origin in sorted(G.nodes):
            if self._time_exceeded(start_time):
                break
            scatter_edges = [d for _, _, d in G.out_edges(origin, data=True) if d.get("target") != origin]
            if len({str(e["target"]) for e in scatter_edges}) < 2:
                continue

            # Map gather_target -> list of (scatter_edge, gather_edge)
            gather_candidates: dict[tuple[str, str], list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
            for s_edge in scatter_edges:
                mid = str(s_edge["target"])
                s_curr = str(s_edge.get("currency") or "UNSPECIFIED")
                for _, dst, g_edge in G.out_edges(mid, data=True):
                    dst_str = str(dst)
                    if dst_str in (str(origin), mid):
                        continue
                    if str(g_edge.get("currency") or "UNSPECIFIED") != s_curr:
                        continue
                    if g_edge["timestamp"] < s_edge["timestamp"]:
                        continue
                    delay = (g_edge["timestamp"] - s_edge["timestamp"]).total_seconds() / 3600.0
                    if delay <= self.scatter_gather_hours:
                        if 0.50 <= (float(g_edge["amount"]) / float(s_edge["amount"])) <= 1.15:
                            gather_candidates[(dst_str, s_curr)].append((s_edge, g_edge))

            for (gather_node, curr), pairs in gather_candidates.items():
                intermediaries = {str(s["target"]) for s, _ in pairs}
                if len(intermediaries) < 2:
                    continue
                s_txns = list({str(s["txn_id"]): s for s, _ in pairs}.values())
                g_txns = list({str(g["txn_id"]): g for _, g in pairs}.values())
                s_amt = sum(float(s["amount"]) for s in s_txns)
                g_amt = sum(float(g["amount"]) for g in g_txns)
                if s_amt < 150000.0 or g_amt < 100000.0:
                    continue
                duration_h = (max(g["timestamp"] for g in g_txns) - min(s["timestamp"] for s in s_txns)).total_seconds() / 3600.0
                ev_txns = [str(s["txn_id"]) for s in s_txns] + [str(g["txn_id"]) for g in g_txns]
                findings.append(
                    DetectionFinding(
                        finding_id=f"FIND_GRAPH_SG_{uuid4().hex[:8]}",
                        run_id="",
                        detector_id="graph_detector",
                        detector_version=GRAPH_DETECTOR_VERSION,
                        finding_code="SCATTER_GATHER",
                        typology="Scatter-Gather Layering",
                        severity=Severity.HIGH,
                        score=0.90,
                        raw_score=float(len(intermediaries)),
                        confidence_or_quality=0.89,
                        reason=(
                            f"Scatter-gather topology detected: {origin} dispersed {curr} {s_amt:,.2f} across "
                            f"{len(intermediaries)} intermediaries ({', '.join(sorted(intermediaries)[:4])}), "
                            f"which subsequently reconsolidated {curr} {g_amt:,.2f} into {gather_node} within {duration_h:.1f}h."
                        ),
                        reason_code="SCATTER_GATHER_MOTIF",
                        evidence_txns=ev_txns[:15],
                        evidence_entities=[str(origin)] + sorted(intermediaries)[:5] + [gather_node],
                        computed_features={
                            "origin_account": str(origin),
                            "gather_account": gather_node,
                            "intermediary_count": len(intermediaries),
                            "currency": curr,
                            "scattered_amount": round(s_amt, 2),
                            "gathered_amount": round(g_amt, 2),
                            "duration_hours": round(duration_h, 2),
                        },
                        graph_path=[str(origin), f"[{len(intermediaries)} intermediaries]", gather_node],
                        safe_evidence_summary=(
                            f"Scatter-gather flow: {origin} -> {len(intermediaries)} intermediaries -> {gather_node} "
                            f"({curr} {g_amt:,.2f} gathered in {duration_h:.1f}h)."
                        ),
                    )
                )

        # ── 6. CROSS-BORDER CHAINS (Versioned Jurisdiction Risk, NOT all foreign = risky) ──
        # Check cross-border multi-hop chains OR rapid pass-through to HIGH-risk jurisdictions
        for path_nodes, path_edges in candidate_chains:
            countries = []
            for e in path_edges:
                for c_key in ("origin_country", "destination_country", "country"):
                    nc = normalize_country_code(e.get(c_key))
                    if nc and nc not in ("UNSPECIFIED", "UNKNOWN"):
                        if not countries or countries[-1] != nc:
                            countries.append(nc)
            foreign_countries = [c for c in dict.fromkeys(countries) if is_foreign_country(c)]
            high_risk_hits = [c for c in foreign_countries if classify_jurisdiction_risk(c) == "HIGH"]
            if len(foreign_countries) >= 2 or (len(foreign_countries) >= 1 and high_risk_hits):
                curr = str(path_edges[0].get("currency") or "UNSPECIFIED")
                findings.append(
                    DetectionFinding(
                        finding_id=f"FIND_GRAPH_XB_{uuid4().hex[:8]}",
                        run_id="",
                        detector_id="graph_detector",
                        detector_version=GRAPH_DETECTOR_VERSION,
                        finding_code="CROSS_BORDER_CHAINS",
                        typology="Cross-Border Layering Chain",
                        severity=Severity.HIGH if high_risk_hits else Severity.MEDIUM,
                        score=0.88 if high_risk_hits else 0.74,
                        raw_score=float(len(foreign_countries)),
                        confidence_or_quality=0.88,
                        reason=(
                            f"Cross-border transaction chain traversed jurisdictions {' -> '.join(countries)} "
                            f"(high-risk jurisdictions: {', '.join(high_risk_hits) if high_risk_hits else 'None'}; "
                            f"config: {JURISDICTION_RISK_VERSION})."
                        ),
                        reason_code="CROSS_BORDER_MULTI_JURISDICTION_CHAIN",
                        evidence_txns=[str(e["txn_id"]) for e in path_edges],
                        evidence_entities=path_nodes,
                        computed_features={
                            "jurisdiction_path": countries,
                            "foreign_jurisdictions": foreign_countries,
                            "high_risk_jurisdictions": high_risk_hits,
                            "currency": curr,
                            "jurisdiction_config_version": JURISDICTION_RISK_VERSION,
                        },
                        graph_path=path_nodes,
                        safe_evidence_summary=(
                            f"Cross-border layering chain across {', '.join(countries)}."
                        ),
                    )
                )
                break

        # Also check pass-through flows ending in HIGH-risk jurisdictions (not low-risk B2B)
        for acc_sum in flow_result["account_summaries"]:
            links = acc_sum["matched_links"]
            if not links or acc_sum["total_matched_amount"] < 200000.0:
                continue
            hr_links = []
            jurisdictions_seen = set()
            for l in links:
                # look up out edge destination country
                out_e = next((d for _, _, d in G.out_edges(acc_sum["account_id"], data=True) if str(d.get("txn_id")) == l["out_txn_id"]), None)
                in_e = next((d for _, _, d in G.in_edges(acc_sum["account_id"], data=True) if str(d.get("txn_id")) == l["in_txn_id"]), None)
                for edge_ref in (in_e, out_e):
                    if edge_ref:
                        for c_key in ("origin_country", "destination_country", "country"):
                            nc = normalize_country_code(edge_ref.get(c_key))
                            if is_foreign_country(nc):
                                jurisdictions_seen.add(nc)
                if out_e and classify_jurisdiction_risk(out_e.get("destination_country") or out_e.get("country")) == "HIGH":
                    hr_links.append(l)

            if hr_links and not any(f.finding_code == "CROSS_BORDER_CHAINS" and acc_sum["account_id"] in f.evidence_entities for f in findings):
                ev_txns = list(dict.fromkeys([l["in_txn_id"] for l in hr_links[:5]] + [l["out_txn_id"] for l in hr_links[:5]]))
                findings.append(
                    DetectionFinding(
                        finding_id=f"FIND_GRAPH_XB_{uuid4().hex[:8]}",
                        run_id="",
                        detector_id="graph_detector",
                        detector_version=GRAPH_DETECTOR_VERSION,
                        finding_code="CROSS_BORDER_CHAINS",
                        typology="Cross-Border High-Risk Transit",
                        severity=Severity.HIGH,
                        score=0.87,
                        raw_score=float(len(hr_links)),
                        confidence_or_quality=0.89,
                        reason=(
                            f"Matched pass-through funds ({acc_sum['currency']} {sum(l['allocated_amount'] for l in hr_links):,.2f}) "
                            f"were routed through {acc_sum['account_id']} to elevated-risk jurisdiction(s): "
                            f"{', '.join(sorted(jurisdictions_seen))} (config: {JURISDICTION_RISK_VERSION})."
                        ),
                        reason_code="CROSS_BORDER_HIGH_RISK_CORRIDOR",
                        evidence_txns=ev_txns,
                        evidence_entities=[acc_sum["account_id"]],
                        computed_features={
                            "foreign_jurisdictions": sorted(jurisdictions_seen),
                            "high_risk_links_count": len(hr_links),
                            "currency": acc_sum["currency"],
                            "jurisdiction_config_version": JURISDICTION_RISK_VERSION,
                        },
                        safe_evidence_summary=(
                            f"Cross-border pass-through routed to {', '.join(sorted(jurisdictions_seen))}."
                        ),
                    )
                )

        # ── 7. ACCOUNT-LEVEL BEHAVIOURAL TYPOLOGIES (Structuring, Dormancy, Counterparty Network) ──
        # Structuring is evaluated per target account across FX-normalized INR amounts so currency splitting
        # or sender/receiver DB representations cannot mask sub-threshold bands.
        txns_by_account_inr: dict[str, list[dict[str, Any]]] = defaultdict(list)
        txns_by_account_curr: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for t in settled_txns:
            cand_accs: list[str] = []
            for ep in (t.get("from_account_id"), t.get("to_account_id"), t.get("account_id")):
                ep_s = str(ep or "").strip()
                if ep_s and ep_s not in cand_accs:
                    if not target_account_ids or ep_s in target_account_ids:
                        cand_accs.append(ep_s)
            if not cand_accs and not target_account_ids:
                cand_accs = [str(t["account_id"])]
            amt_inr, fx_ok = convert_to_inr(t["amount"], t["currency"])
            for acc in cand_accs:
                txns_by_account_curr[(acc, t["currency"])].append(t)
                if fx_ok and amt_inr is not None:
                    txns_by_account_inr[acc].append({**t, "amount_inr": float(amt_inr)})

        for acc in sorted(txns_by_account_inr.keys()):
            acc_inr_txns = sorted(txns_by_account_inr[acc], key=lambda x: (x["timestamp_dt"], x["txn_id"]))
            # 7A. STRUCTURING / SMURFING (INR-normalized windowed near-threshold repetition)
            band_specs = [
                ("CASH_50K_BAND", 35000.0, 50000.0, 6, 250000.0),
                ("CTR_10L_BAND", 700000.0, 1000000.0, 4, 1000000.0),
            ]
            structuring_emitted = False
            for band_name, low_b, high_b, min_cnt, min_sum in band_specs:
                if structuring_emitted:
                    break
                if band_name == "CASH_50K_BAND":
                    band_txns = [t for t in acc_inr_txns if is_cash_transaction(t) and low_b <= float(t["amount_inr"]) < high_b]
                else:
                    band_txns = [t for t in acc_inr_txns if low_b <= float(t["amount_inr"]) < high_b]
                if len(band_txns) < min_cnt:
                    continue
                for idx, anchor in enumerate(band_txns):
                    w_end = anchor["timestamp_dt"] + timedelta(days=7)
                    win = [t for t in band_txns[idx:] if t["timestamp_dt"] <= w_end]
                    win_sum = sum(float(t["amount_inr"]) for t in win)
                    if len(win) >= min_cnt and win_sum >= min_sum:
                        span_days = max((win[-1]["timestamp_dt"] - win[0]["timestamp_dt"]).total_seconds() / 86400.0, 0.1)
                        distinct_cps = len({str(t.get("counterparty") or t.get("source")) for t in win})
                        curr_set = sorted({str(t["currency"]) for t in win})
                        curr_label = curr_set[0] if len(curr_set) == 1 else "INR_EQUIV"
                        findings.append(
                            DetectionFinding(
                                finding_id=f"FIND_GRAPH_STR_{uuid4().hex[:8]}",
                                run_id="",
                                detector_id="graph_detector",
                                detector_version=GRAPH_DETECTOR_VERSION,
                                finding_code="STRUCTURING",
                                typology="Structuring / Smurfing",
                                severity=Severity.HIGH if len(win) < 12 else Severity.CRITICAL,
                                score=round(min(0.94, 0.80 + 0.01 * len(win)), 4),
                                raw_score=float(len(win)),
                                confidence_or_quality=0.91,
                                reason=(
                                    f"Account {acc} executed {len(win)} transactions (INR {win_sum:,.2f} equivalent total across {', '.join(curr_set)}) "
                                    f"in the INR {low_b:,.0f}-{high_b:,.0f} sub-threshold band within {span_days:.1f} days "
                                    f"across {distinct_cps} counterparties."
                                ),
                                reason_code="STRUCTURING_NEAR_THRESHOLD_CLUSTER",
                                evidence_txns=[str(t["txn_id"]) for t in win[:15]],
                                evidence_entities=[acc],
                                computed_features={
                                    "band": band_name,
                                    "currency": curr_label,
                                    "currencies": curr_set,
                                    "transaction_count": len(win),
                                    "total_amount_inr": round(win_sum, 2),
                                    "avg_amount_inr": round(win_sum / len(win), 2),
                                    "window_days": round(span_days, 2),
                                    "distinct_counterparties": distinct_cps,
                                },
                                safe_evidence_summary=(
                                    f"Sub-threshold structuring ({band_name}): {len(win)} txns totaling "
                                    f"INR {win_sum:,.2f} eq. in {span_days:.1f} days."
                                ),
                            )
                        )
                        structuring_emitted = True
                        break

        for (acc, curr), acc_txns in sorted(txns_by_account_curr.items()):
            acc_txns.sort(key=lambda x: (x["timestamp_dt"], x["txn_id"]))

            # 7B. DORMANT ACCOUNT ACTIVATION (honors documented legitimate explanations)
            if len(acc_txns) >= 3:
                max_gap_days = 0.0
                gap_idx = -1
                for i in range(1, len(acc_txns)):
                    gap_d = (acc_txns[i]["timestamp_dt"] - acc_txns[i - 1]["timestamp_dt"]).total_seconds() / 86400.0
                    if gap_d > max_gap_days:
                        max_gap_days = gap_d
                        gap_idx = i

                if max_gap_days >= self.dormancy_days and gap_idx > 0:
                    pre_txns = acc_txns[:gap_idx]
                    wake_ts = acc_txns[gap_idx]["timestamp_dt"]
                    post_burst = [
                        t for t in acc_txns[gap_idx:]
                        if (t["timestamp_dt"] - wake_ts).total_seconds() / 86400.0 <= 7.0
                    ]
                    dormancy_explained = bool(
                        (customer_context or {}).get("dormancy_explained")
                        or any(
                            isinstance(t.get("metadata_json"), dict)
                            and (t["metadata_json"].get("documented_explanation") or t["metadata_json"].get("legitimate_purpose_verified") is True)
                            for t in post_burst
                        )
                    )
                    pre_avg = sum(float(t["amount"]) for t in pre_txns) / len(pre_txns)
                    post_sum = sum(float(t["amount"]) for t in post_burst)
                    if not dormancy_explained and len(post_burst) >= 2 and post_sum >= 200000.0 and post_sum >= max(pre_avg * 5.0, 200000.0):
                        findings.append(
                            DetectionFinding(
                                finding_id=f"FIND_GRAPH_DORM_{uuid4().hex[:8]}",
                                run_id="",
                                detector_id="graph_detector",
                                detector_version=GRAPH_DETECTOR_VERSION,
                                finding_code="DORMANT_ACCOUNT_ACTIVATION",
                                typology="Dormant Account Activation",
                                severity=Severity.HIGH,
                                score=0.84,
                                raw_score=round(max_gap_days, 1),
                                confidence_or_quality=0.86,
                                reason=(
                                    f"Account {acc} was inactive for {max_gap_days:.0f} days (prior avg {curr} {pre_avg:,.2f}), "
                                    f"followed by {len(post_burst)} transactions totaling {curr} {post_sum:,.2f} within 7 days."
                                ),
                                reason_code="DORMANT_SUDDEN_ACTIVATION",
                                evidence_txns=[str(pre_txns[-1]["txn_id"])] + [str(t["txn_id"]) for t in post_burst[:10]],
                                evidence_entities=[acc],
                                computed_features={
                                    "dormancy_gap_days": round(max_gap_days, 1),
                                    "pre_dormancy_avg_amount": round(pre_avg, 2),
                                    "post_dormancy_7d_count": len(post_burst),
                                    "post_dormancy_7d_volume": round(post_sum, 2),
                                    "currency": curr,
                                },
                                safe_evidence_summary=(
                                    f"Dormant account ({max_gap_days:.0f}d gap) activated with {len(post_burst)} txns "
                                    f"totaling {curr} {post_sum:,.2f}."
                                ),
                            )
                        )

            # 7C. UNUSUAL COUNTERPARTY NETWORK
            if len(acc_txns) >= 6:
                latest_ts = acc_txns[-1]["timestamp_dt"]
                recent_cutoff = latest_ts - timedelta(days=14)
                prior_txns = [t for t in acc_txns if t["timestamp_dt"] < recent_cutoff]
                recent_txns = [t for t in acc_txns if t["timestamp_dt"] >= recent_cutoff]

                if len(prior_txns) >= 3 and len(recent_txns) >= self.new_cp_threshold:
                    prior_cps = {
                        str(t["target"] if t["source"] == acc else t["source"])
                        for t in prior_txns
                    }
                    recent_cps = {
                        str(t["target"] if t["source"] == acc else t["source"])
                        for t in recent_txns
                    }
                    new_cps = recent_cps - prior_cps
                    new_ratio = (len(new_cps) / len(recent_cps)) if recent_cps else 0.0
                    new_cp_txns = [
                        t for t in recent_txns
                        if (t["target"] if t["source"] == acc else t["source"]) in new_cps
                    ]
                    new_cp_vol = sum(float(t["amount"]) for t in new_cp_txns)

                    if len(new_cps) >= self.new_cp_threshold and new_ratio >= 0.70 and new_cp_vol >= 200000.0:
                        findings.append(
                            DetectionFinding(
                                finding_id=f"FIND_GRAPH_CPNET_{uuid4().hex[:8]}",
                                run_id="",
                                detector_id="graph_detector",
                                detector_version=GRAPH_DETECTOR_VERSION,
                                finding_code="UNUSUAL_COUNTERPARTY_NETWORK",
                                typology="Unusual Counterparty Network",
                                severity=Severity.HIGH,
                                score=0.82,
                                raw_score=float(len(new_cps)),
                                confidence_or_quality=0.85,
                                reason=(
                                    f"Account {acc} transacted with {len(new_cps)} brand-new counterparties "
                                    f"({new_ratio*100:.0f}% of recent counterparties, volume {curr} {new_cp_vol:,.2f}) "
                                    f"with no prior history in earlier baseline ({len(prior_cps)} historical counterparties)."
                                ),
                                reason_code="NEW_COUNTERPARTY_SURGE",
                                evidence_txns=[str(t["txn_id"]) for t in new_cp_txns[:12]],
                                evidence_entities=[acc] + sorted(new_cps)[:6],
                                computed_features={
                                    "new_counterparties_count": len(new_cps),
                                    "prior_counterparties_count": len(prior_cps),
                                    "new_counterparty_ratio": round(new_ratio, 4),
                                    "new_counterparty_volume": round(new_cp_vol, 2),
                                    "currency": curr,
                                },
                                safe_evidence_summary=(
                                    f"Unusual counterparty shift: {len(new_cps)} new counterparties ({curr} {new_cp_vol:,.2f}) "
                                    f"in 14d window."
                                ),
                            )
                        )

        # ── 8. SHARED BENEFICIAL OWNERSHIP / MULTI-ACCOUNT INTERNAL CONCENTRATION ──
        # Scope strictly to customer's own/joint accounts and normalize amounts via convert_to_inr()
        owned_accounts = (
            customer_accounts
            if customer_accounts is not None
            else (
                [a for a in (accounts or []) if not target_account_ids or str(a.get("account_id")) in target_account_ids]
            )
        )
        if owned_accounts and len(owned_accounts) >= 3 and not is_commercial_profile:
            acc_id_set = {str(a.get("account_id")) for a in owned_accounts if a.get("account_id")}
            joint_accs = {str(a.get("account_id")) for a in owned_accounts if a.get("is_joint") or str(a.get("ownership_role") or "") in ("JOINT_HOLDER", "BENEFICIAL_OWNER")}
            inter_acc_txns = [
                t for t in settled_txns
                if str(t.get("source")) in acc_id_set and str(t.get("target")) in acc_id_set and str(t.get("source")) != str(t.get("target"))
            ]
            inter_vol_inr = 0.0
            for t in inter_acc_txns:
                amt_inr, fx_ok = convert_to_inr(t["amount"], t.get("currency", "INR"))
                if fx_ok and amt_inr is not None:
                    inter_vol_inr += float(amt_inr)
            if (len(joint_accs) >= 1 or len(acc_id_set) >= 3) and len(inter_acc_txns) >= 3 and inter_vol_inr >= 200000.0:
                findings.append(
                    DetectionFinding(
                        finding_id=f"FIND_GRAPH_OWN_{uuid4().hex[:8]}",
                        run_id="",
                        detector_id="graph_detector",
                        detector_version=GRAPH_DETECTOR_VERSION,
                        finding_code="SHARED_BENEFICIAL_OWNERSHIP",
                        typology="Common Ownership / Multi-Account Layering",
                        severity=Severity.HIGH,
                        score=0.79,
                        raw_score=float(len(inter_acc_txns)),
                        confidence_or_quality=0.84,
                        reason=(
                            f"{len(acc_id_set)} related/jointly owned accounts executed {len(inter_acc_txns)} inter-account "
                            f"transfers totaling INR {inter_vol_inr:,.2f} eq. without an established corporate treasury profile."
                        ),
                        reason_code="SHARED_OWNERSHIP_INTER_ACCOUNT_FLOW",
                        evidence_txns=[str(t["txn_id"]) for t in inter_acc_txns[:10]],
                        evidence_entities=sorted(acc_id_set)[:8],
                        computed_features={
                            "related_account_count": len(acc_id_set),
                            "joint_account_count": len(joint_accs),
                            "inter_account_txn_count": len(inter_acc_txns),
                            "inter_account_volume_inr": round(inter_vol_inr, 2),
                        },
                        safe_evidence_summary=(
                            f"{len(inter_acc_txns)} inter-account transfers (INR {inter_vol_inr:,.2f} eq.) across {len(acc_id_set)} related accounts."
                        ),
                    )
                )

        # Compute graph detector normalized score
        if findings:
            max_score = max(f.score for f in findings)
            corroboration_bonus = min(0.05, 0.015 * max(len({f.finding_code for f in findings}) - 1, 0))
            norm_score = min(1.0, max_score + corroboration_bonus)
        else:
            norm_score = 0.0

        weight = 0.40
        score_contrib = round(norm_score * weight, 4)
        elapsed = (time.perf_counter() - start_time) * 1000

        status = DetectorStatus.PARTIAL if is_partial else DetectorStatus.COMPLETE

        return DetectorExecutionResult(
            detector_name="graph_detector",
            detector_version=GRAPH_DETECTOR_VERSION,
            status=status,
            raw_score=round(norm_score, 4),
            normalized_score=round(norm_score, 4),
            weight=weight,
            score_contribution=score_contrib,
            findings=findings,
            execution_time_ms=round(elapsed, 2),
            caveats=caveats if caveats else [f"Evaluated {G.number_of_nodes()} verified nodes and {G.number_of_edges()} settled edges."],
        )
