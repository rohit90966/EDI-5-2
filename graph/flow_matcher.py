from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any

import networkx as nx


def _dec(val: Any) -> Decimal:
    try:
        return Decimal(str(val or 0)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, TypeError, ValueError):
        return Decimal("0.00")


def _to_f(val: Decimal) -> float:
    return float(val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


@dataclass
class MatchedFlowLink:
    account_id: str
    currency: str
    in_txn_id: str
    out_txn_id: str
    source_entity: str
    destination_entity: str
    allocated_amount: float
    inflow_total: float
    outflow_total: float
    delay_hours: float
    match_type: str  # DIRECT_REFERENCE_LINKED | INFERRED_AMOUNT_TIME_FLOW
    in_timestamp: str
    out_timestamp: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "currency": self.currency,
            "in_txn_id": self.in_txn_id,
            "out_txn_id": self.out_txn_id,
            "source_entity": self.source_entity,
            "destination_entity": self.destination_entity,
            "allocated_amount": round(self.allocated_amount, 2),
            "inflow_total": round(self.inflow_total, 2),
            "outflow_total": round(self.outflow_total, 2),
            "delay_hours": round(self.delay_hours, 2),
            "match_type": self.match_type,
            "in_timestamp": self.in_timestamp,
            "out_timestamp": self.out_timestamp,
        }


@dataclass
class AccountFlowSummary:
    account_id: str
    currency: str
    total_inflow: float
    total_outflow: float
    directly_linked_amount: float
    inferred_matched_amount: float
    total_matched_amount: float
    unmatched_inflow_amount: float
    unmatched_outflow_amount: float
    retained_amount: float
    pass_through_ratio: float
    median_delay_hours: float | None
    matched_links: list[dict[str, Any]] = field(default_factory=list)
    unmatched_inflows: list[dict[str, Any]] = field(default_factory=list)
    unmatched_outflows: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "currency": self.currency,
            "total_inflow": round(self.total_inflow, 2),
            "total_outflow": round(self.total_outflow, 2),
            "directly_linked_amount": round(self.directly_linked_amount, 2),
            "inferred_matched_amount": round(self.inferred_matched_amount, 2),
            "total_matched_amount": round(self.total_matched_amount, 2),
            "unmatched_inflow_amount": round(self.unmatched_inflow_amount, 2),
            "unmatched_outflow_amount": round(self.unmatched_outflow_amount, 2),
            "retained_amount": round(self.retained_amount, 2),
            "pass_through_ratio": round(self.pass_through_ratio, 4),
            "median_delay_hours": round(self.median_delay_hours, 2) if self.median_delay_hours is not None else None,
            "matched_links": self.matched_links,
            "unmatched_inflows": self.unmatched_inflows,
            "unmatched_outflows": self.unmatched_outflows,
        }


FLOW_MATCHING_METHODOLOGY = (
    "Chronological Capacity-Bounded FIFO Flow Matching: "
    "(1) Edges are isolated by (account_id, currency) so incompatible currencies are never combined without FX rates. "
    "(2) Outgoing transfers sharing an explicit reference_id with an earlier same-currency inflow are matched first as DIRECT_REFERENCE_LINKED. "
    "(3) Remaining outgoing transfers are matched in strict chronological order (FIFO) against prior available inflows within the configured lookback window "
    "(t_in <= t_out and delta <= max_window_hours) without ever allocating more than each inflow's remaining balance; these are labeled INFERRED_AMOUNT_TIME_FLOW. "
    "(4) Any unallocated credits or debits are explicitly separated into unmatched_inflows, unmatched_outflows, and retained_amount."
)


def match_financial_flows(
    G: nx.MultiDiGraph,
    max_window_hours: float = 72.0,
    target_accounts: set[str] | None = None,
) -> dict[str, Any]:
    """
    Performs deterministic, non-double-counting chronological FIFO flow matching
    across nodes in a validated MultiDiGraph.
    """
    node_list = sorted(target_accounts) if target_accounts else sorted(G.nodes)
    account_summaries: list[dict[str, Any]] = []
    all_matched_links: list[dict[str, Any]] = []

    for node in node_list:
        if node not in G:
            continue

        in_edges = [d for _, _, d in G.in_edges(node, data=True) if d.get("source") != d.get("target")]
        out_edges = [d for _, _, d in G.out_edges(node, data=True) if d.get("source") != d.get("target")]
        if not in_edges and not out_edges:
            continue

        # Partition strictly by currency
        by_currency_in: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_currency_out: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for e in in_edges:
            by_currency_in[str(e.get("currency") or "UNSPECIFIED")].append(e)
        for e in out_edges:
            by_currency_out[str(e.get("currency") or "UNSPECIFIED")].append(e)

        currencies = sorted(set(by_currency_in.keys()) | set(by_currency_out.keys()))
        for curr in currencies:
            curr_in = sorted(by_currency_in[curr], key=lambda e: (e["timestamp"], e["txn_id"]))
            curr_out = sorted(by_currency_out[curr], key=lambda e: (e["timestamp"], e["txn_id"]))

            in_lots = [
                {
                    "edge": e,
                    "remaining": _dec(e["amount"]),
                    "total": _dec(e["amount"]),
                    "ts": e["timestamp"],
                    "ref": e.get("reference_id"),
                }
                for e in curr_in
            ]
            out_lots = [
                {
                    "edge": e,
                    "remaining": _dec(e["amount"]),
                    "total": _dec(e["amount"]),
                    "ts": e["timestamp"],
                    "ref": e.get("reference_id"),
                }
                for e in curr_out
            ]

            eps = Decimal("0.00")
            links: list[MatchedFlowLink] = []

            # Pass 1: Direct reference_id matching within max_window_hours
            for ol in out_lots:
                if not ol["ref"]:
                    continue
                for il in in_lots:
                    if ol["remaining"] <= eps:
                        break
                    if il["remaining"] <= eps or il["ref"] != ol["ref"]:
                        continue
                    if ol["ts"] < il["ts"]:
                        continue
                    delay_h = (ol["ts"] - il["ts"]).total_seconds() / 3600.0
                    if delay_h > max_window_hours:
                        continue
                    alloc = min(ol["remaining"], il["remaining"])
                    il["remaining"] -= alloc
                    ol["remaining"] -= alloc
                    links.append(
                        MatchedFlowLink(
                            account_id=str(node),
                            currency=curr,
                            in_txn_id=str(il["edge"]["txn_id"]),
                            out_txn_id=str(ol["edge"]["txn_id"]),
                            source_entity=str(il["edge"]["source"]),
                            destination_entity=str(ol["edge"]["target"]),
                            allocated_amount=_to_f(alloc),
                            inflow_total=_to_f(il["total"]),
                            outflow_total=_to_f(ol["total"]),
                            delay_hours=delay_h,
                            match_type="DIRECT_REFERENCE_LINKED",
                            in_timestamp=il["ts"].isoformat(),
                            out_timestamp=ol["ts"].isoformat(),
                        )
                    )

            # Pass 2: Chronological FIFO matching within max_window_hours
            for ol in out_lots:
                if ol["remaining"] <= eps:
                    continue
                for il in in_lots:
                    if ol["remaining"] <= eps:
                        break
                    if il["remaining"] <= eps:
                        continue
                    if ol["ts"] < il["ts"]:
                        continue
                    delay_h = (ol["ts"] - il["ts"]).total_seconds() / 3600.0
                    if delay_h > max_window_hours:
                        continue
                    alloc = min(ol["remaining"], il["remaining"])
                    il["remaining"] -= alloc
                    ol["remaining"] -= alloc
                    links.append(
                        MatchedFlowLink(
                            account_id=str(node),
                            currency=curr,
                            in_txn_id=str(il["edge"]["txn_id"]),
                            out_txn_id=str(ol["edge"]["txn_id"]),
                            source_entity=str(il["edge"]["source"]),
                            destination_entity=str(il["edge"]["target"]),
                            allocated_amount=_to_f(alloc),
                            inflow_total=_to_f(il["total"]),
                            outflow_total=_to_f(ol["total"]),
                            delay_hours=delay_h,
                            match_type="INFERRED_AMOUNT_TIME_FLOW",
                            in_timestamp=il["ts"].isoformat(),
                            out_timestamp=ol["ts"].isoformat(),
                        )
                    )

            total_in_dec = sum((il["total"] for il in in_lots), Decimal("0.00"))
            total_out_dec = sum((ol["total"] for ol in out_lots), Decimal("0.00"))
            direct_dec = sum((_dec(l.allocated_amount) for l in links if l.match_type == "DIRECT_REFERENCE_LINKED"), Decimal("0.00"))
            inferred_dec = sum((_dec(l.allocated_amount) for l in links if l.match_type == "INFERRED_AMOUNT_TIME_FLOW"), Decimal("0.00"))
            total_matched_dec = direct_dec + inferred_dec
            unmatched_in_dec = sum((il["remaining"] for il in in_lots), Decimal("0.00"))
            unmatched_out_dec = sum((ol["remaining"] for ol in out_lots), Decimal("0.00"))
            # Net ending retained balance considers ALL settled outflows (not just intra-window ones)
            retained_dec = max(Decimal("0.00"), total_in_dec - total_out_dec)
            total_in = _to_f(total_in_dec)
            total_out = _to_f(total_out_dec)
            direct_amt = _to_f(direct_dec)
            inferred_amt = _to_f(inferred_dec)
            total_matched = _to_f(total_matched_dec)
            unmatched_in_amt = _to_f(unmatched_in_dec)
            unmatched_out_amt = _to_f(unmatched_out_dec)
            retained_amt = _to_f(retained_dec)
            pt_ratio = float(total_matched_dec / total_in_dec) if total_in_dec > eps else 0.0

            delays = sorted(l.delay_hours for l in links)
            med_delay = delays[len(delays) // 2] if delays else None

            unmatched_inflows = [
                {
                    "txn_id": str(il["edge"]["txn_id"]),
                    "source": str(il["edge"]["source"]),
                    "total_amount": _to_f(il["total"]),
                    "unmatched_amount": _to_f(il["remaining"]),
                    "timestamp": il["ts"].isoformat(),
                    "currency": curr,
                }
                for il in in_lots
                if il["remaining"] > eps
            ]
            unmatched_outflows = [
                {
                    "txn_id": str(ol["edge"]["txn_id"]),
                    "target": str(ol["edge"]["target"]),
                    "total_amount": _to_f(ol["total"]),
                    "unmatched_amount": _to_f(ol["remaining"]),
                    "timestamp": ol["ts"].isoformat(),
                    "currency": curr,
                }
                for ol in out_lots
                if ol["remaining"] > eps
            ]

            link_dicts = [l.to_dict() for l in links]
            all_matched_links.extend(link_dicts)

            summary = AccountFlowSummary(
                account_id=str(node),
                currency=curr,
                total_inflow=total_in,
                total_outflow=total_out,
                directly_linked_amount=direct_amt,
                inferred_matched_amount=inferred_amt,
                total_matched_amount=total_matched,
                unmatched_inflow_amount=unmatched_in_amt,
                unmatched_outflow_amount=unmatched_out_amt,
                retained_amount=retained_amt,
                pass_through_ratio=pt_ratio,
                median_delay_hours=med_delay,
                matched_links=link_dicts,
                unmatched_inflows=unmatched_inflows,
                unmatched_outflows=unmatched_outflows,
            )
            account_summaries.append(summary.to_dict())

    agg_in = sum((Decimal(str(s["total_inflow"])) for s in account_summaries), Decimal("0.00"))
    agg_out = sum((Decimal(str(s["total_outflow"])) for s in account_summaries), Decimal("0.00"))
    agg_matched = sum((Decimal(str(s["total_matched_amount"])) for s in account_summaries), Decimal("0.00"))
    agg_retained = sum((Decimal(str(s["retained_amount"])) for s in account_summaries), Decimal("0.00"))

    return {
        "methodology": FLOW_MATCHING_METHODOLOGY,
        "max_window_hours": max_window_hours,
        "total_inflow": _to_f(agg_in),
        "total_outflow": _to_f(agg_out),
        "total_matched_amount": _to_f(agg_matched),
        "retained_amount": _to_f(agg_retained),
        "account_summaries": account_summaries,
        "matched_links": all_matched_links,
    }
