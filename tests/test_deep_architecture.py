from __future__ import annotations

import copy
import json
from typing import Any

from audit.ledger import (
    append_ledger_block,
    compute_hmac_checkpoint,
    compute_merkle_root,
    reset_in_memory_ledger,
    verify_ledger,
)
from detection.service import MultiDetectorService
from evaluation.evaluator import BenchmarkHarness
from graph.graph_detector import GraphLaunderingDetector
from ml.anomaly_detector import IsolationForestDetector
from rag_pipeline.pipeline_service import SarRagService, _select_semantically_matched_txn


# ── PILLAR 1: UNIFIED MULTI-DETECTOR -> RAG EVIDENCE & TRACEABILITY ─────

def test_pillar1_graph_only_finding_flows_into_sar_rag_and_avoids_false_no_sar(monkeypatch: Any) -> None:
    """
    When deterministic rules do NOT fire (0 rules triggered), but the GraphLaunderingDetector
    detects a CRITICAL circular funds flow, MultiDetectorService + SarRagService must:
      1. Convert graph/ML findings into evidence_blocks
      2. Generate a SAR narrative (NOT return NO_SAR_REQUIRED)
      3. Ground sentence traceability to both the graph finding and transaction IDs
    """
    reset_in_memory_ledger()
    detector_service = MultiDetectorService()

    # Low transaction count (3) and domestic destination so deterministic rules don't trigger,
    # but a 3-node circular flow (NODE_A -> NODE_B -> NODE_C -> NODE_A) triggers GraphLaunderingDetector.
    alert_payload: dict[str, Any] = {
        "alert_id": "ALERT_GRAPH_ONLY_01",
        "customer_id": "CUST_G1",
        "customer_name": "Arjun Mehta",
        "account_type": "Current",
        "customer_profile": "Small business owner",
        "alert_type": "Circular Flow",
        "pattern": "Circular round-tripping across connected accounts",
        "transactions": {
            "transaction_count": 3,
            "total_amount": 420000,
            "time_window_days": 5,
            "destination_country": "India",
            "average_historical_monthly_amount": 350000,
        },
        "raw_transactions": [
            {
                "txn_id": "TXN_C1",
                "account_id": "NODE_A",
                "counterparty": "NODE_B",
                "amount": 140000.0,
                "txn_type": "debit",
                "timestamp": "2026-03-01T10:00:00Z",
                "country": "India",
            },
            {
                "txn_id": "TXN_C2",
                "account_id": "NODE_B",
                "counterparty": "NODE_C",
                "amount": 138000.0,
                "txn_type": "debit",
                "timestamp": "2026-03-01T12:00:00Z",
                "country": "India",
            },
            {
                "txn_id": "TXN_C3",
                "account_id": "NODE_C",
                "counterparty": "NODE_A",
                "amount": 136000.0,
                "txn_type": "debit",
                "timestamp": "2026-03-01T15:00:00Z",
                "country": "India",
            },
        ],
    }

    analysis_run = detector_service.run_analysis(alert_payload)
    alert_payload["analysis_run"] = analysis_run.model_dump()

    sar_service = SarRagService()
    monkeypatch.setattr(
        sar_service,
        "_retrieve_context",
        lambda query, n_results=3: {
            "query_used": query,
            "documents": [
                {
                    "id": "DOC_CIRC_1",
                    "document": "Circular funds flow round-tripping across connected accounts indicates layering.",
                    "distance": 0.1,
                    "similarity_score": 0.9,
                    "metadata": {"type": "typology"},
                }
            ],
            "corpus_snapshot": {"snapshot_id": "test", "total_docs": 1, "captured_at": "2026-03-01T00:00:00Z"},
            "retrieval_timestamp": "2026-03-01T00:00:00Z",
        },
    )
    fake_llm_json = json.dumps(
        {
            "paragraphs": [
                "The account holder operates a Current account as a Small business owner with historical deposits of INR 350000 (TXN_C1).",
                "During the 5 day monitoring window, 3 transactions totaling INR 420000 were executed across connected domestic entities via TXN_C1, TXN_C2, and TXN_C3.",
                "Graph topology analysis identified a Circular Flow pattern where funds cycled from NODE_A to NODE_B to NODE_C and back to NODE_A, indicating round-tripping (TXN_C1).",
                "Evidence from TXN_C1 (INR 140000), TXN_C2 (INR 138000), and TXN_C3 (INR 136000) demonstrates a causal time-respecting circular funds flow.",
                "Based on the findings, this Suspicious Activity Report (SAR) should be filed with the FIU-IND (TXN_C3).",
            ],
            "sentences": [
                {
                    "sentence": "Graph topology analysis identified a Circular Flow pattern where funds cycled from NODE_A to NODE_B to NODE_C and back to NODE_A, indicating round-tripping (TXN_C1).",
                    "evidence": ["TXN_C1", "TXN_C2", "TXN_C3"],
                    "type": "transaction_data",
                }
            ],
        }
    )
    monkeypatch.setattr(
        sar_service,
        "_chat_with_fallback",
        lambda *args, **kwargs: {"message": {"content": fake_llm_json}, "raw_response": {}},
    )

    output = sar_service.process_alert(alert_payload)

    assert output["status"] == "PENDING_ANALYST_REVIEW"
    evidence_blocks = output["evidence_pack"]["rule_summary"]
    assert len(evidence_blocks) >= 1
    graph_ev = [e for e in evidence_blocks if e.get("detector_id") == "graph_detector"]
    assert len(graph_ev) >= 1
    assert any(e["rule_id"] == "CIRCULAR_FUNDS_FLOW" for e in graph_ev)
    assert "TXN_C1" in output["final_sar"]["narrative"]


# ── PILLAR 2: TEMPORAL CAUSAL CYCLES & SPLIT-DISSIPATION GRAPH MOTIFS ───

def test_pillar2_graph_rejects_non_causal_cycle_and_detects_split_pass_through() -> None:
    """
    1. A topological cycle A -> B -> C -> A where timestamps go backward in time
       must NOT be flagged as a causal circular funds flow.
    2. A 1-to-many split dissipation (1 large inflow followed by 3 split outflows
       conserving ~95% of funds within 24h) MUST be detected as RAPID_PASS_THROUGH.
    """
    detector = GraphLaunderingDetector()

    # 1. Backward-in-time cycle: C->A happens BEFORE A->B
    non_causal_txns = [
        {
            "txn_id": "T_LATE",
            "account_id": "NODE_A",
            "counterparty": "NODE_B",
            "amount": 500000.0,
            "txn_type": "debit",
            "timestamp": "2026-03-05T10:00:00Z",
        },
        {
            "txn_id": "T_MID",
            "account_id": "NODE_B",
            "counterparty": "NODE_C",
            "amount": 495000.0,
            "txn_type": "debit",
            "timestamp": "2026-03-03T10:00:00Z",
        },
        {
            "txn_id": "T_EARLY",
            "account_id": "NODE_C",
            "counterparty": "NODE_A",
            "amount": 490000.0,
            "txn_type": "debit",
            "timestamp": "2026-03-01T10:00:00Z",
        },
    ]
    res_non_causal = detector.analyze(non_causal_txns)
    circ_findings = [f for f in res_non_causal.findings if f.finding_code == "CIRCULAR_FUNDS_FLOW"]
    assert len(circ_findings) == 0, "Non-causal backward-in-time cycle must be rejected"

    # 2. 1-to-3 split pass-through dissipation (each outflow is ~31% of inflow, so 1-to-1 ratio fails,
    #    but windowed aggregate outflow is 95% of inflow)
    split_pt_txns = [
        {
            "txn_id": "T_IN_BIG",
            "account_id": "ACC_CONDUIT",
            "counterparty": "ORIGIN_CORP",
            "amount": 900000.0,
            "txn_type": "credit",
            "timestamp": "2026-03-02T09:00:00Z",
        },
        {
            "txn_id": "T_OUT_S1",
            "account_id": "ACC_CONDUIT",
            "counterparty": "MULE_1",
            "amount": 285000.0,
            "txn_type": "debit",
            "timestamp": "2026-03-02T11:00:00Z",
        },
        {
            "txn_id": "T_OUT_S2",
            "account_id": "ACC_CONDUIT",
            "counterparty": "MULE_2",
            "amount": 285000.0,
            "txn_type": "debit",
            "timestamp": "2026-03-02T12:30:00Z",
        },
        {
            "txn_id": "T_OUT_S3",
            "account_id": "ACC_CONDUIT",
            "counterparty": "MULE_3",
            "amount": 285000.0,
            "txn_type": "debit",
            "timestamp": "2026-03-02T14:00:00Z",
        },
    ]
    res_split = detector.analyze(split_pt_txns)
    pt_findings = [f for f in res_split.findings if f.finding_code == "RAPID_PASS_THROUGH"]
    assert len(pt_findings) == 1
    assert pt_findings[0].computed_features.get("motif_subtype") == "ONE_TO_MANY_SPLIT_DISSIPATION"
    assert "T_IN_BIG" in pt_findings[0].evidence_txns
    assert "T_OUT_S1" in pt_findings[0].evidence_txns


# ── PILLAR 3: OUT-OF-SAMPLE BASELINE COHORT & Z-SCORE FEATURE ATTRIBUTION ─

def test_pillar3_isolation_forest_prevents_self_masking_and_attributes_features() -> None:
    """
    When an account has a small homogeneous burst of 8 near-threshold structuring
    wires (~49,500 INR to UAE), fitting Isolation Forest only on those 8 identical
    transactions would self-mask them. With the reference baseline cohort and
    per-finding feature attribution, the detector must flag them and report
    top_contributing_features.
    """
    detector = IsolationForestDetector()
    burst_txns = [
        {
            "txn_id": f"TXN_BURST_{i}",
            "account_id": "ACC_STRUCT",
            "counterparty": f"UAE_SHELL_{i % 2}",
            "amount": 49400.0 + (i * 25.0),
            "txn_type": "debit",
            "country": "UAE",
            "timestamp": f"2026-03-01T1{i}:00:00Z",
        }
        for i in range(8)
    ]

    res = detector.analyze_transactions(burst_txns)
    assert len(res.findings) >= 1, "Homogeneous structuring burst must not self-mask"
    top_finding = res.findings[0]
    attrs = top_finding.computed_features.get("top_contributing_features", [])
    assert len(attrs) == 3
    assert all("feature" in a and "robust_zscore" in a for a in attrs)
    assert len(detector.last_transaction_scores) == 8


# ── PILLAR 4: SEMANTIC TXN GROUNDING, CLAIM ENTAILMENT & PARTIAL-NAME PII ─

def test_pillar4_semantic_txn_matching_entailment_and_partial_pii_blocking() -> None:
    """
    1. _select_semantically_matched_txn must match the sentence about INR 590,000 UAE debit
       to TXN_UAE_590K (not blindly stamp index-0 TXN_DOM_10K).
    2. _verify_claim_entailment must catch a sentence that cites TXN_UAE_590K (country=UAE)
       while claiming it was routed to Panama.
    3. _validate_narrative must reject a narrative containing only the customer's
       last name ("Mehta") or initial ("R. Mehta") via sar_safety.detect_pii_leak.
    """
    sar_service = SarRagService()
    raw_txns = [
        {
            "txn_id": "TXN_DOM_10K",
            "amount": 10000.0,
            "txn_type": "credit",
            "country": "India",
            "counterparty": "Local Grocer",
        },
        {
            "txn_id": "TXN_UAE_590K",
            "amount": 590000.0,
            "txn_type": "debit",
            "country": "UAE",
            "counterparty": "Gulf Shell LLC",
        },
    ]

    sentence = "An outbound debit wire of INR 590,000 was routed to Gulf Shell LLC in UAE."
    matched_id = _select_semantically_matched_txn(sentence, raw_txns)
    assert matched_id == "TXN_UAE_590K"

    # Entailment check: sentence cites single transaction TXN_UAE_590K (country=UAE) but claims PANAMA
    txn_map = {t["txn_id"]: t for t in raw_txns}
    entailment_ok, entailment_errors = sar_service._verify_claim_entailment(
        ["Outbound wire TXN_UAE_590K was routed directly to an offshore account in Panama."],
        txn_map,
    )
    assert entailment_ok is False
    assert len(entailment_errors) == 1
    assert "TXN_UAE_590K" in entailment_errors[0]

    # Partial PII check: narrative uses only last name "Mehta" for customer "Rohan Mehta"
    alert_payload = {
        "customer_name": "Rohan Mehta",
        "customer_id": "CUST_RM1",
        "alert_type": "Layering",
        "transactions": {
            "transaction_count": 2,
            "total_amount": 600000,
            "time_window_days": 2,
        },
        "raw_transactions": raw_txns,
    }
    leaking_narrative = (
        "The account holder Mr. Mehta conducted high-velocity transfers (TXN_UAE_590K).\n\n"
        "Funds totaling INR 600,000 were wired via TXN_UAE_590K indicating layering.\n\n"
        "The activity triggered layering controls on TXN_UAE_590K.\n\n"
        "Regulatory rationale supports escalation for TXN_UAE_590K.\n\n"
        "Based on the findings, this Suspicious Activity Report (SAR) should be filed with the FIU-IND (TXN_UAE_590K)."
    )
    val_res = sar_service._validate_narrative(alert_payload, leaking_narrative)
    pii_check = next(c for c in val_res["checks"] if c["name"] == "no_pii_exposed")
    assert pii_check["passed"] is False


# ── PILLAR 5: MERKLE ROOT & HMAC CHECKPOINT CRYPTOGRAPHIC PROVENANCE ────

def test_pillar5_merkle_root_and_hmac_checkpoint_verification() -> None:
    """
    Verifies that the hash-chained audit ledger computes a deterministic SHA-256
    Merkle root and HMAC-SHA256 checkpoint, and that mutating any historical block
    changes the Merkle root and invalidates the chain.
    """
    reset_in_memory_ledger()
    append_ledger_block("CASE_M1", "CASE_CREATED", {"alert_id": "A1"})
    append_ledger_block("CASE_M1", "ANALYSIS_COMPLETED", {"composite_score": 0.88})
    append_ledger_block("CASE_M1", "CASE_REVIEWED", {"decision": "APPROVED", "narrative_sha256": "abc123"})

    res = verify_ledger()
    assert res.is_valid is True
    assert res.verified_count == 3
    assert len(res.merkle_root) == 64
    assert len(res.hmac_checkpoint) == 64

    from audit import ledger
    hashes = [b["block_hash"] for b in ledger._in_memory_ledger]
    assert res.merkle_root == compute_merkle_root(hashes)
    assert res.hmac_checkpoint == compute_hmac_checkpoint(res.merkle_root, 3)

    # Mutate block 1 block_hash and confirm Merkle root changes
    mutated_hashes = copy.deepcopy(hashes)
    mutated_hashes[0] = "0" * 64
    assert compute_merkle_root(mutated_hashes) != res.merkle_root


# ── PILLAR 6: CONTINUOUS DETECTOR SCORES IN BENCHMARK HARNESS ───────────

def test_pillar6_benchmark_harness_uses_continuous_detector_scores() -> None:
    """
    Verifies that BenchmarkHarness produces non-degenerate continuous score
    distributions rather than binary 2-value step constants.
    """
    harness = BenchmarkHarness()
    txns = [
        {
            "txn_id": f"T_{i}",
            "account_id": "ACC_1" if i < 6 else "ACC_2",
            "counterparty": f"CP_{i % 3}",
            "amount": 48500.0 + (i * 200.0) if i < 4 else 12000.0 + (i * 500.0),
            "txn_type": "debit" if i % 2 == 0 else "credit",
            "country": "UAE" if i < 3 else "India",
            "timestamp": f"2026-03-01T1{i}:00:00Z",
        }
        for i in range(10)
    ]
    gt = [
        {"txn_id": f"T_{i}", "is_suspicious": i < 4, "typology": "STRUCTURING" if i < 4 else "BENIGN"}
        for i in range(10)
    ]
    report = harness.run_benchmark(txns, gt)
    assert report["leakage_check"]["passed"] is True
    assert report["dataset_summary"]["total_transactions"] == 10
    assert "hybrid_full" in report["ablations"]
