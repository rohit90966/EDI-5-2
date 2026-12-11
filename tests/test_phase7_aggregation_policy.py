from __future__ import annotations

from detection.aggregator import HybridRiskAggregator
from detection.contracts import (
    DetectionFinding,
    DetectorExecutionResult,
    DetectorStatus,
    FindingType,
    PolicyAction,
    Severity,
)
from detection.policy import AmlPolicyEngine


def test_cold_start_clean_does_not_require_review() -> None:
    """Regression test for AUD-AGG-001: benign cold-start PARTIAL (0 findings, low score) -> NO_ADDITIONAL_REVIEW_TRIGGERED."""
    res_rules = DetectorExecutionResult(detector_name="rules_engine", detector_version="v3", status=DetectorStatus.COMPLETE, normalized_score=0.0, findings=[])
    res_if = DetectorExecutionResult(detector_name="isolation_forest", detector_version="v2", status=DetectorStatus.PARTIAL, normalized_score=0.08, findings=[])
    res_graph = DetectorExecutionResult(detector_name="graph_detector", detector_version="v2", status=DetectorStatus.INSUFFICIENT_DATA, normalized_score=0.0, findings=[])

    comp = HybridRiskAggregator().aggregate({"rules_engine": res_rules, "isolation_forest": res_if, "graph_detector": res_graph})
    dec = AmlPolicyEngine().evaluate(comp, [])
    assert comp.composite_score < 0.30
    assert dec.action == PolicyAction.NO_ADDITIONAL_REVIEW_TRIGGERED
    assert dec.requires_analyst_review is False


def test_two_low_rules_never_trigger_auto_sar() -> None:
    """Regression test for AUD-AGG-002: two LOW-severity findings below 0.50 composite must NOT force SAR_DRAFT_ELIGIBLE."""
    f1 = DetectionFinding(finding_id="F1", run_id="RUN1", detector_id="rules_engine", detector_version="v3", finding_code="LOW_RULE_1", typology="Minor", severity=Severity.LOW, score=0.15, reason="Minor 1", reason_code="MIN_1", safe_evidence_summary="Minor 1")
    f2 = DetectionFinding(finding_id="F2", run_id="RUN1", detector_id="rules_engine", detector_version="v3", finding_code="LOW_RULE_2", typology="Minor", severity=Severity.LOW, score=0.12, reason="Minor 2", reason_code="MIN_2", safe_evidence_summary="Minor 2")
    res_rules = DetectorExecutionResult(detector_name="rules_engine", detector_version="v3", status=DetectorStatus.COMPLETE, normalized_score=0.16, findings=[f1, f2])
    res_if = DetectorExecutionResult(detector_name="isolation_forest", detector_version="v2", status=DetectorStatus.COMPLETE, normalized_score=0.05, findings=[])
    res_graph = DetectorExecutionResult(detector_name="graph_detector", detector_version="v2", status=DetectorStatus.COMPLETE, normalized_score=0.0, findings=[])

    comp = HybridRiskAggregator().aggregate({"rules_engine": res_rules, "isolation_forest": res_if, "graph_detector": res_graph})
    dec = AmlPolicyEngine().evaluate(comp, [f1, f2])
    assert comp.composite_score < 0.50
    assert dec.action != PolicyAction.SAR_DRAFT_ELIGIBLE
    assert dec.is_sar_draft_eligible is False


def test_aggregator_dedup_and_detector_failure_tier() -> None:
    """Regression test for AUD-AGG-003: generalized overlap deduction & FAILED detector never produces CRITICAL."""
    f_r1 = DetectionFinding(finding_id="R1", run_id="RUN2", detector_id="rules_engine", detector_version="v3", finding_code="AML-010", typology="Net", severity=Severity.HIGH, score=0.82, reason="New CP", reason_code="NEW_CP", safe_evidence_summary="New CP")
    f_r2 = DetectionFinding(finding_id="R2", run_id="RUN2", detector_id="rules_engine", detector_version="v3", finding_code="AML-G03", typology="Geo", severity=Severity.MEDIUM, score=0.72, reason="AE", reason_code="GEO_AE", safe_evidence_summary="AE")
    f_g1 = DetectionFinding(finding_id="G1", run_id="RUN2", detector_id="graph_detector", detector_version="v2", finding_code="FAN_IN", typology="Fan", severity=Severity.HIGH, score=0.80, reason="Fan in", reason_code="FAN_IN", safe_evidence_summary="Fan in")
    f_g2 = DetectionFinding(finding_id="G2", run_id="RUN2", detector_id="graph_detector", detector_version="v2", finding_code="CROSS_BORDER_CHAINS", typology="CB", severity=Severity.HIGH, score=0.85, reason="CB", reason_code="CB", safe_evidence_summary="CB")

    res_rules = DetectorExecutionResult(detector_name="rules_engine", detector_version="v3", status=DetectorStatus.COMPLETE, normalized_score=0.90, findings=[f_r1, f_r2])
    res_if_ok = DetectorExecutionResult(detector_name="isolation_forest", detector_version="v2", status=DetectorStatus.COMPLETE, normalized_score=0.80, findings=[])
    res_graph = DetectorExecutionResult(detector_name="graph_detector", detector_version="v2", status=DetectorStatus.COMPLETE, normalized_score=0.90, findings=[f_g1, f_g2])

    all_f = [f_r1, f_r2, f_g1, f_g2]
    comp_dedup = HybridRiskAggregator().aggregate({"rules_engine": res_rules, "isolation_forest": res_if_ok, "graph_detector": res_graph})
    assert len(comp_dedup.correlation_adjustments) >= 2

    res_if_fail = DetectorExecutionResult(detector_name="isolation_forest", detector_version="v2", status=DetectorStatus.FAILED, error_message="Timeout")
    comp_fail = HybridRiskAggregator().aggregate({"rules_engine": res_rules, "isolation_forest": res_if_fail, "graph_detector": res_graph})
    dec_fail = AmlPolicyEngine().evaluate(comp_fail, all_f)
    assert comp_fail.risk_tier != "CRITICAL"
    assert dec_fail.action == PolicyAction.MANUAL_REVIEW_REQUIRED
