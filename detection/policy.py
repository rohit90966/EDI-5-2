from __future__ import annotations

from .contracts import (
    CompositeScoreResult,
    DetectionFinding,
    DetectorStatus,
    FindingType,
    PolicyAction,
    PolicyDecision,
    Severity,
)

POLICY_VERSION = "aml-policy-v2.0"


class AmlPolicyEngine:
    def __init__(
        self,
        sar_draft_threshold: float = 0.50,
        review_threshold: float = 0.25,
        policy_version: str = POLICY_VERSION,
    ) -> None:
        self.sar_draft_threshold = sar_draft_threshold
        self.review_threshold = review_threshold
        self.policy_version = policy_version

    def evaluate(
        self,
        composite_result: CompositeScoreResult,
        findings: list[DetectionFinding],
    ) -> PolicyDecision:
        rationale: list[str] = []
        score = composite_result.composite_score
        status = composite_result.overall_status
        det_results = composite_result.detector_results or {}

        failed_detectors = [
            name for name, res in det_results.items()
            if res.status == DetectorStatus.FAILED
        ]

        # 1. Hard failure: critical subsystems failed -> ANALYSIS_FAILED (never auto-clear or auto-SAR)
        if status == DetectorStatus.FAILED:
            rationale.append(
                "Analysis failed because critical detection subsystems could not execute: "
                f"{', '.join(failed_detectors) or 'all detectors'}."
            )
            return PolicyDecision(
                action=PolicyAction.ANALYSIS_FAILED,
                is_sar_draft_eligible=False,
                requires_analyst_review=True,
                escalation_level="TECHNICAL_FAILURE",
                policy_version=self.policy_version,
                rationale=rationale,
            )

        # 2. Insufficient data -> INSUFFICIENT_DATA, manual review required (never LOW zero-risk pass)
        if status == DetectorStatus.INSUFFICIENT_DATA:
            rationale.append(
                "Insufficient valid transaction or KYC history to evaluate AML typologies. "
                "Manual data verification required; missing data is never treated as zero risk."
            )
            return PolicyDecision(
                action=PolicyAction.INSUFFICIENT_DATA,
                is_sar_draft_eligible=False,
                requires_analyst_review=True,
                escalation_level="MANUAL_REVIEW_REQUIRED",
                policy_version=self.policy_version,
                rationale=rationale,
            )

        # 3. Partial execution due to actual detector FAILED error -> block automated SAR, require manual review
        if failed_detectors:
            rationale.append(
                f"Detection analysis was PARTIAL due to detector failure ({', '.join(failed_detectors)}). "
                "Automated SAR generation is blocked until a compliance analyst reviews the incomplete signals."
            )
            return PolicyDecision(
                action=PolicyAction.MANUAL_REVIEW_REQUIRED,
                is_sar_draft_eligible=False,
                requires_analyst_review=True,
                escalation_level="MANUAL_REVIEW_REQUIRED",
                policy_version=self.policy_version,
                rationale=rationale,
            )

        # 4. Critical or high-confidence corroborated *suspicion* findings -> SAR_DRAFT_ELIGIBLE
        # Non-suspicion statutory reporting conditions (CTR/CBWTR), KYC/CDD reviews, and unconfirmed
        # fuzzy sanctions hits are tracked separately and never trigger SAR draft eligibility on their own.
        non_suspicion_types = {
            FindingType.STATUTORY_REPORTING_CONDITION,
            FindingType.KYC_REVIEW,
            FindingType.INSUFFICIENT_DATA,
            FindingType.NOT_APPLICABLE,
        }
        suspicion_findings = [
            f for f in findings
            if f.finding_type not in non_suspicion_types and f.finding_code != "AML-S04F"
        ]
        has_critical = any(
            f.severity == Severity.CRITICAL
            and (f.detector_id in ("rules_engine", "graph_detector") or score >= 0.35)
            for f in suspicion_findings
        )
        rule_findings = [f for f in suspicion_findings if f.detector_id == "rules_engine"]
        rule_high = [f for f in rule_findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]
        graph_high = [f for f in suspicion_findings if f.detector_id == "graph_detector" and f.severity in (Severity.HIGH, Severity.CRITICAL)]

        if has_critical or score >= self.sar_draft_threshold or len(rule_high) >= 2 or len(graph_high) >= 2:
            rationale.append(
                f"Composite score ({score:.2f}) and/or high-severity findings meet SAR draft eligibility "
                f"(threshold={self.sar_draft_threshold:.2f})."
            )
            for f in findings:
                if f.severity in (Severity.CRITICAL, Severity.HIGH):
                    rationale.append(f"Triggered [{f.finding_code}]: {f.reason}")

            rationale.append("Eligible for SAR narrative drafting. Final filing requires compliance officer review.")

            return PolicyDecision(
                action=PolicyAction.SAR_DRAFT_ELIGIBLE,
                is_sar_draft_eligible=True,
                requires_analyst_review=True,
                escalation_level="ENHANCED" if (has_critical or score >= 0.75) else "STANDARD",
                policy_version=self.policy_version,
                rationale=rationale,
            )

        # 5. Intermediate review threshold, residual/statutory findings, OR incomplete/excluded data integrity caveats
        # Distinguish benign cold-start IF PARTIAL (0 findings & clean transaction completeness) from truncated/missing-identity data
        has_data_quality_exclusions = any(
            "lacking verified sender/receiver" in c.lower()
            or "missing or invalid timestamp" in c.lower()
            or "time budget" in c.lower()
            or "truncated" in c.lower()
            or "insufficient data" in c.lower()
            for r in (composite_result.detector_results or {}).values()
            for c in (getattr(r, "caveats", None) or [])
        ) or any(
            "excluded" in w.lower() or "lacking verified" in w.lower()
            for w in (composite_result.data_quality_warnings or [])
        )
        non_if_partial = any(
            r.status == DetectorStatus.PARTIAL
            for name, r in (composite_result.detector_results or {}).items()
            if name != "isolation_forest"
        )
        if score >= self.review_threshold or len(findings) > 0 or non_if_partial or (has_data_quality_exclusions and status in (DetectorStatus.PARTIAL, DetectorStatus.INSUFFICIENT_DATA)):
            if len(suspicion_findings) == 0 and any(f.finding_type == FindingType.STATUTORY_REPORTING_CONDITION for f in findings):
                rationale.append(
                    "Statutory threshold condition triggered (CTR/CBWTR/CDD) without standalone AML suspicion findings; queued for regulatory reporting compliance review."
                )
            elif len(findings) == 0 and (non_if_partial or has_data_quality_exclusions):
                rationale.append(
                    "Transaction dataset contained excluded or unresolved records during detection; manual analyst review required before closing."
                )
            elif len(findings) == 0:
                rationale.append(
                    f"Composite risk score ({score:.2f}) exceeds monitoring baseline ({self.review_threshold:.2f}). "
                    "Analyst investigation required to determine if activity is legitimately explainable."
                )
            else:
                rationale.append(
                    f"Residual risk indicator(s) ({len(findings)} finding(s), composite {score:.2f}) flagged for analyst review."
                )
            return PolicyDecision(
                action=PolicyAction.ANALYST_REVIEW_REQUIRED,
                is_sar_draft_eligible=False,
                requires_analyst_review=True,
                escalation_level="STANDARD",
                policy_version=self.policy_version,
                rationale=rationale,
            )

        # 6. Low risk / benign control (including clean cold-start PARTIAL with 0 findings and score < review_threshold)
        if status == DetectorStatus.PARTIAL:
            rationale.append(
                f"Cold-start / partial baseline coverage with zero triggered findings and low composite score ({score:.2f}); "
                "completed without escalating clean customer to analyst review queue."
            )
        else:
            rationale.append(
                f"Composite risk score ({score:.2f}) falls below investigation threshold. "
                "No unusual typology or rule breach observed across completed detectors."
            )
        return PolicyDecision(
            action=PolicyAction.NO_ADDITIONAL_REVIEW_TRIGGERED,
            is_sar_draft_eligible=False,
            requires_analyst_review=False,
            escalation_level="NONE",
            policy_version=self.policy_version,
            rationale=rationale,
        )
