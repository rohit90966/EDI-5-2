from __future__ import annotations

import hashlib
import json
from typing import Any

from .contracts import (
    CompositeScoreResult,
    DetectorExecutionResult,
    DetectorStatus,
)

DEFAULT_WEIGHTS = {
    "rules_engine": 0.35,
    "isolation_forest": 0.25,
    "graph_detector": 0.40,
}

AGGREGATOR_VERSION = "aggregator-v2.0"


def compute_config_hash(weights: dict[str, float]) -> str:
    raw = json.dumps(weights, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _clamp_score(value: float) -> float:
    return min(max(float(value), 0.0), 1.0)


class HybridRiskAggregator:
    def __init__(self, weights: dict[str, float] | None = None) -> None:
        self.weights = weights or DEFAULT_WEIGHTS
        self._validate_weights()
        self.config_hash = compute_config_hash(self.weights)

    def _validate_weights(self) -> None:
        total = sum(self.weights.values())
        if not (0.99 <= total <= 1.01):
            raise ValueError(f"Detector weights must sum to 1.0; got {total:.4f}")

    def aggregate(
        self,
        results: dict[str, DetectorExecutionResult],
    ) -> CompositeScoreResult:
        """
        Combines individual detector results into a unified composite risk score.
        - Validates score bounds [0.0, 1.0].
        - Prevents silent conversion of failures or missing data into LOW risk.
        - Tracks correlated findings across rules and graph to avoid double-counting inflation.
        """
        data_quality_warnings: list[str] = []
        reason_codes: list[str] = []
        correlation_adjustments: list[str] = []
        effective_score = 0.0
        active_weight_sum = 0.0

        has_failure = any(r.status == DetectorStatus.FAILED for r in results.values())
        has_insufficient = any(r.status == DetectorStatus.INSUFFICIENT_DATA for r in results.values())
        has_partial = any(r.status == DetectorStatus.PARTIAL for r in results.values())

        rule_codes: set[str] = set()
        graph_codes: set[str] = set()
        ml_codes: set[str] = set()
        reweighted_detectors: list[str] = []

        for name, weight in self.weights.items():
            res = results.get(name)
            if res is None:
                data_quality_warnings.append(f"Detector '{name}' was not executed.")
                reweighted_detectors.append(name)
                continue

            if res.status == DetectorStatus.FAILED:
                data_quality_warnings.append(
                    f"Detector '{name}' failed during analysis: {res.error_message or 'Unknown error'}."
                )
                reweighted_detectors.append(name)
            elif res.status == DetectorStatus.INSUFFICIENT_DATA:
                data_quality_warnings.append(
                    f"Detector '{name}' had insufficient data to compute an evidence score."
                )
                reweighted_detectors.append(name)
            else:
                norm = _clamp_score(res.normalized_score)
                res.normalized_score = round(norm, 4)
                res.weight = weight
                res.score_contribution = round(norm * weight, 4)
                effective_score += norm * weight
                active_weight_sum += weight

            for finding in res.findings:
                if finding.reason_code not in reason_codes:
                    reason_codes.append(finding.reason_code)
                if name == "rules_engine":
                    rule_codes.add(finding.finding_code)
                elif name == "graph_detector":
                    graph_codes.add(finding.finding_code)
                elif name == "isolation_forest":
                    ml_codes.add(finding.finding_code)

        # Generalized multi-detector overlap deduplication (Rules, Graph, ML) bounded at 0.08
        overlap_penalty = 0.0
        if ("AML-001" in rule_codes or "AML-003" in rule_codes or "AML-008" in rule_codes) and "STRUCTURING" in graph_codes:
            overlap_penalty += 0.03
            correlation_adjustments.append("Adjusted -0.03 for overlapping Structuring signal across Rules & Graph.")
        if ("AML-007" in rule_codes or "AML-006" in rule_codes or "AML-G02" in rule_codes or "AML-G03" in rule_codes) and (
            "RAPID_PASS_THROUGH" in graph_codes or "CROSS_BORDER_CHAINS" in graph_codes
        ):
            overlap_penalty += 0.03
            correlation_adjustments.append("Adjusted -0.03 for overlapping Cross-Border / Rapid Transit signal across Rules & Graph.")
        if "AML-S05" in rule_codes and "DORMANT_ACCOUNT_ACTIVATION" in graph_codes:
            overlap_penalty += 0.03
            correlation_adjustments.append("Adjusted -0.03 for overlapping Dormant Account Activation signal across Rules & Graph.")
        if "AML-010" in rule_codes and ("UNUSUAL_COUNTERPARTY_NETWORK" in graph_codes or "FAN_IN" in graph_codes or "FAN_OUT" in graph_codes):
            overlap_penalty += 0.02
            correlation_adjustments.append("Adjusted -0.02 for overlapping Counterparty Network signal across Rules & Graph.")
        if "BEHAVIORAL_OUTLIER" in ml_codes and (rule_codes & {"AML-001", "AML-002", "AML-005", "AML-009", "AML-S01"}) and graph_codes:
            overlap_penalty += 0.02
            correlation_adjustments.append("Adjusted -0.02 for tri-detector volume/velocity overlap across Rules, Graph & ML.")

        overlap_penalty = min(overlap_penalty, 0.08)

        if reweighted_detectors and active_weight_sum > 0:
            correlation_adjustments.append(
                f"Renormalized active detector weights (active_sum={active_weight_sum:.2f}; inactive={', '.join(reweighted_detectors)})."
            )

        if active_weight_sum > 0:
            raw_composite = (effective_score / active_weight_sum) - overlap_penalty
            final_composite = min(max(round(raw_composite, 4), 0.0), 1.0)
        else:
            final_composite = 0.0

        # Determine overall status
        if has_failure:
            overall_status = DetectorStatus.PARTIAL if active_weight_sum > 0 else DetectorStatus.FAILED
        elif has_insufficient and active_weight_sum == 0:
            overall_status = DetectorStatus.INSUFFICIENT_DATA
        elif has_partial or (active_weight_sum < 0.99):
            overall_status = DetectorStatus.PARTIAL
        else:
            overall_status = DetectorStatus.COMPLETE

        # Risk tier classification (never label failed/un-analyzed runs as LOW or CRITICAL unilaterally)
        if active_weight_sum == 0 or (has_failure and final_composite < 0.50):
            risk_tier = "UNKNOWN"
        elif has_failure:
            risk_tier = "HIGH"
        elif final_composite >= 0.75:
            risk_tier = "CRITICAL"
        elif final_composite >= 0.50:
            risk_tier = "HIGH"
        elif final_composite >= 0.25:
            risk_tier = "MEDIUM"
        else:
            risk_tier = "LOW"

        return CompositeScoreResult(
            composite_score=final_composite,
            risk_tier=risk_tier,
            detector_results=results,
            overall_status=overall_status,
            data_quality_warnings=data_quality_warnings,
            reason_codes=reason_codes,
            correlation_adjustments=correlation_adjustments,
            config_version=AGGREGATOR_VERSION,
            config_hash=self.config_hash,
        )
