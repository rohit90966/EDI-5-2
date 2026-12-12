from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from audit.ledger import append_ledger_block
from .aggregator import HybridRiskAggregator
from .contracts import (
    AnalysisRunRecord,
    DetectionFinding,
    DetectorExecutionResult,
    DetectorStatus,
)
from .policy import AmlPolicyEngine
from .rules_adapter import RulesEngineDetector
from .snapshot import create_analysis_snapshot
from graph.graph_detector import GraphLaunderingDetector
from ml.anomaly_detector import IsolationForestDetector
from ml.customer_behavior_profiler import CustomerBehaviorProfiler

logger = logging.getLogger("aml.detection.service")


class MultiDetectorService:
    def __init__(
        self,
        rules_detector: RulesEngineDetector | None = None,
        anomaly_detector: IsolationForestDetector | None = None,
        graph_detector: GraphLaunderingDetector | None = None,
        aggregator: HybridRiskAggregator | None = None,
        policy_engine: AmlPolicyEngine | None = None,
    ) -> None:
        self.rules_detector = rules_detector or RulesEngineDetector()
        self.anomaly_detector = anomaly_detector or IsolationForestDetector()
        self.graph_detector = graph_detector or GraphLaunderingDetector()
        self.aggregator = aggregator or HybridRiskAggregator()
        self.policy_engine = policy_engine or AmlPolicyEngine()
        self._idempotency_cache: dict[str, AnalysisRunRecord] = {}

    def run_analysis(
        self,
        alert_payload: dict[str, Any],
        enrichment: dict[str, Any] | None = None,
        as_of_time: str | None = None,
        case_id: str | None = None,
        idempotency_key: str | None = None,
        db_connection: Any = None,
        record_ledger: bool = True,
    ) -> AnalysisRunRecord:
        """
        Executes the three independent detectors (Rules, Isolation Forest, Graph),
        aggregates risk, evaluates compliance policy, and optionally records an audit ledger block.
        Detector failures are isolated and surfaced explicitly (never converted to zero risk).
        """
        run_id = f"RUN_{uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()
        alert_id = str(alert_payload.get("alert_id") or f"INV_{uuid4().hex[:8]}")
        effective_case_id = case_id or str(uuid4())

        # Strip untrusted descriptive typology labels from detection input
        sanitized_alert = {
            k: v for k, v in alert_payload.items()
            if k not in ("pattern", "alert_type")
        }

        # 1. Idempotency check before creating timestamped snapshot
        if idempotency_key and idempotency_key in self._idempotency_cache:
            return self._idempotency_cache[idempotency_key]

        # 2. Create frozen deterministic snapshot
        snapshot = create_analysis_snapshot(sanitized_alert, enrichment=enrichment, as_of_time=as_of_time)

        effective_enrichment = enrichment or sanitized_alert.get("enrichment") or {}
        transactions = snapshot.transactions
        if not transactions and effective_enrichment:
            transactions = effective_enrichment.get("transactions") or []

        graph_transactions = effective_enrichment.get("network_transactions") or transactions
        customer_accounts = effective_enrichment.get("customer_accounts") or effective_enrichment.get("accounts") or []
        accounts_list = effective_enrichment.get("network_accounts") or effective_enrichment.get("accounts") or customer_accounts
        target_account_ids = {str(a["account_id"]) for a in customer_accounts if a.get("account_id")} or None
        customer_ctx = effective_enrichment.get("customer_profile") or {}

        # 2. Execute Detector A: Deterministic Rules (no pattern/alert_type leakage)
        alert_for_rules = dict(sanitized_alert)
        if effective_enrichment:
            alert_for_rules["enrichment"] = effective_enrichment
            alert_for_rules["raw_transactions"] = effective_enrichment.get("alert_window_transactions") or transactions
        try:
            res_rules = self.rules_detector.analyze(alert_for_rules)
        except Exception as exc:
            logger.exception("RulesEngineDetector failed for case %s", effective_case_id)
            res_rules = DetectorExecutionResult(
                detector_name="rules_engine",
                detector_version="rules-yaml-v2",
                status=DetectorStatus.FAILED,
                error_message=f"Rules engine exception: {exc}",
            )

        # 3. Execute Detector B: Behavioral Isolation Forest (cached artifact instance, alert-window scoped)
        try:
            has_hist_baseline = (
                bool(effective_enrichment.get("has_historical_baseline"))
                if "has_historical_baseline" in effective_enrichment
                else (
                    int(effective_enrichment.get("observed_months_count") or 0) >= 1
                    if "observed_months_count" in effective_enrichment
                    else None
                )
            )
            aw_txns = effective_enrichment.get("alert_window_transactions") or []
            aw_txn_ids = {str(t["txn_id"]) for t in aw_txns if isinstance(t, dict) and t.get("txn_id")} or None
            if not self.anomaly_detector.artifact_loaded and self.anomaly_detector.use_managed_artifact and self.anomaly_detector.model_path.exists():
                self.anomaly_detector.load_model(self.anomaly_detector.model_path)

            res_anomaly = self.anomaly_detector.analyze_transactions(
                transactions,
                as_of_time=snapshot.as_of_time,
                has_historical_baseline=has_hist_baseline,
                alert_window_txn_ids=aw_txn_ids,
                owned_account_ids=target_account_ids,
                customer_context=customer_ctx,
            )
        except Exception as exc:
            logger.exception("IsolationForestDetector failed for case %s", effective_case_id)
            res_anomaly = DetectorExecutionResult(
                detector_name="isolation_forest",
                detector_version=self.anomaly_detector.loaded_version,
                status=DetectorStatus.FAILED,
                error_message=f"Isolation Forest exception: {exc}",
            )

        # 4. Execute Detector C: Graph Laundering Patterns
        try:
            res_graph = self.graph_detector.analyze(
                graph_transactions,
                accounts=accounts_list,
                customer_context=customer_ctx,
                target_account_ids=target_account_ids,
                customer_accounts=customer_accounts,
            )
        except Exception as exc:
            logger.exception("GraphLaunderingDetector failed for case %s", effective_case_id)
            res_graph = DetectorExecutionResult(
                detector_name="graph_detector",
                detector_version="networkx-multigraph-v2.0-causal",
                status=DetectorStatus.FAILED,
                error_message=f"Graph detector exception: {exc}",
            )

        detector_results: dict[str, DetectorExecutionResult] = {
            "rules_engine": res_rules,
            "isolation_forest": res_anomaly,
            "graph_detector": res_graph,
        }

        all_findings: list[DetectionFinding] = []
        for det_res in detector_results.values():
            for f in det_res.findings:
                f.run_id = run_id
                all_findings.append(f)

        # 5. Aggregate risk scores
        composite_result = self.aggregator.aggregate(detector_results)

        # 6. Evaluate policy decision
        policy_decision = self.policy_engine.evaluate(composite_result, all_findings)
        completed_at = datetime.now(timezone.utc).isoformat()

        data_completeness = dict(getattr(self.graph_detector, "last_graph_summary", {}) or {})
        if snapshot.data_quality:
            data_completeness["snapshot_quality"] = snapshot.data_quality
        flow_matching = dict(getattr(self.graph_detector, "last_flow_matching", {}) or {})

        behav_profile = (
            dict(res_anomaly.metadata.get("behavioural_profile") or {})
            if isinstance(getattr(res_anomaly, "metadata", None), dict)
            else {}
        )
        if not behav_profile and isinstance(effective_enrichment, dict) and isinstance(effective_enrichment.get("behavioural_profile"), dict):
            behav_profile = dict(effective_enrichment["behavioural_profile"])
        elif not behav_profile and transactions:
            profiler = CustomerBehaviorProfiler(peer_scorer=getattr(self.anomaly_detector, "peer_scorer", None))
            behav_profile = profiler.profile_transaction(
                transactions[-1],
                transactions,
                as_of_time=snapshot.as_of_time,
                owned_account_ids=target_account_ids,
                customer_context=customer_ctx,
            )
        if isinstance(effective_enrichment, dict) and behav_profile:
            effective_enrichment["behavioural_profile"] = behav_profile

        model_versions = {
            "rules_engine": self.rules_detector.config_version,
            "rules_hash": self.rules_detector.config_hash,
            "isolation_forest": self.anomaly_detector.loaded_version,
            "feature_schema_version": self.anomaly_detector.schema_version,
            "graph_detector": getattr(res_graph, "detector_version", "networkx-multigraph-v2.0-causal"),
            "autoencoder": "NOT_IMPLEMENTED",
        }

        run_record = AnalysisRunRecord(
            run_id=run_id,
            case_id=effective_case_id,
            alert_id=alert_id,
            idempotency_key=idempotency_key,
            status=composite_result.overall_status,
            created_at=created_at,
            completed_at=completed_at,
            as_of_time=snapshot.as_of_time,
            snapshot_hash=snapshot.snapshot_hash,
            rules_version=self.rules_detector.config_version,
            rules_hash=self.rules_detector.config_hash,
            feature_schema_version=self.anomaly_detector.schema_version,
            model_versions=model_versions,
            composite_score=composite_result.composite_score,
            risk_tier=composite_result.risk_tier,
            policy_action=policy_decision.action,
            policy_decision=policy_decision,
            detector_results={k: v.model_dump() for k, v in detector_results.items()},
            findings=all_findings,
            warnings=composite_result.data_quality_warnings,
            data_completeness=data_completeness,
            flow_matching=flow_matching,
            behavioural_profile=behav_profile,
        )

        if record_ledger:
            append_ledger_block(
                case_id=effective_case_id,
                action_type="DETECTION_RUN_COMPLETED",
                payload={
                    "run_id": run_id,
                    "alert_id": alert_id,
                    "snapshot_hash": snapshot.snapshot_hash,
                    "composite_score": composite_result.composite_score,
                    "risk_tier": composite_result.risk_tier,
                    "policy_action": policy_decision.action.value,
                    "findings_count": len(all_findings),
                    "detector_statuses": {k: v.status.value for k, v in detector_results.items()},
                },
                actor_id="system",
                aggregate_type="ANALYSIS_RUN",
                aggregate_id=run_id,
                connection=db_connection,
            )

        if idempotency_key:
            self._idempotency_cache[idempotency_key] = run_record

        return run_record
