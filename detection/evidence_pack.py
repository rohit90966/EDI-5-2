from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def build_canonical_provenance(
    analysis_run: dict[str, Any] | None = None,
    enrichment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    run = analysis_run if isinstance(analysis_run, dict) else {}
    enr = enrichment if isinstance(enrichment, dict) else {}
    policy_decision = run.get("policy_decision") if isinstance(run.get("policy_decision"), dict) else {}
    model_versions = run.get("model_versions") if isinstance(run.get("model_versions"), dict) else {}
    return {
        "run_id": run.get("run_id"),
        "snapshot_hash": run.get("snapshot_hash"),
        "as_of_time": run.get("as_of_time") or enr.get("reference_end"),
        "rules_version": run.get("rules_version"),
        "rules_hash": run.get("rules_hash"),
        "model_versions": model_versions,
        "feature_schema_version": run.get("feature_schema_version") or model_versions.get("feature_schema_version"),
        "policy_version": policy_decision.get("policy_version") or run.get("policy_version"),
        "aggregator_version": run.get("aggregator_version"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def _findings_to_indicators_and_rules(
    findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    indicators: list[dict[str, Any]] = []
    rule_summary: list[dict[str, Any]] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        code = str(f.get("finding_code") or "")
        typology = str(f.get("typology") or "")
        det_id = str(f.get("detector_id") or "rules_engine")
        conf = round(float(f.get("score") or f.get("confidence") or 0.0), 4)
        obs = str(f.get("reason") or f.get("observation") or "")
        ev_txns = list(f.get("evidence_txns") or [])
        g_path = list(f.get("graph_path") or [])
        ind = {
            "finding_code": code,
            "typology": typology,
            "detector_id": det_id,
            "confidence": conf,
            "observation": obs,
            "evidence_txns": ev_txns,
            "graph_path": g_path,
            "why_flagged": obs,
            "regulation": str(f.get("regulation") or ""),
        }
        indicators.append(ind)
        rule_summary.append({
            "rule_id": code,
            "rule_name": typology,
            "detector_id": det_id,
            "confidence": conf,
            "observation": obs,
            "why_flagged": obs,
            "regulation": ind["regulation"],
            "evidence_txns": ev_txns,
        })
    return indicators, rule_summary


def build_canonical_non_sar_evidence_pack(
    *,
    analysis_run: dict[str, Any],
    enrichment: dict[str, Any] | None = None,
    masked_alert: dict[str, Any] | None = None,
    readiness: dict[str, Any] | None = None,
    accounts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    enr = enrichment if isinstance(enrichment, dict) else {}
    rd = readiness if isinstance(readiness, dict) else (enr.get("readiness") or {})
    acct_list = accounts if accounts is not None else (enr.get("customer_accounts") or enr.get("accounts") or [])
    findings = [dict(f) if isinstance(f, dict) else f for f in (analysis_run.get("findings") or [])]
    indicators, rule_summary = _findings_to_indicators_and_rules(findings)
    flow_matching = dict(analysis_run.get("flow_matching") or {})
    data_completeness = dict(analysis_run.get("data_completeness") or rd or {})
    limitations = list(dict.fromkeys(
        list(rd.get("missing_items") or [])
        + list(data_completeness.get("limitations") or [])
        + list(analysis_run.get("data_quality_warnings") or [])
    ))
    provenance = build_canonical_provenance(analysis_run=analysis_run, enrichment=enr)

    pack: dict[str, Any] = {
        "findings": findings,
        "suspicion_indicators": indicators,
        "rule_summary": rule_summary,
        "flow_matching": flow_matching,
        "data_completeness": data_completeness,
        "limitations": limitations,
        "provenance": provenance,
        # Backward-compatible fields
        "inferred_fund_flows": flow_matching,
        "missing_information": limitations,
        "verified_facts": {
            "kyc_verification_status": (enr.get("kyc") or {}).get("verification_status", "MISSING"),
            "account_count": len(acct_list),
            "transaction_count": len(enr.get("transactions") or []),
        },
        "multi_detector_summary": {
            "run_id": analysis_run.get("run_id"),
            "snapshot_hash": analysis_run.get("snapshot_hash"),
            "composite_score": analysis_run.get("composite_score"),
            "risk_tier": analysis_run.get("risk_tier"),
            "policy_action": analysis_run.get("policy_action"),
            "rules_version": analysis_run.get("rules_version"),
            "model_versions": analysis_run.get("model_versions"),
            "detector_results": analysis_run.get("detector_results"),
        },
    }
    if masked_alert is not None:
        pack["masked_alert"] = masked_alert
    if isinstance(enr.get("behavioural_profile"), dict):
        pack["behavioural_profile"] = enr["behavioural_profile"]
    elif isinstance(analysis_run.get("behavioural_profile"), dict) and analysis_run["behavioural_profile"]:
        pack["behavioural_profile"] = analysis_run["behavioural_profile"]
    return pack
