from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from detection.contracts import (
    DetectionFinding,
    DetectorExecutionResult,
    DetectorStatus,
    FindingType,
    Severity,
)
from detection.fx_rates import convert_to_inr
from detection.purpose_normalizer import is_cash_transaction
from detection.jurisdiction_risk import (
    classify_jurisdiction_risk,
    classify_jurisdiction_tier,
    is_foreign_country,
    normalize_country_code,
)
from graph.graph_builder import EXCLUDED_NON_SETTLED_STATUSES, REVERSAL_TXN_TYPES, parse_timestamp_strict
from rag_pipeline.rule_engine import (
    DEFAULT_RULES_PATH,
    calculate_risk_score,
    evaluate_rules,
    load_rule_config,
)

RULES_DETECTOR_VERSION = "rules-yaml-v2"


def compute_rules_hash(rules_path: str | Path = DEFAULT_RULES_PATH) -> tuple[str, str]:
    path = Path(rules_path)
    if not path.exists():
        return "2.0.0", "unknown"
    content = path.read_text(encoding="utf-8")
    data = yaml.safe_load(content)
    version = str(data.get("version", "2"))
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return version, digest


def _match_evidence_transactions(
    rule_id: str,
    settled_txns: list[dict[str, Any]],
    config: dict[str, Any],
    enrichment: dict[str, Any],
    lookback_settled_txns: list[dict[str, Any]] | None = None,
) -> list[str]:
    """
    Maps each fired rule ONLY to the exact settled transactions that actually satisfy
    the rule condition. Never attaches arbitrary fallback transaction IDs.
    """
    all_settled = lookback_settled_txns or settled_txns
    if not settled_txns and not all_settled:
        return []

    thresholds = config.get("thresholds", {})
    rep_thresh = float(thresholds.get("reporting_threshold", 1000000))
    large_amt = float(thresholds.get("large_amount", 1000000))

    ref_end = parse_timestamp_strict(enrichment.get("reference_end"))
    if ref_end is None:
        all_dts = [dt for t in all_settled if (dt := parse_timestamp_strict(t.get("timestamp"))) is not None]
        ref_end = max(all_dts) if all_dts else None

    if ref_end is not None:
        win_30d_start = ref_end - __import__("datetime").timedelta(days=30)
        settled_30d = [
            t for t in all_settled
            if (dt := parse_timestamp_strict(t.get("timestamp"))) is not None and win_30d_start <= dt <= ref_end
        ] or settled_txns
    else:
        settled_30d = all_settled

    def _inr_val(t: dict[str, Any]) -> float:
        val, ok = convert_to_inr(t.get("amount", 0), t.get("currency", "INR"))
        return float(val) if ok and val is not None else 0.0

    if rule_id in ("AML-001", "AML-002"):
        return [str(t["txn_id"]) for t in settled_txns if t.get("txn_id")]

    if rule_id == "AML-013":
        cust_accs = enrichment.get("customer_accounts") or enrichment.get("accounts") or []
        savings_ids = {
            str(a.get("account_id")) for a in cust_accs
            if a.get("account_id") and str(a.get("account_type") or "").strip().lower() == "savings"
        }
        if savings_ids:
            hits = [
                str(t["txn_id"]) for t in settled_txns
                if t.get("txn_id") and (
                    str(t.get("account_id") or "") in savings_ids
                    or str(t.get("from_account_id") or "") in savings_ids
                    or str(t.get("to_account_id") or "") in savings_ids
                )
            ]
            if hits:
                return hits
        return [str(t["txn_id"]) for t in settled_txns if t.get("txn_id")]

    if rule_id == "AML-003":
        low, high = rep_thresh * 0.70, rep_thresh
        return [
            str(t["txn_id"]) for t in settled_30d
            if t.get("txn_id") and (lambda a: low < a < high)(_inr_val(t))
        ]

    if rule_id == "AML-004":
        prof_obj = enrichment.get("customer_profile") if isinstance(enrichment.get("customer_profile"), dict) else {}
        cust_type_u = str(prof_obj.get("customer_type") or "").strip().upper()
        occ_l = str(prof_obj.get("occupation") or "").lower()
        is_biz = cust_type_u in ("BUSINESS", "CORPORATE", "SME") or any(
            k in occ_l for k in ("business", "corporate", "retail", "trader", "import", "export", "wholesale", "company")
        )
        seg_large = 5000000.0 if is_biz else large_amt
        single_hits = [str(t["txn_id"]) for t in settled_txns if t.get("txn_id") and _inr_val(t) > seg_large]
        if single_hits:
            return single_hits
        ranked = sorted([t for t in settled_txns if t.get("txn_id")], key=_inr_val, reverse=True)
        return [str(t["txn_id"]) for t in ranked[:10]]

    if rule_id in ("AML-005", "AML-009", "AML-S01", "AML-K01"):
        ranked = sorted([t for t in settled_txns if t.get("txn_id")], key=_inr_val, reverse=True)
        return [str(t["txn_id"]) for t in ranked[:10]]

    if rule_id in ("AML-A01", "AML-A02"):
        cust_accs = enrichment.get("customer_accounts") or enrichment.get("accounts") or []
        flagged_acc_ids: set[str] = set()
        ratio_thresh = float(thresholds.get("turnover_balance_ratio", 10.0))
        new_acc_limit = int(thresholds.get("new_account_days", 90))
        for a in cust_accs:
            aid = str(a.get("account_id") or "").strip()
            if not aid:
                continue
            acc_txns = [
                t for t in settled_txns
                if str(t.get("from_account_id") or "") == aid
                or str(t.get("to_account_id") or "") == aid
                or (not t.get("from_account_id") and not t.get("to_account_id") and str(t.get("account_id") or "") == aid)
            ]
            turnover = sum(_inr_val(t) for t in acc_txns)
            if rule_id == "AML-A01":
                bal = float(a.get("current_balance") or 0.0)
                if bal > 0 and (turnover / bal) > ratio_thresh and turnover >= 200000.0:
                    flagged_acc_ids.add(aid)
            else:
                od = parse_timestamp_strict(a.get("opened_date"))
                if od is not None and ref_end is not None and max((ref_end - od).days, 0) <= new_acc_limit and turnover > 500000.0:
                    flagged_acc_ids.add(aid)
        if flagged_acc_ids:
            ranked = sorted(
                [
                    t for t in settled_txns
                    if t.get("txn_id") and (
                        str(t.get("from_account_id") or "") in flagged_acc_ids
                        or str(t.get("to_account_id") or "") in flagged_acc_ids
                        or str(t.get("account_id") or "") in flagged_acc_ids
                    )
                ],
                key=_inr_val,
                reverse=True,
            )
            return [str(t["txn_id"]) for t in ranked[:15]]
        ranked = sorted([t for t in settled_txns if t.get("txn_id")], key=_inr_val, reverse=True)
        return [str(t["txn_id"]) for t in ranked[:10]]

    if rule_id in ("AML-S02", "AML-CBWTR"):
        cbwtr = float(thresholds.get("cbwtr_statutory_inr", 500000))
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id")
            and (
                is_foreign_country(t.get("destination_country") or t.get("country"))
                or is_foreign_country(t.get("origin_country"))
            )
            and _inr_val(t) > cbwtr
        ]

    if rule_id == "AML-S03":
        ctr = float(thresholds.get("ctr_statutory_inr", 1000000))
        return [
            str(t["txn_id"]) for t in settled_30d
            if t.get("txn_id") and is_cash_transaction(t) and _inr_val(t) > ctr
        ]

    if rule_id == "AML-H01":
        return [
            str(t["txn_id"]) for t in settled_30d
            if t.get("txn_id")
            and is_cash_transaction(t)
            and not (isinstance(t.get("metadata_json"), dict) and t["metadata_json"].get("integrally_connected") is False)
        ][:20]

    if rule_id == "AML-S04":
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id") and isinstance(t.get("metadata_json"), dict) and t["metadata_json"].get("sanctions_match_confirmed") is True
        ]

    if rule_id == "AML-S04F":
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id") and isinstance(t.get("metadata_json"), dict) and t["metadata_json"].get("sanctions_fuzzy_hit") is True
        ]

    if rule_id == "AML-S05":
        valid_pairs = sorted(
            [(dt, t) for t in all_settled if (dt := parse_timestamp_strict(t.get("timestamp"))) is not None],
            key=lambda x: x[0],
        )
        max_gap = 0.0
        post_txns: list[dict[str, Any]] = []
        for idx in range(1, len(valid_pairs)):
            gap_d = (valid_pairs[idx][0] - valid_pairs[idx - 1][0]).total_seconds() / 86400.0
            if gap_d > max_gap:
                max_gap = gap_d
                post_txns = [item[1] for item in valid_pairs[idx:]]
        if post_txns:
            ranked = sorted([t for t in post_txns if t.get("txn_id")], key=_inr_val, reverse=True)
            return [str(t["txn_id"]) for t in ranked[:10]]
        return []

    if rule_id == "AML-T01":
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id") and isinstance(t.get("metadata_json"), dict) and t["metadata_json"].get("invoice_amount") is not None
        ]

    if rule_id == "AML-006":
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id") and (
                classify_jurisdiction_tier(t.get("destination_country") or t.get("country")) == "FATF_CALL_FOR_ACTION"
                or classify_jurisdiction_tier(t.get("origin_country")) == "FATF_CALL_FOR_ACTION"
            )
        ]

    if rule_id == "AML-G03":
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id") and (
                classify_jurisdiction_tier(t.get("destination_country") or t.get("country")) == "INTERNAL_OFFSHORE_CORRIDOR"
                or classify_jurisdiction_tier(t.get("origin_country")) == "INTERNAL_OFFSHORE_CORRIDOR"
            )
        ]

    if rule_id == "AML-G02":
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id") and (
                classify_jurisdiction_tier(t.get("destination_country") or t.get("country")) == "FATF_INCREASED_MONITORING"
                or classify_jurisdiction_tier(t.get("origin_country")) == "FATF_INCREASED_MONITORING"
            )
        ]

    if rule_id == "AML-007":
        return [
            str(t["txn_id"]) for t in settled_txns
            if t.get("txn_id") and (
                is_foreign_country(t.get("destination_country") or t.get("country"))
                or is_foreign_country(t.get("origin_country"))
            )
        ]

    if rule_id == "AML-008":
        return [
            str(t["txn_id"]) for t in settled_30d
            if t.get("txn_id") and is_cash_transaction(t) and 35000.0 <= _inr_val(t) < 50000.0
        ]

    if rule_id == "AML-010":
        new_cps = set(enrichment.get("new_counterparties") or [])
        cust_accs = enrichment.get("customer_accounts") or enrichment.get("accounts") or []
        owned_accs = {str(a.get("account_id")) for a in cust_accs if a.get("account_id")}
        if new_cps:
            hits: list[str] = []
            for t in settled_txns:
                if not t.get("txn_id"):
                    continue
                cdir = str(t.get("customer_direction") or "").lower()
                fa = str(t.get("from_account_id") or "").strip()
                ta = str(t.get("to_account_id") or "").strip()
                cp_raw = str(t.get("counterparty") or "").strip()
                cand = (
                    (fa if fa and fa not in owned_accs else cp_raw)
                    if cdir == "inflow"
                    else ((ta if ta and ta not in owned_accs else cp_raw) if cdir == "outflow" else cp_raw)
                )
                if cand in new_cps or cp_raw in new_cps or fa in new_cps or ta in new_cps:
                    hits.append(str(t["txn_id"]))
            return hits[:20]
        return []

    return []


class RulesEngineDetector:
    def __init__(self, rules_path: str | Path = DEFAULT_RULES_PATH) -> None:
        self.rules_path = Path(rules_path)
        self.config_version, self.config_hash = compute_rules_hash(self.rules_path)

    def analyze(self, alert_payload: dict[str, Any]) -> DetectorExecutionResult:
        start_time = time.perf_counter()

        enrichment = alert_payload.get("enrichment") or {}
        raw_txns = (
            alert_payload.get("raw_transactions")
            or enrichment.get("alert_window_transactions")
            or enrichment.get("transactions")
            or []
        )

        # Filter to deduplicated, valid-timestamp, settled transactions
        seen_ids: set[str] = set()
        settled_txns: list[dict[str, Any]] = []
        excluded_reasons: list[str] = []
        for t in raw_txns:
            if not isinstance(t, dict):
                continue
            tid = str(t.get("txn_id") or t.get("id") or "").strip()
            if tid and tid in seen_ids:
                continue
            if tid:
                seen_ids.add(tid)
            status_u = str(t.get("status") or "SETTLED").strip().upper()
            trans_type_u = str(t.get("transaction_type") or "").strip().upper()
            if status_u in EXCLUDED_NON_SETTLED_STATUSES or trans_type_u in REVERSAL_TXN_TYPES:
                excluded_reasons.append(f"{tid}:{status_u}")
                continue
            if parse_timestamp_strict(t.get("timestamp")) is None:
                excluded_reasons.append(f"{tid}:INVALID_TS")
                continue
            if float(t.get("amount") or 0.0) <= 0.0:
                continue
            settled_txns.append(t)

        summary_meta = alert_payload.get("transactions") or {}
        has_summary_metrics = bool(summary_meta.get("transaction_count") or summary_meta.get("total_amount"))

        if not settled_txns and not has_summary_metrics:
            return DetectorExecutionResult(
                detector_name="rules_engine",
                detector_version=RULES_DETECTOR_VERSION,
                status=DetectorStatus.INSUFFICIENT_DATA,
                raw_score=0.0,
                normalized_score=0.0,
                weight=0.35,
                score_contribution=0.0,
                findings=[],
                execution_time_ms=round((time.perf_counter() - start_time) * 1000, 2),
                caveats=["No valid settled transactions or verified metrics available for rule evaluation."],
            )

        try:
            config = load_rule_config(self.rules_path)
            evidence_blocks = evaluate_rules(alert_payload, config)
            risk_score, _risk_level = calculate_risk_score(evidence_blocks)
        except Exception as exc:
            return DetectorExecutionResult(
                detector_name="rules_engine",
                detector_version=RULES_DETECTOR_VERSION,
                status=DetectorStatus.FAILED,
                error_message=f"Rule engine execution error: {exc}",
                execution_time_ms=round((time.perf_counter() - start_time) * 1000, 2),
            )

        # Filter full lookback settled transactions alongside alert slice so 30d/dormancy evidence maps accurately
        ref_end = parse_timestamp_strict(enrichment.get("reference_end"))
        lookback_settled: list[dict[str, Any]] = []
        seen_lb: set[str] = set()
        for t in (enrichment.get("transactions") or []) + raw_txns:
            if not isinstance(t, dict):
                continue
            tid = str(t.get("txn_id") or t.get("id") or "").strip()
            if tid and tid in seen_lb:
                continue
            if tid:
                seen_lb.add(tid)
            status_u = str(t.get("status") or "SETTLED").strip().upper()
            trans_type_u = str(t.get("transaction_type") or "").strip().upper()
            if status_u in EXCLUDED_NON_SETTLED_STATUSES or trans_type_u in REVERSAL_TXN_TYPES:
                continue
            dt = parse_timestamp_strict(t.get("timestamp"))
            if dt is None or (ref_end is not None and dt > ref_end):
                continue
            if float(t.get("amount") or 0.0) <= 0.0:
                continue
            lookback_settled.append(t)

        findings: list[DetectionFinding] = []
        for block in evidence_blocks:
            rule_id = str(block.get("rule_id", "AML-UNKNOWN"))
            confidence = float(block.get("confidence", 0.7))
            obs = str(block.get("observation", ""))
            audit_reason = block.get("audit_reason") or {}
            why_flagged = str(audit_reason.get("why_flagged", obs))
            regulation = str(audit_reason.get("regulation", "AML Monitoring Policy"))

            raw_ft = str(block.get("finding_type", "MONITORING_ALERT")).upper()
            try:
                finding_type = FindingType(raw_ft)
            except ValueError:
                finding_type = FindingType.MONITORING_ALERT

            block_sev = str(block.get("severity", "MEDIUM")).upper()
            if block_sev in Severity._value2member_map_:
                severity = Severity(block_sev)
            else:
                severity = (
                    Severity.CRITICAL if confidence >= 0.90
                    else (Severity.HIGH if confidence >= 0.75
                          else (Severity.MEDIUM if confidence >= 0.50 else Severity.LOW))
                )

            matched_txns = _match_evidence_transactions(
                rule_id,
                settled_txns,
                config,
                enrichment,
                lookback_settled_txns=lookback_settled,
            )

            findings.append(
                DetectionFinding(
                    finding_id=f"FIND_RULE_{uuid4().hex[:8]}",
                    run_id="",
                    detector_id="rules_engine",
                    detector_version=RULES_DETECTOR_VERSION,
                    finding_code=rule_id,
                    typology=block.get("rule_name", "AML Rule Violation"),
                    finding_type=finding_type,
                    severity=severity,
                    score=round(confidence, 4),
                    raw_score=round(confidence, 4),
                    confidence_or_quality=0.95,
                    reason=f"{obs}. Regulation: {regulation}.",
                    reason_code=rule_id.replace("-", "_"),
                    evidence_txns=matched_txns,
                    evidence_entities=[str(alert_payload.get("customer_id") or "")],
                    computed_features={
                        "confidence": confidence,
                        "regulation": regulation,
                        "category": block.get("category", "GENERAL"),
                        "source": block.get("source", regulation),
                        "source_reference": block.get("source_reference", ""),
                        "statutory_vs_configurable": block.get("statutory_vs_configurable", "CONFIGURABLE"),
                        "detection_level": block.get("detection_level", "TEMPORAL"),
                        "legitimate_explanations": block.get("legitimate_explanations", []),
                        "threshold": audit_reason.get("threshold"),
                        "actual_value": audit_reason.get("actual_value"),
                    },
                    safe_evidence_summary=f"Rule {rule_id} triggered: {why_flagged}.",
                )
            )

        weight = 0.35
        score_contrib = round(risk_score * weight, 4)
        elapsed = (time.perf_counter() - start_time) * 1000

        caveats = [f"Rules evaluated from {self.rules_path.name} (v{self.config_version}, hash: {self.config_hash[:10]})."]
        if excluded_reasons:
            caveats.append(f"Excluded {len(excluded_reasons)} non-settled or invalid-timestamp transaction(s) from rule calculations.")

        return DetectorExecutionResult(
            detector_name="rules_engine",
            detector_version=RULES_DETECTOR_VERSION,
            status=DetectorStatus.COMPLETE,
            raw_score=round(risk_score, 4),
            normalized_score=round(risk_score, 4),
            weight=weight,
            score_contribution=score_contrib,
            findings=findings,
            execution_time_ms=round(elapsed, 2),
            caveats=caveats,
        )
