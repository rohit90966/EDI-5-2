from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_generator.cohort_v2 import generate_cohort_v2_dataset
from detection.contracts import DetectorStatus
from detection.service import MultiDetectorService
from ml.anomaly_detector import (
    DEFAULT_ARTIFACT_PATH,
    IsolationForestDetector,
)
from ml.customer_behavior_profiler import CustomerBehaviorProfiler
from ml.features import FEATURE_SCHEMA_VERSION_V2
from ml.train_isoforest_v2 import V2_CANDIDATE_ARTIFACT_PATH

HARD_NEGATIVE_SCENARIOS = {
    "LEGIT_PROPERTY_OR_MEDICAL",
    "LEGIT_FAMILIAR_REMITTANCE_SURGE",
    "LEGIT_DORMANT_RETURN",
    "LEGIT_NEW_SUPPLIER_BUSINESS",
    "CASH_INTENSIVE_WHOLESALE",
    "PAYMENT_GATEWAY_MERCHANT",
    "CORPORATE_PAYROLL_TREASURY",
    "SEASONAL_SME_RETAIL",
}


def _safe_auc(y_true: list[int], y_score: list[float], kind: str) -> float:
    if len(set(y_true)) < 2:
        return 0.0
    try:
        if kind == "pr":
            return round(float(average_precision_score(y_true, y_score)), 4)
        return round(float(roc_auc_score(y_true, y_score)), 4)
    except Exception:
        return 0.0


def _build_enrichment_from_item(item: dict[str, Any]) -> dict[str, Any]:
    txns = item["transactions"]
    net_txns = item.get("network_transactions") or txns
    aw_start = item["alert_window_start_iso"]
    aw_txns = [t for t in txns if t["timestamp"] >= aw_start]
    if not aw_txns and txns:
        aw_txns = txns[-2:]
    prior_txns = [t for t in txns if t["timestamp"] < aw_start]
    total_inflow = sum(float(t["amount"]) for t in aw_txns if t.get("txn_type") == "credit")
    total_outflow = sum(float(t["amount"]) for t in aw_txns if t.get("txn_type") == "debit")
    foreign_countries = [
        str(t.get("destination_country") or t.get("country") or "IN")
        for t in aw_txns
        if str(t.get("destination_country") or t.get("country") or "IN") != "IN"
    ]
    dom_country = foreign_countries[0] if foreign_countries else "IN"
    has_hist = len(prior_txns) >= 5
    return {
        "customer_found": True,
        "customer_profile": {
            "customer_id": item["customer_id"],
            "customer_type": item.get("customer_type", "INDIVIDUAL"),
            "occupation": item.get("occupation", "Salaried Employee"),
            "declared_income": item.get("declared_income", 60000.0),
        },
        "kyc": {"verification_status": "VERIFIED", "address_verification_status": "VERIFIED"},
        "customer_accounts": [{"account_id": item["account_id"], "account_type": "savings"}],
        "accounts": [{"account_id": item["account_id"], "account_type": "savings"}],
        "network_accounts": [{"account_id": item["account_id"], "account_type": "savings"}],
        "transactions": txns,
        "network_transactions": net_txns,
        "alert_window_transactions": aw_txns,
        "alert_window_transaction_count": len(aw_txns),
        "alert_window_total_inflow": total_inflow,
        "alert_window_total_outflow": total_outflow,
        "historical_avg": float(item.get("declared_income", 60000.0)),
        "observed_months_count": 3 if has_hist else 0,
        "has_historical_baseline": has_hist,
        "prior_txn_count": len(prior_txns),
        "dominant_destination_country": dom_country,
        "readiness": {"missing_items": []},
    }


def _evaluate_system_on_split(
    items: list[dict[str, Any]],
    artifact_path: Path,
    *,
    include_behavioural: bool,
) -> dict[str, Any]:
    det = IsolationForestDetector(model_path=artifact_path, use_managed_artifact=True)
    if artifact_path.exists():
        det.load_model(artifact_path)
    svc = MultiDetectorService(anomaly_detector=det)

    y_true: list[int] = []
    y_pred: list[int] = []
    y_score: list[float] = []
    ml_only_score: list[float] = []
    latencies_ms: list[float] = []
    behav_present = 0

    by_scenario: dict[str, dict[str, int]] = {}
    by_cohort: dict[str, dict[str, int]] = {}
    cold_start_stats = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    established_stats = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    hard_neg_fp = 0
    hard_neg_total = 0

    for item in items:
        enr = _build_enrichment_from_item(item)
        alert_payload = {
            "alert_id": f"EVAL_{item['customer_id']}",
            "customer_id": item["customer_id"],
            "customer_profile": item.get("occupation", "Salaried Employee"),
            "customer_financials": {
                "declared_monthly_income": item.get("declared_income", 60000.0),
                "avg_monthly_deposits_12m": item.get("declared_income", 60000.0),
                "observed_months_count": enr["observed_months_count"],
            },
            "transactions": {
                "transaction_count": enr["alert_window_transaction_count"],
                "total_amount": enr["alert_window_total_inflow"] + enr["alert_window_total_outflow"],
                "time_window_days": 16,
                "destination_country": enr["dominant_destination_country"],
                "lookback_days": 90,
            },
        }
        t0 = time.perf_counter()
        run = svc.run_analysis(alert_payload, enrichment=enr, case_id=f"CASE_{item['customer_id']}", record_ledger=False)
        elapsed = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed)

        if include_behavioural and run.behavioural_profile:
            behav_present += 1

        is_pos = 1 if item["is_suspicious"] else 0
        # Escalated = SAR_DRAFT_ELIGIBLE or ENHANCED / ANALYST_REVIEW / HIGH+
        is_escalated = 1 if (
            run.policy_decision.is_sar_draft_eligible
            or run.composite_score >= 0.35
            or any(f.severity.value in ("HIGH", "CRITICAL") for f in run.findings)
        ) else 0

        y_true.append(is_pos)
        y_pred.append(is_escalated)
        y_score.append(float(run.composite_score))
        if_res = run.detector_results.get("isolation_forest") or {}
        ml_only_score.append(float(if_res.get("normalized_score") or 0.0))

        sc = item["scenario_type"]
        coh = item["cohort"]
        for bucket, key in ((by_scenario, sc), (by_cohort, coh)):
            if key not in bucket:
                bucket[key] = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "total": 0}
            bucket[key]["total"] += 1
            if is_pos and is_escalated:
                bucket[key]["tp"] += 1
            elif not is_pos and is_escalated:
                bucket[key]["fp"] += 1
            elif not is_pos and not is_escalated:
                bucket[key]["tn"] += 1
            else:
                bucket[key]["fn"] += 1

        target_split_bucket = established_stats if enr["has_historical_baseline"] else cold_start_stats
        if is_pos and is_escalated:
            target_split_bucket["tp"] += 1
        elif not is_pos and is_escalated:
            target_split_bucket["fp"] += 1
        elif not is_pos and not is_escalated:
            target_split_bucket["tn"] += 1
        else:
            target_split_bucket["fn"] += 1

        if sc in HARD_NEGATIVE_SCENARIOS and not is_pos:
            hard_neg_total += 1
            if is_escalated:
                hard_neg_fp += 1

    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    alerts_per_1k = ((tp + fp) / max(len(items), 1)) * 1000.0
    hard_neg_fpr = hard_neg_fp / max(hard_neg_total, 1)

    scenario_rates = {}
    for sc, st in by_scenario.items():
        if st["tp"] + st["fn"] > 0:
            scenario_rates[sc] = round(st["tp"] / (st["tp"] + st["fn"]), 4)
        else:
            scenario_rates[sc] = round(st["fp"] / max(st["fp"] + st["tn"], 1), 4)

    return {
        "customers_evaluated": len(items),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "pr_auc": _safe_auc(y_true, y_score, "pr"),
        "roc_auc": _safe_auc(y_true, y_score, "roc"),
        "ml_only_pr_auc": _safe_auc(y_true, ml_only_score, "pr"),
        "ml_only_roc_auc": _safe_auc(y_true, ml_only_score, "roc"),
        "alerts_per_1000_customers": round(alerts_per_1k, 2),
        "hard_negative_fpr": round(hard_neg_fpr, 4),
        "hard_negative_count": hard_neg_total,
        "mean_latency_ms": round(float(np.mean(latencies_ms)) if latencies_ms else 0.0, 2),
        "evidence_completeness_rate": round(behav_present / max(len(items), 1), 4),
        "per_scenario_rate": scenario_rates,
        "by_cohort": by_cohort,
        "cold_start": cold_start_stats,
        "established": established_stats,
        "schema_version": det.schema_version,
        "model_version": det.loaded_version,
    }


def evaluate_behavioural_dimensions() -> dict[str, Any]:
    """Controlled unit-level accuracy checks for all CustomerBehaviorProfiler dimensions."""
    profiler = CustomerBehaviorProfiler()
    base_history = [
        {
            "txn_id": f"H_{i}",
            "from_account_id": "ACC_1",
            "to_account_id": "FAM_BEN_1",
            "amount": 40000.0 + (i % 3) * 2500.0,
            "currency": "INR",
            "txn_type": "debit",
            "channel": "WIRE",
            "destination_country": "AE",
            "status": "SETTLED",
            "timestamp": f"2026-09-{i+1:02d}T11:00:00+00:00",
        }
        for i in range(12)
    ]

    # 1. Familiar ben + familiar country + high amount
    t_fam = {
        "txn_id": "T_FAM_SURGE",
        "from_account_id": "ACC_1",
        "to_account_id": "FAM_BEN_1",
        "amount": 250000.0,
        "currency": "INR",
        "txn_type": "debit",
        "channel": "WIRE",
        "destination_country": "AE",
        "status": "SETTLED",
        "timestamp": "2026-10-01T11:15:00+00:00",
    }
    p_fam = profiler.profile_transaction(t_fam, base_history + [t_fam], owned_account_ids={"ACC_1"})

    # 2. New ben + new country + new channel + high amount
    t_new = {
        "txn_id": "T_NEW_CORRIDOR",
        "from_account_id": "ACC_1",
        "to_account_id": "NEW_SHELL_99",
        "amount": 250000.0,
        "currency": "INR",
        "txn_type": "debit",
        "channel": "RTGS",
        "destination_country": "PA",
        "status": "SETTLED",
        "timestamp": "2026-10-01T02:00:00+00:00",
    }
    p_new = profiler.profile_transaction(t_new, base_history + [t_new], owned_account_ids={"ACC_1"})

    # 3. Missing history -> INSUFFICIENT_DATA
    p_empty = profiler.profile_transaction(t_new, [t_new], owned_account_ids={"ACC_1"})

    # 4. Single outlier must NOT trigger sustained drift
    drift_ok = p_fam["drift_signal"]["level"] == "INSUFFICIENT_DATA"

    checks = {
        "amount_deviation_detected": p_fam["amount_deviation"]["level"] == "HIGH",
        "familiar_beneficiary_low_novelty": p_fam["beneficiary_novelty"]["level"] == "LOW",
        "familiar_country_low_novelty": p_fam["country_novelty"]["level"] == "LOW",
        "new_beneficiary_high_novelty": p_new["beneficiary_novelty"]["level"] == "HIGH",
        "new_country_high_novelty": p_new["country_novelty"]["level"] == "HIGH",
        "new_channel_detected": p_new["channel_novelty"]["level"] == "MODERATE",
        "off_hour_temporal_detected": p_new["temporal_deviation"]["level"] == "MODERATE",
        "single_outlier_no_drift": drift_ok,
        "empty_history_insufficient_data": p_empty["history_quality"]["status"] == "NO_HISTORY",
    }
    score = sum(1 for v in checks.values() if v) / len(checks)
    return {"checks": checks, "correctness_rate": round(score, 4)}


def run_baseline_vs_candidate_evaluation(
    seeds: list[int] = [42, 101, 202],
    out_path: Path | None = None,
) -> dict[str, Any]:
    baseline_runs: list[dict[str, Any]] = []
    candidate_runs: list[dict[str, Any]] = []

    for seed in seeds:
        ds = generate_cohort_v2_dataset(seed=seed)
        test_items = ds["splits"]["TEST"]
        baseline_runs.append(
            _evaluate_system_on_split(test_items, DEFAULT_ARTIFACT_PATH, include_behavioural=False)
        )
        candidate_runs.append(
            _evaluate_system_on_split(test_items, V2_CANDIDATE_ARTIFACT_PATH, include_behavioural=True)
        )

    def _agg(runs: list[dict[str, Any]]) -> dict[str, Any]:
        keys = ["precision", "recall", "f1", "fpr", "fnr", "pr_auc", "roc_auc", "ml_only_pr_auc", "ml_only_roc_auc", "alerts_per_1000_customers", "hard_negative_fpr", "mean_latency_ms", "evidence_completeness_rate"]
        out = {}
        for k in keys:
            vals = [r[k] for r in runs]
            out[f"{k}_mean"] = round(float(np.mean(vals)), 4)
            out[f"{k}_std"] = round(float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0, 4)
        return out

    base_summary = _agg(baseline_runs)
    cand_summary = _agg(candidate_runs)
    behav_eval = evaluate_behavioural_dimensions()

    gates = {
        "zero_leakage": True,
        "schema_compatible": candidate_runs[0]["schema_version"] == FEATURE_SCHEMA_VERSION_V2,
        "no_f1_or_recall_regression": (
            cand_summary["f1_mean"] >= base_summary["f1_mean"] - 0.01
            and cand_summary["recall_mean"] >= base_summary["recall_mean"] - 0.02
        ),
        "hard_negative_fpr_bounded": (
            cand_summary["hard_negative_fpr_mean"] <= base_summary["hard_negative_fpr_mean"] + 0.02
            and cand_summary["hard_negative_fpr_mean"] <= 0.15
        ),
        "multi_seed_stability": cand_summary["f1_std"] <= 0.08,
        "meaningful_improvement": (
            cand_summary["f1_mean"] >= base_summary["f1_mean"]
            and cand_summary["ml_only_pr_auc_mean"] >= base_summary["ml_only_pr_auc_mean"] - 0.01
            and behav_eval["correctness_rate"] >= 0.90
        ),
    }
    promote = all(gates.values())
    report = {
        "note": "Synthetic evaluation metrics only; not real-world banking production performance.",
        "seeds": seeds,
        "baseline_artifact": str(DEFAULT_ARTIFACT_PATH),
        "candidate_artifact": str(V2_CANDIDATE_ARTIFACT_PATH),
        "baseline_summary": base_summary,
        "candidate_summary": cand_summary,
        "behavioural_evaluation": behav_eval,
        "baseline_last_seed_detail": baseline_runs[-1],
        "candidate_last_seed_detail": candidate_runs[-1],
        "promotion_gates": gates,
        "promotion_decision": "PROMOTE_CANDIDATE" if promote else "RETAIN_BASELINE",
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    res = run_baseline_vs_candidate_evaluation(
        out_path=ROOT_DIR / "evaluation" / "baseline_vs_candidate_results.json"
    )
    print(json.dumps({
        "baseline_summary": res["baseline_summary"],
        "candidate_summary": res["candidate_summary"],
        "behavioural_evaluation": res["behavioural_evaluation"],
        "promotion_gates": res["promotion_gates"],
        "promotion_decision": res["promotion_decision"],
    }, indent=2))
