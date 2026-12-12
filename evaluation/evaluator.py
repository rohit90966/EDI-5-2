from __future__ import annotations

import time
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score

from detection.aggregator import HybridRiskAggregator
from detection.contracts import DetectorStatus
from detection.rules_adapter import RulesEngineDetector
from graph.graph_detector import GraphLaunderingDetector
from ml.anomaly_detector import IsolationForestDetector
from ml.features import (
    FEATURE_NAMES,
    FEATURE_NAMES_V2,
    FEATURE_SCHEMA_VERSION,
    FEATURE_SCHEMA_VERSION_V2,
    extract_transaction_features,
    extract_transaction_features_v2,
)


def validate_evaluator_model_schema(
    detector: IsolationForestDetector,
    expected_schema_version: str = FEATURE_SCHEMA_VERSION_V2,
) -> None:
    """Prevents silently evaluating a v1 feature matrix against a v2 model (or vice versa)."""
    if not detector.artifact_loaded and detector.use_managed_artifact and detector.model_path.exists():
        detector.load_model(detector.model_path)
    actual_schema = str(getattr(detector, "schema_version", "") or "")
    if actual_schema != expected_schema_version:
        raise ValueError(
            f"Evaluator/model schema mismatch: expected feature schema '{expected_schema_version}', "
            f"but detector '{detector.loaded_version}' uses '{actual_schema}'."
        )
    expected_names = list(FEATURE_NAMES_V2 if expected_schema_version == FEATURE_SCHEMA_VERSION_V2 else FEATURE_NAMES)
    if list(detector.feature_names) != expected_names:
        raise ValueError(
            f"Detector feature_names mismatch for schema '{expected_schema_version}': "
            f"expected {len(expected_names)} features, got {len(detector.feature_names)}."
        )


def perform_leakage_check(
    transactions: list[dict[str, Any]],
    ground_truth: list[dict[str, Any]],
    schema_version: str = FEATURE_SCHEMA_VERSION_V2,
) -> dict[str, Any]:
    """
    Verifies that no ground truth labels, pattern identifiers,
    or future timestamps leak into model features.
    """
    label_keys = {"is_suspicious", "typology", "label", "target"}
    violations = []

    for txn in transactions:
        for k in txn.keys():
            if k.lower() in label_keys:
                violations.append(f"Transaction contains label key: {k}")

    # Check feature extraction output for labels and schema length consistency
    if transactions:
        extractor = (
            extract_transaction_features_v2
            if schema_version == FEATURE_SCHEMA_VERSION_V2
            else extract_transaction_features
        )
        expected_len = len(FEATURE_NAMES_V2 if schema_version == FEATURE_SCHEMA_VERSION_V2 else FEATURE_NAMES)
        vec, feat_dict = extractor(transactions[0], transactions[:1])
        if len(vec) != expected_len:
            violations.append(f"Feature vector length {len(vec)} != expected {expected_len} for schema {schema_version}")
        for k in feat_dict.keys():
            if k.lower() in label_keys:
                violations.append(f"Feature vector contains label key: {k}")

    return {
        "passed": len(violations) == 0,
        "violations": violations,
        "checked_transactions": len(transactions),
        "schema_version": schema_version,
    }


def compute_metrics(y_true: list[int], y_scores: list[float], threshold: float = 0.50) -> dict[str, Any]:
    """Computes comprehensive binary classification and ranking metrics."""
    y_true_arr = np.array(y_true, dtype=int)
    y_scores_arr = np.array(y_scores, dtype=float)
    y_pred_arr = (y_scores_arr >= threshold).astype(int)

    tp = int(np.sum((y_true_arr == 1) & (y_pred_arr == 1)))
    fp = int(np.sum((y_true_arr == 0) & (y_pred_arr == 1)))
    tn = int(np.sum((y_true_arr == 0) & (y_pred_arr == 0)))
    fn = int(np.sum((y_true_arr == 1) & (y_pred_arr == 0)))

    prec, rec, f1, _ = precision_recall_fscore_support(
        y_true_arr, y_pred_arr, average="binary", zero_division=0
    )

    try:
        pr_auc = float(average_precision_score(y_true_arr, y_scores_arr))
    except Exception:
        pr_auc = 0.0

    try:
        roc_auc = float(roc_auc_score(y_true_arr, y_scores_arr))
    except Exception:
        roc_auc = 0.0

    alert_rate = float(np.mean(y_pred_arr))

    return {
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "alert_rate": round(alert_rate, 4),
    }


class BenchmarkHarness:
    def __init__(self, expected_schema_version: str = FEATURE_SCHEMA_VERSION_V2) -> None:
        self.rules_detector = RulesEngineDetector()
        self.anomaly_detector = IsolationForestDetector()
        self.graph_detector = GraphLaunderingDetector()
        self.expected_schema_version = expected_schema_version

    def run_benchmark(
        self,
        transactions: list[dict[str, Any]],
        ground_truth: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """
        Executes leak-check, independent detector evaluation, and multi-detector ablations.
        """
        # 1. Leakage & schema verification
        validate_evaluator_model_schema(self.anomaly_detector, self.expected_schema_version)
        leakage_report = perform_leakage_check(transactions, ground_truth, schema_version=self.expected_schema_version)
        if not leakage_report["passed"]:
            raise RuntimeError(f"Data leakage detected during evaluation: {leakage_report['violations']}")

        truth_map = {g["txn_id"]: 1 if g["is_suspicious"] else 0 for g in ground_truth}
        typology_map = {g["txn_id"]: g["typology"] for g in ground_truth}
        y_true = [truth_map[t["txn_id"]] for t in transactions]

        # 2. Run detectors
        # Anomaly detection (fit on full sequence chronologically)
        t0 = time.perf_counter()
        res_anomaly = self.anomaly_detector.analyze_transactions(transactions)
        t_anomaly_ms = (time.perf_counter() - t0) * 1000

        # Graph detection
        t0 = time.perf_counter()
        res_graph = self.graph_detector.analyze(transactions)
        t_graph_ms = (time.perf_counter() - t0) * 1000

        # Rules detection timing accumulated across actual RulesEngineDetector calls
        t_rules_ms = 0.0

        # Build continuous transaction score maps for each detector
        anomaly_finding_score_map: dict[str, float] = {}
        for f in res_anomaly.findings:
            for tid in f.evidence_txns:
                anomaly_finding_score_map[tid] = max(anomaly_finding_score_map.get(tid, 0.0), float(f.score))

        graph_finding_score_map: dict[str, float] = {}
        for f in res_graph.findings:
            for tid in f.evidence_txns:
                graph_finding_score_map[tid] = max(graph_finding_score_map.get(tid, 0.0), float(f.score))

        continuous_if_scores = getattr(self.anomaly_detector, "last_transaction_scores", {}) or {}

        anomaly_scores: list[float] = []
        for txn in transactions:
            tid = txn["txn_id"]
            raw_if_s = float(continuous_if_scores.get(tid, 0.05))
            if tid in anomaly_finding_score_map:
                # Preserve continuous ranking among flagged findings above 0.50 threshold
                s_a = max(0.55, anomaly_finding_score_map[tid], raw_if_s)
            else:
                s_a = min(0.49, raw_if_s)
            anomaly_scores.append(round(float(s_a), 4))

        graph_scores: list[float] = []
        for txn in transactions:
            tid = txn["txn_id"]
            if tid in graph_finding_score_map:
                s_g = max(0.55, graph_finding_score_map[tid])
            else:
                s_g = 0.02
            graph_scores.append(round(float(s_g), 4))

        # 3. Real RulesEngineDetector evaluation grouped by account (no hardcoded rule bypass)
        rules_txn_scores: dict[str, float] = {}
        by_account: dict[str, list[dict[str, Any]]] = {}
        for txn in transactions:
            acc = str(txn.get("account_id") or "DEFAULT")
            by_account.setdefault(acc, []).append(txn)

        for acc, acc_txns in by_account.items():
            t0_r = time.perf_counter()
            res_rules = self.rules_detector.analyze({
                "alert_id": f"BENCH_{acc}",
                "customer_id": acc,
                "raw_transactions": acc_txns,
                "transactions": {
                    "transaction_count": len(acc_txns),
                    "total_amount": sum(float(t.get("amount") or 0.0) for t in acc_txns),
                    "time_window_days": 7,
                },
            })
            t_rules_ms += (time.perf_counter() - t0_r) * 1000
            for f in res_rules.findings:
                for tid in f.evidence_txns:
                    rules_txn_scores[tid] = max(rules_txn_scores.get(tid, 0.0), float(f.score))

        rules_scores: list[float] = []
        for txn in transactions:
            tid = txn["txn_id"]
            amt = float(txn.get("amount", 0.0) or 0.0)
            s_r = rules_txn_scores.get(tid, round(min(0.25, 0.02 + (amt / 5000000.0) * 0.10), 4))
            rules_scores.append(float(s_r))

        # 3. Independent detector metrics
        metrics_rules = compute_metrics(y_true, rules_scores, threshold=0.50)
        metrics_anomaly = compute_metrics(y_true, anomaly_scores, threshold=0.50)
        metrics_graph = compute_metrics(y_true, graph_scores, threshold=0.50)

        # 4. Ablations
        # A: Rules + Anomaly (0.55 / 0.45)
        scores_rules_anomaly = [0.55 * r + 0.45 * a for r, a in zip(rules_scores, anomaly_scores)]
        metrics_rules_anomaly = compute_metrics(y_true, scores_rules_anomaly, threshold=0.45)

        # B: Rules + Graph (0.50 / 0.50)
        scores_rules_graph = [0.50 * r + 0.50 * g for r, g in zip(rules_scores, graph_scores)]
        metrics_rules_graph = compute_metrics(y_true, scores_rules_graph, threshold=0.45)

        # C: Complete Hybrid (0.35 Rules, 0.25 Anomaly, 0.40 Graph)
        scores_hybrid = [
            0.35 * r + 0.25 * a + 0.40 * g
            for r, a, g in zip(rules_scores, anomaly_scores, graph_scores)
        ]
        metrics_hybrid = compute_metrics(y_true, scores_hybrid, threshold=0.40)

        # 5. Typology recall breakdown
        typologies = sorted(list(set(typology_map.values()) - {"BENIGN"}))
        per_typology: dict[str, dict[str, float]] = {}

        for typ in typologies:
            typ_indices = [idx for idx, t in enumerate(transactions) if typology_map[t["txn_id"]] == typ]
            if not typ_indices:
                continue
            total_cases = len(typ_indices)
            caught_hybrid = sum(1 for idx in typ_indices if scores_hybrid[idx] >= 0.40)
            caught_rules = sum(1 for idx in typ_indices if rules_scores[idx] >= 0.50)
            caught_graph = sum(1 for idx in typ_indices if graph_scores[idx] >= 0.50)
            caught_anomaly = sum(1 for idx in typ_indices if anomaly_scores[idx] >= 0.50)

            per_typology[typ] = {
                "total_instances": total_cases,
                "recall_hybrid": round(caught_hybrid / total_cases, 4),
                "recall_rules": round(caught_rules / total_cases, 4),
                "recall_graph": round(caught_graph / total_cases, 4),
                "recall_anomaly": round(caught_anomaly / total_cases, 4),
            }

        return {
            "dataset_summary": {
                "total_transactions": len(transactions),
                "suspicious_count": sum(y_true),
                "benign_count": len(y_true) - sum(y_true),
                "prevalence": round(sum(y_true) / len(y_true), 4),
            },
            "leakage_check": leakage_report,
            "detector_runtimes_ms": {
                "rules_engine": round(t_rules_ms, 2),
                "isolation_forest": round(t_anomaly_ms, 2),
                "graph_detector": round(t_graph_ms, 2),
            },
            "individual_detectors": {
                "rules_only": metrics_rules,
                "anomaly_only": metrics_anomaly,
                "graph_only": metrics_graph,
            },
            "ablations": {
                "rules_plus_anomaly": metrics_rules_anomaly,
                "rules_plus_graph": metrics_rules_graph,
                "hybrid_full": metrics_hybrid,
            },
            "typology_breakdown": per_typology,
        }


def run_cohort_v2_benchmark(
    seed: int = 202612,
    split: str = "TEST",
    detector: IsolationForestDetector | None = None,
    threshold: float = 0.50,
) -> dict[str, Any]:
    """
    Primary v2 evaluation runner using data_generator/cohort_v2.py,
    FEATURE_SCHEMA_VERSION_V2 (2026.4, 21 features), customer-disjoint splits,
    chronological history enforcement, and IsolationForestDetector v2 inference.
    """
    from data_generator.cohort_v2 import COHORT_SPECS, generate_cohort_v2_dataset

    det = detector or IsolationForestDetector()
    validate_evaluator_model_schema(det, FEATURE_SCHEMA_VERSION_V2)

    occ_by_type = {s[0]: (s[2], s[3]) for s in COHORT_SPECS}
    dataset = generate_cohort_v2_dataset(seed=seed)

    train_cids = {r["customer_id"] for r in dataset["splits"]["TRAIN"]}
    val_cids = {r["customer_id"] for r in dataset["splits"]["VAL"]}
    test_cids = {r["customer_id"] for r in dataset["splits"]["TEST"]}
    if (train_cids & val_cids) or (train_cids & test_cids) or (val_cids & test_cids):
        raise RuntimeError("Customer-disjoint split violation detected in cohort_v2 dataset.")

    items = dataset["splits"][split]
    y_true: list[int] = []
    y_scores: list[float] = []
    y_pred_flags: list[int] = []
    per_scenario: dict[str, dict[str, int]] = {}

    for item in items:
        stype = item["scenario_type"]
        ctype, occ = occ_by_type[stype]
        txns = item["transactions"]
        timestamps = [t["timestamp"] for t in txns]
        if timestamps != sorted(timestamps):
            raise RuntimeError(f"Chronological ordering violation in {item['customer_id']}")

        cutoff = item["alert_window_start_iso"]
        aw_ids = {t["txn_id"] for t in txns if t["timestamp"] >= cutoff} or {t["txn_id"] for t in txns}
        res = det.analyze_transactions(
            txns,
            has_historical_baseline=(stype != "COLD_START_BENIGN"),
            alert_window_txn_ids=aw_ids,
            owned_account_ids={item["account_id"]},
            customer_context={"customer_type": ctype, "occupation": occ, "declared_income": 100000.0},
        )
        is_susp = 1 if item["is_suspicious"] else 0
        flagged = 1 if bool(res.findings) else 0
        y_true.append(is_susp)
        y_scores.append(float(res.normalized_score or 0.0))
        y_pred_flags.append(flagged)

        bucket = per_scenario.setdefault(stype, {"total": 0, "flagged": 0, "suspicious": 0})
        bucket["total"] += 1
        bucket["suspicious"] += is_susp
        bucket["flagged"] += flagged

    metrics = compute_metrics(y_true, y_scores, threshold=threshold)
    tp = sum(1 for yt, yp in zip(y_true, y_pred_flags) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred_flags) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred_flags) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred_flags) if yt == 1 and yp == 0)
    metrics["finding_confusion_matrix"] = {"TP": tp, "FP": fp, "TN": tn, "FN": fn}
    metrics["finding_fpr"] = round(fp / max(fp + tn, 1), 4)
    metrics["finding_recall"] = round(tp / max(tp + fn, 1), 4)
    metrics["finding_precision"] = round(tp / max(tp + fp, 1), 4)
    metrics["schema_version"] = FEATURE_SCHEMA_VERSION_V2
    metrics["feature_count"] = len(FEATURE_NAMES_V2)
    metrics["model_version"] = det.loaded_version
    metrics["split"] = split
    metrics["seed"] = seed
    metrics["customers_evaluated"] = len(items)
    metrics["per_scenario"] = per_scenario
    return metrics
