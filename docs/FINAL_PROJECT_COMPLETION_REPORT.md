# AML Sentinel — Final End-to-End Project Completion Report

**Date:** 2026-12-11  
**Repository:** `d:\Hackathon\HB`  

---

## 1. Initial Repository Baseline
- Active model artifact: [`ml/artifacts/isoforest_v2.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2.pkl) (`isoforest-v2.0-segmented`, schema `2026.4`, 21 features).
- Rules engine: `rules.yaml` (`version: 4`), Graph detector: `networkx-multigraph-v2.0-causal` with Decimal FIFO.
- Prior P0 remediation left 2 outdated test assertions in `tests/test_audit_verification.py`, a minimal `POST /cases` non-SAR `evidence_pack` path, only 2 suspicious archetypes in `data_generator/cohort_v2.py`, no customer-specific behavioural profiler, and no stateless Custom Studio simulation endpoint.

## 2. Remaining Issues Identified & Closed
1. **Outdated Maturity Test:** Updated [`test_isolation_forest_duplicate_transactions`](file:///d:/Hackathon/HB/tests/test_audit_verification.py#L180) to assert `PARTIAL` for 5 unique / duplicate / tied-timestamp transactions and `COMPLETE` for 5 strictly prior valid transactions.
2. **Policy Test Mismatch:** Updated [`test_policy_engine_multiple_rules_override`](file:///d:/Hackathon/HB/tests/test_audit_verification.py#L306) to verify `MEDIUM` rules below `0.50` route to `ANALYST_REVIEW_REQUIRED` while two `HIGH` rules trigger `SAR_DRAFT_ELIGIBLE`.
3. **Canonical Evidence-Pack Contract:** Created [`detection/evidence_pack.py`](file:///d:/Hackathon/HB/detection/evidence_pack.py) and standardized `findings`, `suspicion_indicators`, `rule_summary`, `flow_matching`, `data_completeness`, `limitations`, `provenance`, and `behavioural_profile` across SAR, non-SAR, `POST /cases`, `/demo/scenarios/{id}/run`, `/studio/investigations`, and `/studio/simulate`.

## 3. Implemented Changes
- **Customer Behavioural Intelligence:** Built [`ml/customer_behavior_profiler.py`](file:///d:/Hackathon/HB/ml/customer_behavior_profiler.py) (`CustomerBehaviorProfiler`, `cbp-v1.0`) and integrated it into [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py), [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py), [`detection/service.py`](file:///d:/Hackathon/HB/detection/service.py), [`detection/contracts.py`](file:///d:/Hackathon/HB/detection/contracts.py), and [`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py).
- **Synthetic Data Expansion:** Expanded [`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py) from 10 to **23 archetypes** (14 legitimate/hard-negative + 9 suspicious typologies with paired controls), generating **850 customers** and **38,821 transaction windows**.
- **Candidate Training & Evaluation:** Updated [`ml/train_isoforest_v2.py`](file:///d:/Hackathon/HB/ml/train_isoforest_v2.py) to save candidate artifacts separately (`isoforest_v2_candidate.pkl`), and created [`evaluation/baseline_vs_candidate.py`](file:///d:/Hackathon/HB/evaluation/baseline_vs_candidate.py) with promotion gates.
- **Custom AML Studio Simulation:** Added `GET /studio/templates` (12 reusable templates) and `POST /studio/simulate` (DB-free production pipeline simulation) in [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py), [`backend/scenario_studio.py`](file:///d:/Hackathon/HB/backend/scenario_studio.py), and [`backend/schemas.py`](file:///d:/Hackathon/HB/backend/schemas.py).

## 4. New & Modified Files
- **Created:** `ml/customer_behavior_profiler.py`, `detection/evidence_pack.py`, `evaluation/baseline_vs_candidate.py`, `evaluation/baseline_vs_candidate_results.json`, `ml/artifacts/isoforest_v2_candidate.pkl`, `ml/artifacts/isoforest_v2_candidate_meta.json`, `tests/test_customer_behavioural_intelligence.py`, `docs/CUSTOMER_BEHAVIOURAL_INTELLIGENCE.md`, `docs/SYNTHETIC_DATASET_DESIGN.md`, `docs/ML_TRAINING_AND_EVALUATION.md`, `docs/DETECTION_ARCHITECTURE.md`, `docs/FINAL_PROJECT_COMPLETION_REPORT.md`.
- **Modified:** `backend/app.py`, `backend/enrichment.py`, `backend/scenario_studio.py`, `backend/schemas.py`, `detection/contracts.py`, `detection/service.py`, `ml/anomaly_detector.py`, `ml/train_isoforest_v2.py`, `data_generator/cohort_v2.py`, `rag_pipeline/pipeline_service.py`, `evaluation/dataset_v2_manifest.json`, `tests/test_audit_verification.py`, `tests/test_p0_correctness_remediation.py`.

## 5. Final Architecture & Behavioural Profiling Design
See [`docs/DETECTION_ARCHITECTURE.md`](file:///d:/Hackathon/HB/docs/DETECTION_ARCHITECTURE.md) and [`docs/CUSTOMER_BEHAVIOURAL_INTELLIGENCE.md`](file:///d:/Hackathon/HB/docs/CUSTOMER_BEHAVIOURAL_INTELLIGENCE.md). Weights remain unchanged (`Rules 0.35`, `IF+Peer 0.25`, `Graph 0.40`). Behavioural profiling operates strictly point-in-time (`t_dt < target_ts`) as contextual evidence and never suppresses sanctions, statutory controls, rules, or graph findings.

## 6. Synthetic Dataset Composition & Training Configuration
See [`docs/SYNTHETIC_DATASET_DESIGN.md`](file:///d:/Hackathon/HB/docs/SYNTHETIC_DATASET_DESIGN.md) and [`evaluation/dataset_v2_manifest.json`](file:///d:/Hackathon/HB/evaluation/dataset_v2_manifest.json): `TRAIN` (`526` customers, `23,731` windows; `20,798` benign used for fitting), `VAL` (`162` customers, `7,577` windows for ECDF calibration), `TEST` (`162` customers, `7,513` windows held out).

## 7. Baseline vs. Candidate & Per-Scenario Evaluation
*Synthetic evaluation metrics only; not real-world production performance.*
- **3-Seed Mean (`[42, 101, 202]`):** Precision `0.5538`, Recall `1.0000`, F1 `0.7129`, FPR `0.2302`, PR-AUC `0.9207` (Baseline) vs `0.9209` (Candidate), ROC-AUC `0.9683`, ML-only PR-AUC `0.9951` (Baseline) vs `0.9897` (Candidate), Hard-Negative FPR `0.5833`, Alerts/1k `401.23`, Behavioural Evidence Completeness `0.0000` -> `1.0000`, Behavioural Dimension Correctness `1.0000` (`9/9`).
- **Per-Scenario Detection (`TEST`, seed 202):** `1.0000` recall on all `9` suspicious archetypes; `0.0000` FPR on `9` benign archetypes; false positives concentrated in `SEASONAL_SME_RETAIL` (`1.0`), `PAYMENT_GATEWAY_MERCHANT` (`1.0`), `LEGIT_PROPERTY_OR_MEDICAL` (`1.0`), `LEGIT_FAMILIAR_REMITTANCE_SURGE` (`1.0`), and `IMPORT_EXPORT_TRADER` (`0.125`).

## 8. Full Test-Suite Results
- `.\.venv\Scripts\python.exe -m pytest -v`: **`270 passed, 2 warnings in 467.92s (0:07:47)`** (`0` failed, `0` skipped).

## 9. Active vs. Candidate Model & Promotion Decision
- **Active Model:** [`ml/artifacts/isoforest_v2.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2.pkl) (`e5fc6f34...`, schema `2026.4`).
- **Candidate Model:** [`ml/artifacts/isoforest_v2_candidate.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2_candidate.pkl) (`2a346509...`, schema `2026.4`).
- **Promotion Decision:** **`RETAIN_BASELINE`** — `hard_negative_fpr_bounded` gate failed (`0.5833 > 0.15`), so the active baseline model was preserved per promotion policy.

## 10. Remaining Limitations
- Hard-negative rule/graph false positives on `SEASONAL_SME_RETAIL`, `PAYMENT_GATEWAY_MERCHANT`, `LEGIT_PROPERTY_OR_MEDICAL`, and `LEGIT_FAMILIAR_REMITTANCE_SURGE` remain an area for future rule/policy refinement.
- All dataset metrics are synthetic; no real bank ground-truth data exists in the repository.

## 11. Exact Run Commands
- **Backend API:** `.\.venv\Scripts\uvicorn.exe backend.app:app --reload`
- **Full Test Suite:** `.\.venv\Scripts\python.exe -m pytest -v`
- **Candidate Training & Manifest:** `.\.venv\Scripts\python.exe ml\train_isoforest_v2.py`
- **Baseline vs. Candidate Evaluation:** `.\.venv\Scripts\python.exe evaluation\baseline_vs_candidate.py`
