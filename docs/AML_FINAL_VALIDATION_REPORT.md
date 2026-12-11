# AML Sentinel — Final Validation & Verification Report

**Report Date:** 2026-12-11  
**System State:** Remediated codebase with `isoforest-v2.0-segmented` promoted (`FEATURE_SCHEMA_VERSION_V2 = "2026.4"`), preserved legacy artifacts (`B3D109`, `9A07D7`, `A9E1A0`, `8DDE87`, `ml/artifacts/isoforest_v1.pkl`, `audit_ledger` block `#306`).

---

## 1. Automated Pytest Execution Summary (Observed Tool Outputs Only)

| Suite / Verification Batch | Timing Relative to Final Code Edit | Observed Result | Scope & Notes |
|---|---|---|---|
| `tests/test_phase2_data_pipeline.py` + `tests/test_false_positive_adversarial.py` + `tests/test_custom_studio_comprehensive.py` | Pre-final-edit (post-Phase 2) | **`33 passed, 2 warnings in 102.21s`** | Ownership direction, lookback isolation, point-in-time hops, FX baseline |
| `tests/test_phase3_rule_engine.py` | Pre-final-edit (post-Phase 3) | **`7 passed in 10.80s`** | Computed window days, 30d/dormancy lookback, cumulative invoices, `AML-K01`, multi-jurisdiction |
| `tests/test_phase4_graph_fifo.py` + `tests/test_audit_verification.py` + `tests/test_deep_architecture.py` | Pre-final-edit (post-Phase 4) | **`31 passed, 2 warnings in 13.83s`** | Causal backtracking cycles, 2-node ping-pong, `Decimal` FIFO, country normalization |
| `tests/test_phase5_6_ml_v2.py` + `tests/test_aml_red_flags_validation.py` + `tests/test_deep_architecture.py` + `tests/test_audit_verification.py` | Pre-final-edit (post-Phase 5/6) | **`37 passed, 2 warnings in 14.72s`** | Segmented `isoforest-v2`, `PeerRobustScorer`, cold-start gating, alert-window scoping |
| `tests/test_phase7_aggregation_policy.py` + `tests/test_aml_red_flags_validation.py` + `tests/test_aml_rules_audit_corrections.py` + `tests/test_detection_framework.py` | Pre-final-edit (post-Phase 7) | **`34 passed, 2 warnings in 15.13s`** | Clean cold-start non-escalation, two-LOW non-SAR guard, overlap deduplication |
| `tests/test_phase8_security_and_rel.py` + `tests/test_phase9_observability_benchmark.py` + `tests/test_backend.py` + `tests/test_investigation_platform_e2e.py` | Post-Phase 8/9 & `_created_by` fix | **`26 passed, 2 warnings in 83.29s`** | Fail-closed config, RBAC & four-eyes approval, PG advisory lock, Groq 429 fallback, observability columns |
| `tests/test_phase11_property_invariants.py` + `tests/test_frontend_api_sync.py` | **Post-final-edit** (after `ml/features.py`, `index.html`, `frontend/api.js`) | **`11 passed in 36.39s`** | FIFO conservation & permutation, no future funding, Pass-1 time cap, cross-currency isolation, `as_of_time` cutoff, ownership symmetry, idempotency, failure isolation, 2-node cycles, stranger isolation, frontend bundle/HTML/API sync |

---

## 2. Held-Out ML Promotion Gate Results (`eval_v2_gates.py` — Post-Final-Edit)
Evaluated via `C:\Users\shito\.gemini\antigravity\brain\1fa88d4e-8656-43af-b34b-6dbc80cd7c73\scratch\eval_v2_gates.py` on **126 unseen out-of-time (`+14d`) TEST customers** (`118` benign + `8` suspicious) from [`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py):

| Metric | `isoforest-v1` (Legacy Baseline) | `isoforest-v2` (Promoted Production) |
|---|---|---|
| Confusion Matrix | `TP=8, FP=105, TN=13, FN=0` | **`TP=8, FP=2, TN=116, FN=0`** |
| Precision | `0.0708` (`7.08%`) | **`0.8000` (`80.00%`)** |
| Recall | `1.0000` (`100.00%`) | **`1.0000` (`100.00%`)** |
| False Positive Rate (FPR) | `0.8898` (`88.98%`) | **`0.0169` (`1.69%`)** |
| `MICRO_UPI_RETAIL` Flagged | `16 / 16` | **`0 / 16`** |
| `PAYMENT_GATEWAY_MERCHANT` Flagged | `10 / 10` | **`0 / 10`** |
| `SEASONAL_SME_RETAIL` Flagged | `15 / 16` | **`0 / 16`** |
| `IMPORT_EXPORT_TRADER` Flagged | `10 / 10` | **`0 / 10`** |
| `CORPORATE_PAYROLL_TREASURY` Flagged | `8 / 8` | `2 / 8` |
| `FX Invariance` (`50,000 INR` vs `JPY`) | Unconverted FX scale | **`0.4339` vs `0.4339` (`diff = 0.0`)** |

---

## 3. Incomplete / Stopped Runs & Database Hygiene Verification
Per the user wrap-up instruction ("skip any further pytest/demo runs, clean up any temporary CSV_REM200_* rows if interrupted, and finalize the remaining docs"):
1. **Stopped 210-Scenario Studio Batch (`scripts/run_remediated_200_validation.py`):** Cancelled after `100` `POST /studio/investigations` calls were observed in the live task log (`evaluation/validation_remediated_200_results.json` was not produced because the full run did not complete).
2. **Skipped Final Whole-Repo Checks:** A single full-tree `pytest -q` run and a live `/demo/evaluate` re-run after the last code edit (`ml/features.py`, `index.html`, `frontend/api.js`) were intentionally skipped per instruction. Individual component guarantees for those edits remain verified by `test_phase11_property_invariants.py` + `test_frontend_api_sync.py` (`11 passed`) and `eval_v2_gates.py`.
3. **Database Cleanup Verification:** Executed direct PostgreSQL verification (`cleanup_rem200_fast.py` & `customers` inspection):
   - Remaining `CSV_REM200_%` customers: **`0`**
   - Remaining `CSV_REM200_%` accounts: **`0`**
   - Preserved `non_demo_customers`: **`23`** (`CUST_1001`..`CUST_1004` + existing investigation/Phase 7 test fixtures)
   - Preserved `audit_ledger` historical block `#306` intact.

---

## 4. Deliverable Inventory
- [`docs/AML_REMEDIATION_MASTER_REPORT.md`](file:///d:/Hackathon/HB/docs/AML_REMEDIATION_MASTER_REPORT.md) — Complete 35-issue traceability matrix with final fixes and test statuses.
- [`docs/AML_SYNTHETIC_DATASET_CARD.md`](file:///d:/Hackathon/HB/docs/AML_SYNTHETIC_DATASET_CARD.md) — `cohort_v2` dataset specification (`640` customers, `37,540` isolated windows, leakage guarantees).
- [`docs/AML_MODEL_CARD_V2.md`](file:///d:/Hackathon/HB/docs/AML_MODEL_CARD_V2.md) — `isoforest-v2.0-segmented` architecture, `2026.4` schema, and post-edit held-out `v1` vs `v2` gate comparison.
- [`docs/AML_SECURITY_REMEDIATION_REPORT.md`](file:///d:/Hackathon/HB/docs/AML_SECURITY_REMEDIATION_REPORT.md) — Fail-closed config, RBAC + four-eyes approval, PG advisory ledger lock, `#306` forensics, PII redaction, and Groq `429` fallback.
- [`docs/AML_FINAL_VALIDATION_REPORT.md`](file:///d:/Hackathon/HB/docs/AML_FINAL_VALIDATION_REPORT.md) — Consolidated verified execution log and explicit scope disclosures.

## 5. Readiness Assessment
- **Ready for Examiner Code & Detection Review:** All 35 architectural, data-integrity, ML, graph/FIFO, policy, security, and frontend sync fixes are implemented and backed by the phase-by-phase regression suites (`33`, `7`, `31`, `37`, `34`, `26`, and `11` passed with `0` failures in each batch; some shared regression modules appear across multiple phase batches), plus the held-out `isoforest-v2` gate evaluation (`1.69%` FPR vs `88.98%` baseline on 126 unseen customers).
- **Recommended Final Action Before Live Sign-Off:** When time permits outside this wrapped-up test window, run `.\.venv\Scripts\python.exe -m pytest -q` and `.\.venv\Scripts\python.exe scripts\run_remediated_200_validation.py` once end-to-end to archive the full post-edit whole-suite pass log and `evaluation/validation_remediated_200_results.json`.
