# AML Sentinel — P0 Correctness & Data Integrity Remediation Report

**Report Date:** 2026-12-11  
**Repository:** `D:\Hackathon\HB`  
**Scope:** Strictly scoped remediation of `P0-01`, `P0-02`, `P0-03`, and `P0-04` prior to Customer Behavioural Intelligence (`P1`).

---

## Part 1 — Executive Summary

Four P0 correctness and point-in-time integrity issues identified by the independent audit were investigated, fixed with minimal targeted changes, and verified with dedicated regression tests:
1. **`P0-01` (Future Graph Leakage):** `build_investigation_context()` in [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py) previously applied `Transaction.timestamp <= reference_end` on the 3-hop ego-network query only when `window_end is not None`. It now anchors `reference_end` cleanly (`window_end or alert_ts or max(customer_txns)`) with UTC timezone normalization and **unconditionally** enforces `Transaction.timestamp <= reference_end` on all 3-hop queries.
2. **`P0-02` (V1/V2 Feature Attribution Mismatch):** `compute_feature_attributions()` in [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py) previously iterated over hardcoded 20-element v1 `FEATURE_NAMES`. It now accepts `feature_names` (`self.feature_names`), validates vector/median/MAD length equality, skips non-finite values, and handles mismatches safely without `IndexError` or v1/v2 index-name corruption.
3. **`P0-03` (Isolation Forest Maturity Gate Bypass):** `analyze_transactions()` in [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py) previously evaluated `is_mature_point = (idx >= 5) or bool(alert_window_txn_ids)`, allowing alert-window membership to bypass the 5-prior-transaction requirement. Maturity now strictly requires `idx >= 5` AND enforces cold-start gating (`PARTIAL`, capped `<= 0.30`) whenever fewer than 5 strictly prior valid transactions exist before the target/alert window.
4. **`P0-04` (Evaluation Schema Mismatch):** [`evaluation/evaluator.py`](file:///d:/Hackathon/HB/evaluation/evaluator.py) and [`scripts/multi_seed_evaluation.py`](file:///d:/Hackathon/HB/scripts/multi_seed_evaluation.py) previously defaulted to v1 `extract_transaction_features` (`2026.3`) and `evaluation/synthetic_generator.py`. Primary evaluation now uses `extract_transaction_features_v2`, schema `2026.4` (`21` features), `data_generator/cohort_v2.py`, and explicit `validate_evaluator_model_schema()` guards preventing v1/v2 silent cross-evaluation, while preserving legacy v1 utilities explicitly under `mode="v1_legacy"`.

---

## Part 2 — P0-01 Future Leakage Fix

- **Root Cause:** In [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py#L389-L545), `reference_end` ignored `alert_record.alert_timestamp` when `window_end is None`, and the 3-hop query guarded `Transaction.timestamp <= reference_end` behind `if window_end is not None:`. Consequently, calling `build_investigation_context(customer_id)` with `window_end=None` allowed third-party transactions occurring *after* `reference_end` to enter `network_transactions`.
- **Changed Code ([`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py#L389-L549)):**
  - Normalized `window_start`, `window_end`, and `reference_end` to UTC-aware `datetime`.
  - Resolved `reference_end = window_end or alert_ts or max((dt for dt, _ in valid_dt_pairs_all), default=now_utc)` so explicit `window_end` acts as historical cutoff, live alert runs (`alert_id`) anchor to `alert_record.alert_timestamp`, and unalerted customer runs anchor deterministically to the customer's latest valid transaction.
  - Added `Transaction.timestamp <= reference_end` unconditionally to `hop_filters`.
- **Regression Tests ([`tests/test_p0_correctness_remediation.py`](file:///d:/Hackathon/HB/tests/test_p0_correctness_remediation.py)):**
  - `test_p0_01_three_hop_cutoff_when_window_end_is_none_and_when_provided` (covers before, inclusive `== reference_end`, after exclusion, `window_end=None` exclusion, `window_end=t0` exclusion, and deterministic repeatability) -> **PASSED**.
  - `test_p0_01_alert_timestamp_anchors_live_downstream_hops_and_excludes_post_alert` (verifies live `alert_timestamp` anchors downstream multi-hop chains while still excluding post-alert transactions) -> **PASSED**.

---

## Part 3 — P0-02 Feature Attribution Fix

- **Root Cause:** `compute_feature_attributions()` in [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py#L99-L130) hardcoded `enumerate(FEATURE_NAMES)` (`20` v1 names) and neither received `self.feature_names` from `analyze_transactions()` nor checked vector length alignment. On a `v2` (`21`-feature) model without `peer_drivers`, index `4` (`velocity_ratio_24h_to_30d`) would be mislabeled as `rolling_amount_24h`, and index `20` (`burst_concentration_ratio`) would be dropped.
- **Changed Code ([`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py#L99-L169,L435-L473)):**
  - Added `feature_names` parameter to `compute_feature_attributions()`, validated exact length equality across `x_vec`, `ref_medians`, `ref_mads`, and `names` (returning `[]` safely on mismatch), and skipped non-finite values.
  - Updated `IsolationForestDetector.fit()` to align `self.schema_version` / `self.feature_names` with `X.shape[1]`.
  - Passed `feature_names=self.feature_names` at both fallback attribution call sites in `analyze_transactions()` and ensured fallback `ref_medians`/`ref_mads` match `len(self.feature_names)`.
- **Regression Test:** `test_p0_02_attribution_v1_v2_alignment_and_mismatch_safety` (tests v1 index 4, v2 indices 4 & 20, mismatch safety `[]`, non-empty peer drivers, empty peer drivers fallback with `det.peer_scorer = None`, and zero v1-only names in v2 output) -> **PASSED**.

---

## Part 4 — P0-03 Maturity Gate Fix

- **Root Cause:** In [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py), `is_mature_point = (idx >= 5) or bool(alert_window_txn_ids)` allowed any transaction inside `alert_window_txn_ids` to trigger mature outlier detection even with `< 5` prior transactions. Additionally, when `has_historical_baseline=None` and `len(X) == 5` (so all indices `0..4` had `< 5` prior transactions), `analyze_transactions()` proceeded to `COMPLETE` mature scoring.
- **Changed Code ([`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py#L338-L348,L455-L468)):**
  - Enforced `has_sufficient_prior_history` requiring `len(X) >= 5`, `has_historical_baseline is not False`, `not all(idx < 5 for idx in active_indices)`, and `(alert_window_txn_ids is None or has_historical_baseline is not None or min(active_indices) >= 5)`.
  - Replaced `is_mature_point = (idx >= 5) or bool(alert_window_txn_ids)` with strict `is_mature_point = idx >= 5` on both segmented v2 and unsegmented paths.
- **Regression Test:** `test_p0_03_maturity_gate_cannot_be_bypassed_by_alert_window_txn_ids` (tests `< 5` prior txns with `alert_window_txn_ids`, `2` prior + `4` alert-window txns, `4` prior + `1` target, `has_historical_baseline=None`, `10` prior mature txns, and `has_historical_baseline=False` cold-start) -> **PASSED**.

---

## Part 5 — P0-04 Evaluation Schema Fix

- **Root Cause:** `evaluation/evaluator.py` imported v1 `extract_transaction_features` (`2026.3`), had no schema-alignment validation against `IsolationForestDetector`, and `scripts/multi_seed_evaluation.py` evaluated `evaluation/synthetic_generator.py` instead of `data_generator/cohort_v2.py` (`2026.4`).
- **Changed Code:**
  - [`evaluation/evaluator.py`](file:///d:/Hackathon/HB/evaluation/evaluator.py): Added `validate_evaluator_model_schema()`, updated `perform_leakage_check()` to default to `FEATURE_SCHEMA_VERSION_V2` (`extract_transaction_features_v2`, 21 features) while retaining explicit `schema_version=FEATURE_SCHEMA_VERSION` for legacy v1 checks, added `BenchmarkHarness(..., expected_schema_version=FEATURE_SCHEMA_VERSION_V2)` validation, and added `run_cohort_v2_benchmark()` enforcing customer-disjoint splits, chronological order, and `isoforest-v2` inference.
  - [`scripts/multi_seed_evaluation.py`](file:///d:/Hackathon/HB/scripts/multi_seed_evaluation.py): Defaulted `run_multi_seed(..., mode="v2")` to `run_cohort_v2_benchmark` (`data_generator.cohort_v2`, schema `2026.4`), while preserving `run_multi_seed_v1_legacy()` under `mode="v1_legacy"`.
- **Regression Test:** `test_p0_04_evaluator_v2_schema_validation_and_multi_seed` -> **PASSED**.

---

## Part 6 — Test Results

### A. Focused & Related Test Run
- **Command:** `.\.venv\Scripts\python.exe -m pytest tests\test_p0_correctness_remediation.py tests\test_phase2_data_pipeline.py tests\test_phase4_graph_fifo.py tests\test_phase5_6_ml_v2.py tests\test_phase11_property_invariants.py tests\test_deep_architecture.py -v`
- **Result:** **`36 passed in 119.47s (0:01:59)`** (`0` failed, `0` skipped).

### B. Full Test Suite Run
- **Command:** `.\.venv\Scripts\python.exe -m pytest -v`
- **Result:** **`257 passed, 3 failed, 2 warnings in 367.02s (0:06:07)`**
- **3 Observed Failures (None Hidden):**
  1. `tests/test_audit_verification.py::test_isolation_forest_duplicate_transactions` — Pre-P0 test passes 5 unique transactions (`T1..T5`, max 4 prior txns) with `has_historical_baseline=None` and asserts `DetectorStatus.COMPLETE`. Under the corrected `P0-03` maturity gate (`idx >= 5` strictly prior transactions required), 5 total transactions yields `DetectorStatus.PARTIAL` (expected under P0-03; test left unmodified per non-weakening rule).
  2. `tests/test_audit_verification.py::test_policy_engine_multiple_rules_override` — Pre-existing Phase 7 policy mismatch (`AUD-AGG-002`): two `MEDIUM` rules (`0.45`) no longer auto-trigger `SAR_DRAFT_ELIGIBLE` (requires `HIGH`/`CRITICAL`). Unrelated to P0.
  3. `tests/test_false_positive_adversarial.py::test_phase7_studio_4_legit_many_cp_coldstart_vs_suspicious_established_surge` — Pre-existing `KeyError: 'findings'` on `inv_surge["evidence_pack"]["findings"]`. Unrelated to P0.

### C. Static Checks
- Checked `.venv\Scripts\*` for `ruff`, `mypy`, `flake8`, `black`, `pyright`: **none installed/configured** in the repository environment.

---

## Part 7 — Git Diff Summary

Verified via `git diff --stat`:
- [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py) (`+21/-...` lines; 21 net diff lines): `P0-01` UTC normalization, `alert_timestamp` anchoring, and unconditional `Transaction.timestamp <= reference_end` on 3-hop queries.
- [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py) (`56` diff lines): `P0-02` `feature_names` alignment & length-mismatch safety + `P0-03` removal of `alert_window_txn_ids` maturity bypass.
- [`evaluation/evaluator.py`](file:///d:/Hackathon/HB/evaluation/evaluator.py) (`130` diff lines): `P0-04` `validate_evaluator_model_schema`, v2 default `perform_leakage_check`, and `run_cohort_v2_benchmark`.
- [`scripts/multi_seed_evaluation.py`](file:///d:/Hackathon/HB/scripts/multi_seed_evaluation.py) (`41` diff lines): `P0-04` `mode="v2"` cohort_v2 multi-seed runner + preserved `run_multi_seed_v1_legacy`.
- [`tests/test_p0_correctness_remediation.py`](file:///d:/Hackathon/HB/tests/test_p0_correctness_remediation.py) (new): 5 regression test functions covering all P0-01..P0-04 requirements.
- [`docs/P0_CORRECTNESS_REMEDIATION_REPORT.md`](file:///d:/Hackathon/HB/docs/P0_CORRECTNESS_REMEDIATION_REPORT.md) (new): This report.

---

## Part 8 — Behaviour Preservation

Confirmed via `git diff --stat`:
- `rules.yaml` and `data/aml_rules.yaml`: **untouched** (`0` diff lines).
- `ml/artifacts/isoforest_v1.pkl`, `ml/artifacts/isoforest_v2.pkl`, `ml/artifacts/isoforest_v2_meta.json`: **untouched** (no model retraining).
- `ml/peer_scorer.py`: **untouched** (`0` diff lines).
- `detection/aggregator.py`, `detection/policy.py`, `graph/graph_detector.py`, `audit/ledger.py`: **untouched** (`0` diff lines).
- No Customer Behavioural Profiling (`P1`) implemented.

---

## Part 9 — Remaining Risks

1. **Legacy test alignment:** `tests/test_audit_verification.py::test_isolation_forest_duplicate_transactions` still expects `DetectorStatus.COMPLETE` on 5 total transactions (`< 5` prior transactions). Authorizing a 6+ transaction input in that legacy test (or updating its assertion to `PARTIAL`) should be considered separately.
2. **Pre-existing non-P0 failures:** The 2 pre-existing test failures in `tests/test_audit_verification.py::test_policy_engine_multiple_rules_override` and `tests/test_false_positive_adversarial.py::test_phase7_studio_4_legit_many_cp_coldstart_vs_suspicious_established_surge` remain open outside P0 scope.
3. **`benchmark.py` / `data_generator` batch runner:** Legacy `BenchmarkHarness.run_benchmark()` still accepts raw transaction lists lacking `currency`/`channel` when called by `test_deep_architecture.py`; `run_cohort_v2_benchmark()` is the authoritative `2026.4` v2 evaluator.

---

## Part 10 — Final Verification Matrix

| ID | Issue | Fixed? | Regression Test | Test Result |
|---|---|---|---|---|
| `P0-01` | Future graph leakage | **Yes** | `test_p0_01_three_hop_cutoff_when_window_end_is_none_and_when_provided`, `test_p0_01_alert_timestamp_anchors_live_downstream_hops_and_excludes_post_alert` | **PASSED** (`36/36` focused batch; `257/260` full suite) |
| `P0-02` | V1/V2 attribution mismatch | **Yes** | `test_p0_02_attribution_v1_v2_alignment_and_mismatch_safety` | **PASSED** |
| `P0-03` | Maturity bypass | **Yes** | `test_p0_03_maturity_gate_cannot_be_bypassed_by_alert_window_txn_ids` | **PASSED** |
| `P0-04` | Evaluation schema mismatch | **Yes** | `test_p0_04_evaluator_v2_schema_validation_and_multi_seed` | **PASSED** |
