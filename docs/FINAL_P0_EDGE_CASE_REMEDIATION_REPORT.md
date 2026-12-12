# AML Sentinel — Final P0 Edge-Case Remediation Report

**Report Date:** 2026-12-11  
**Repository:** `D:\Hackathon\HB`  
**Scope:** Strictly targeted fixes for:
1. **Fix 1:** Strictly prior transaction maturity under tied timestamps (`ml/features.py`, `ml/anomaly_detector.py`).
2. **Fix 2:** Consistent canonical `evidence_pack` contract across SAR and non-SAR investigation paths (`rag_pipeline/pipeline_service.py`, `backend/app.py`).

---

## 1. Root Causes

### Fix 1 — Tied-Timestamp Maturity Bypass (`ml/features.py`, `ml/anomaly_detector.py`)
- `IsolationForestDetector.analyze_transactions()` previously checked `is_mature_point = idx >= 5` and `all(idx < 5 for idx in active_indices)`, where `idx` was the array position in chronologically sorted `sorted_txns`.
- Meanwhile, feature extraction (`compute_transaction_feature_dict()` in [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py#L149)) strictly requires `t_dt < effective_upper` (`min(target_ts, as_of_dt)`).
- When multiple valid transactions shared an identical timestamp, `idx >= 5` could evaluate `True` even though fewer than five **strictly earlier** transactions (`t_dt < target_ts`) existed.

### Fix 2 — Asymmetric `evidence_pack` Contract (`rag_pipeline/pipeline_service.py`, `backend/app.py`)
- On non-SAR paths (`MANUAL_REVIEW_REQUIRED`, `ANALYST_REVIEW_REQUIRED`, `NO_SAR_REQUIRED`, `INSUFFICIENT_DATA`), [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py#L926-L945) constructed `evidence_pack` with `"findings"`, omitting `"suspicion_indicators"` and `"rule_summary"`.
- On `SAR_DRAFT_ELIGIBLE` paths, `backend/app.py` delegated to `SarRagService._build_evidence_pack()` in [`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py#L878-L995), which returned `"suspicion_indicators"` and `"rule_summary"` without `"findings"`. Consumers such as `tests/test_false_positive_adversarial.py::test_phase7_studio_4_legit_many_cp_coldstart_vs_suspicious_established_surge` failed with `KeyError: 'findings'` on SAR-eligible investigations.
- Additionally, `SarRagService._build_evidence_pack()` raised `AttributeError` when `analysis_run=None` or `data_completeness=None` because `data_completeness.get("limitations")` lacked a `None` guard.

---

## 2. Exact Implementation Changes

### Fix 1 Changes
- **[`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py#L360-L386):** In `build_validated_feature_matrix()`, after deduplication (`seen_ids`), settled/non-reversal filtering, timestamp validation, `dt <= as_of_dt` filtering, and deterministic sorting by `(dt, txn_id)`, computed exact strictly-earlier counts:
  ```python
  strictly_prior_counts: list[int] = []
  distinct_ts_prefix = 0
  for idx, (dt_i, _) in enumerate(valid_items):
      if idx == 0 or dt_i > valid_items[idx - 1][0]:
          distinct_ts_prefix = idx
      strictly_prior_counts.append(distinct_ts_prefix)
  ```
  and exposed `"strictly_prior_counts"` in `meta` (`val_meta`).
- **[`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py#L338-L355,L470-L481):**
  - Read `strictly_prior_counts` from `val_meta` (matching `len(X)`).
  - Enforced `has_sufficient_prior_history` using `strictly_prior_counts[idx] >= 5` (including `min(strictly_prior_counts[idx] for idx in active_indices) >= 5` when `alert_window_txn_ids` is passed with `has_historical_baseline=None`).
  - Replaced `is_mature_point = idx >= 5` with `is_mature_point = strictly_prior_counts[idx] >= 5` on **both** segmented (`v2`) and unsegmented (`v1`) Isolation Forest paths.

### Fix 2 Changes
- **[`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py#L891-L935):**
  - Guarded `flow_matching = (effective_run.get("flow_matching") or {})` and `data_completeness = (effective_run.get("data_completeness") or {})` against `None`.
  - Added canonical `"findings"` to `_build_evidence_pack()` using `effective_run["findings"]` when present, or mapped from `evidence_blocks` (`[]` when empty—never fabricated), while preserving `"suspicion_indicators"` and `"rule_summary"`.
- **[`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py#L921-L960):**
  - Updated the non-SAR `evidence_pack` builder to expose canonical `"findings"` alongside backward-compatible `"suspicion_indicators"` and `"rule_summary"` derived from `analysis_run.findings` (`[]` when empty), without altering SAR eligibility, policy thresholds, weights, or risk scores.

---

## 3. Tests Added and Results

Created [`tests/test_final_p0_edge_cases.py`](file:///d:/Hackathon/HB/tests/test_final_p0_edge_cases.py) (`5` test functions):
1. `test_fix1_six_distinct_vs_six_tied_timestamps` — 6 distinct timestamps -> `COMPLETE`; 6 tied timestamps -> `PARTIAL` (`<= 0.30`, `findings == []`).
2. `test_fix1_five_tied_followed_by_later_and_exact_five_prior` — 5 tied at `t0` + 1 at `t1 > t0` yields `strictly_prior_counts == [0, 0, 0, 0, 0, 5]`; targeting `t1` is `COMPLETE`, targeting a tied row at `t0` is `PARTIAL`.
3. `test_fix1_duplicates_mixed_ordering_and_unsegmented_path` — duplicates cannot inflate count, shuffled tied groups produce identical counts, and unsegmented `IsolationForestDetector(use_managed_artifact=False)` enforces `strictly_prior_counts >= 5`.
4. `test_fix2_evidence_pack_direct_empty_and_multiple_indicators` — direct `SarRagService._build_evidence_pack()` handles empty (`findings == []`, no crash when `analysis_run=None`) and multi-indicator JSON-serializable packs.
5. `test_fix2_sar_and_non_sar_api_investigations_expose_canonical_findings` — live FastAPI `/demo/scenarios/{id}/run` across `POS_01_STRUCTURING` (SAR-eligible), `NEG_15_NORMAL_SALARY` (non-SAR with residual finding), and `NEG_21_STATIC_CYCLE_BAD_CHRONO` (zero-findings non-SAR) all expose consistent `findings`, `suspicion_indicators`, and `rule_summary`.

- **Targeted Run (`.\.venv\Scripts\python.exe -m pytest tests\test_final_p0_edge_cases.py -v`):** **`5 passed, 2 warnings in 70.37s (0:01:10)`**.

---

## 4. Full Pytest Suite Results

- **Command:** `.\.venv\Scripts\python.exe -m pytest -v`
- **Result:** **`263 passed, 2 failed, 2 warnings in 365.31s (0:06:05)`**
- Note: Previously failing `tests/test_false_positive_adversarial.py::test_phase7_studio_4_legit_many_cp_coldstart_vs_suspicious_established_surge` now **PASSED** due to Fix 2.
- **2 Remaining Failures (Pre-Existing Outdated Assertions, Left Unmodified per Scope Rules):**
  1. `tests/test_audit_verification.py::test_isolation_forest_duplicate_transactions` — passes 5 unique transactions (`T1..T5`, max 4 strictly prior) with `has_historical_baseline=None` and asserts `DetectorStatus.COMPLETE`, which conflicts with the 5-strictly-prior-transaction maturity requirement (`DetectorStatus.PARTIAL`).
  2. `tests/test_audit_verification.py::test_policy_engine_multiple_rules_override` — asserts two `Severity.MEDIUM` rules (`0.45`) trigger `SAR_DRAFT_ELIGIBLE`, whereas Phase 7 `AUD-AGG-002` in `detection/policy.py` requires `HIGH`/`CRITICAL` rules or `composite_score >= 0.50`.

---

## 5. Behaviour Preservation & Remaining Limitations

- **Preserved (`git diff --stat` verified):** `rules.yaml`, `data/aml_rules.yaml`, `ml/artifacts/*`, `ml/peer_scorer.py`, `detection/aggregator.py`, `detection/policy.py`, `graph/graph_detector.py`, and `audit/ledger.py` had `0` diff lines. No P1 Customer Behavioural Profiling was implemented.
- **Remaining Limitations:** Legacy `POST /cases` non-SAR fallback (`backend/app.py` L1471) still returns minimal `{"findings": [...]}` rather than full `suspicion_indicators` / `rule_summary`, and the two outdated assertions in `tests/test_audit_verification.py` remain open until authorized for update.
