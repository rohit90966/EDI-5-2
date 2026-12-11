# AML False-Positive Root-Cause & Remediation Report (`docs/AML_FALSE_POSITIVE_ROOT_CAUSE_REPORT.md`)

**Baseline Validation Run:** `B3D109` (`2026-12-10T18:38:25Z`)  
**Phase 6 Validation Run:** `9A07D7` (`2026-12-11T07:07:19Z`, preserved at [`evaluation/custom_studio_validation_results_9A07D7.json`](../evaluation/custom_studio_validation_results_9A07D7.json))  
**Phase 7 Validation Run:** `A9E1A0` (`2026-12-11T07:44:00Z`, full detector telemetry)  
**Machine-Readable Results:** [`evaluation/custom_studio_validation_results.json`](../evaluation/custom_studio_validation_results.json)

---

## 1. Executive Benchmark Comparison (`B3D109` vs `9A07D7` vs `A9E1A0`)

| Metric | Baseline (`B3D109`) | Phase 6 (`9A07D7`) | Phase 7 (`A9E1A0`) |
| :--- | :---: | :---: | :---: |
| **True Positives (TP)** | `46` | `46` | **`46`** *(all 46 positives preserved)* |
| **False Negatives (FN)** | `0` | `0` | **`0`** |
| **True Negatives (TN)** | `23` | `26` | **`27`** |
| **False Positives (FP)** | `4` | `1` | **`0`** |
| **`INSUFFICIENT_DATA`** | `1` (`NEG_21_REFUNDS`) | `1` (`NEG_21_REFUNDS`) | `1` (`NEG_21_REFUNDS`) |
| **`DETECTOR_ERROR`** | `0` | `0` | **`0`** |
| **Precision** | `92.00%` | `97.87%` | **`100.00%`** |
| **Recall** | `100.00%` | `100.00%` | **`100.00%`** |
| **F1 Score** | `95.83%` | `98.92%` | **`100.00%`** |
| **Specificity** | `85.19%` | `96.30%` | **`100.00%`** |
| **False Positive Rate (FPR)** | `14.81%` | `3.70%` | **`0.00%`** |
| **Accuracy** | `94.52%` | `98.63%` | **`100.00%`** |
| **Edge-Case Checks** | `11 / 11` | `11 / 11` | **`11 / 11`** |

---

## 2. Root-Cause Analysis & Before/After Detector Contributions

### FP-1: `NEG_02_PAYROLL` (Corporate Payroll Distribution — 8 Employees, ₹60,000 each)
- **Root Causes:**
  1. `backend/enrichment.py` counted 100% of counterparties in the initial window as `new_counterparties` when `observed_months_count == 0`, and `AML-010` (`rules.yaml`) lacked a `has_historical_baseline` gate.
  2. `ml/features.py` (`extract_transaction_features`, L83–88) fabricated a synthetic fallback `median_amount = 5000.0` / `mad = 2000.0` when `prior_amounts` was empty, producing `amount_to_median_ratio = 12.0` and `amount_mad_zscore = 18.5485` on txn `0`, which `ml/anomaly_detector.py` propagated as a `CRITICAL` `0.794` score.
  3. `detection/snapshot.py` (`create_analysis_snapshot`, L74–93) stripped `purpose` and `purpose_code` from canonical snapshot transactions, and `graph/graph_builder.py` only checked `purpose_code` (ignoring `purpose`), causing `graph/graph_detector.py::FAN_OUT` (`has_vendor_purpose`) to evaluate `False`.
- **Before (`B3D109`):** Composite **`0.846` (`CRITICAL`, `SAR_DRAFT_ELIGIBLE`)** — Rules `0.81` (`AML-010`), IF `0.794` (`BEHAVIORAL_OUTLIER`), Graph `0.91` (`FAN_OUT`).
- **After (`9A07D7`):** **`TN` (`LOW`, `0` suspicious findings)** — Rules `0.0`, IF cold-start population calibration (`PARTIAL`, no outlier), Graph `0.0`.

### FP-2: `NEG_04_MARKETPLACE_OUT` (Marketplace Settling 8 Sellers, ₹45,000 each)
- **Root Causes:**
  1. `rag_pipeline/rule_engine.py` (`near_50k_count`) and `graph/graph_detector.py` (`CASH_50K_BAND`) evaluated the `[₹35,000, ₹50,000)` cash-structuring band across **non-cash electronic** (`NEFT`/`ONLINE`) settlements.
  2. Cold-start `AML-010` and `ml/features.py` fallback median triggered simultaneously.
  3. `detection/snapshot.py` stripped `purpose` (`"Merchant Settlement"`), preventing `FAN_OUT` from recognizing legitimate low-pass-through commercial settlement.
- **Before (`B3D109`):** Composite **`0.8342` (`CRITICAL`, `SAR_DRAFT_ELIGIBLE`)** — Rules `0.84` (`AML-010`, `AML-008`), IF `0.801`, Graph `0.925` (`FAN_OUT`, `STRUCTURING`).
- **After (`9A07D7`):** **`TN` (`LOW`, `0` suspicious findings)**.

### FP-3: `NEG_05_PG_SETTLEMENT` (Payment Gateway Batch Settlements — 4 Credits of ₹80,000)
- **Root Causes:**
  1. `graph/graph_detector.py` (`is_commercial_profile`) did not include `"payment gateway"` / `"gateway"` / `"clearing"` / `"aggregator"`.
  2. `FAN_IN` triggered on `avg_in_ticket >= 15000.0` even when `node_pt_ratio == 0.0` (zero rapid outflow/funneling) and inflows carried consistent `PG_SETTLEMENT` purpose.
- **Before (`B3D109`):** Composite **`0.411` (`MEDIUM`, `ANALYST_REVIEW_REQUIRED`)** — Rules `0.0`, IF `0.30` (`PARTIAL`), Graph `0.84` (`FAN_IN`).
- **After (`9A07D7`):** **`TN` (`LOW`, `0` suspicious findings)**.

### FP-4: `NEG_15_SEASONAL_BIZ` (Seasonal Retail Business Surge — 22 Electronic Receipts of ₹35,000)
- **Root Causes:**
  1. Electronic receipts of ₹35,000 triggered both `AML-008` and Graph `STRUCTURING` (`CASH_50K_BAND`).
  2. `FAN_IN` lacked context-aware commercial retail collection handling when `node_pt_ratio == 0.0` and no high-risk origin was present.
  3. `AML-010` and `ml/features.py` cold-start fallback inflated Rules (`0.72`) and IF (`0.8004`).
- **Before (`B3D109`):** Composite **`0.8201` (`CRITICAL`, `SAR_DRAFT_ELIGIBLE`)** — `AML-010`, `AML-008`, `BEHAVIORAL_OUTLIER`, `FAN_IN`, `STRUCTURING`.
- **After (`9A07D7`):** Reduced to `0.4736` (`MEDIUM`, `ANALYST_REVIEW_REQUIRED`) — `AML-008`, `FAN_IN`, and `STRUCTURING` eliminated.
- **After Phase 7 (`A9E1A0`):** **`TN` (`0.075 LOW`, `0` suspicious findings)** — strict pre-window baseline adequacy (`prior_txn_count >= 5` and `prior_history_span_days >= 21` or `observed_prior_months >= 2`) correctly identified `4` prior txns over `1` day as insufficient baseline (`has_historical_baseline=False`), suppressing `AML-010` and running Isolation Forest in `PARTIAL` cold-start mode. See [`AML_NEG15_DEEP_INVESTIGATION.md`](./AML_NEG15_DEEP_INVESTIGATION.md).

---

## 3. Source Files Modified & Created

| File | Function / Section | Change Summary |
| :--- | :--- | :--- |
| [`detection/purpose_normalizer.py`](../detection/purpose_normalizer.py) | `normalize_purpose`, `is_cash_transaction`, `is_purpose_verified` | **Created** centralized purpose normalization (`PAYROLL`, `SALARY`, `MERCHANT_SETTLEMENT`, `PG_SETTLEMENT`, `VENDOR_INVOICE`, `RETAIL_SALE`, `TAX`) and strict cash-vs-electronic channel check. |
| [`backend/enrichment.py`](../backend/enrichment.py) | `build_investigation_context` | Added `has_historical_baseline = (observed_months_count >= 1)` to enrichment output. |
| [`detection/snapshot.py`](../detection/snapshot.py) | `create_analysis_snapshot` | Preserved `purpose` and normalized `purpose_code` on canonical snapshot transactions. |
| [`rag_pipeline/rule_engine.py`](../rag_pipeline/rule_engine.py) | `_build_context` | Restricted `near_50k_count` to `is_cash_transaction(t)` and exposed `has_historical_baseline`. |
| [`detection/rules_adapter.py`](../detection/rules_adapter.py) | `_match_evidence_transactions` | Restricted `AML-008` evidence attribution to `is_cash_transaction(t)`. |
| [`rules.yaml`](../rules.yaml) & [`data/aml_rules.yaml`](../data/aml_rules.yaml) | `AML-010` | Required `derived.has_historical_baseline == true` before firing New Counterparty Surge. |
| [`ml/features.py`](../ml/features.py) | `extract_transaction_features` | Removed synthetic `5000.0` fallback median on cold-start (`prior_amounts == []`); populated `unique_counterparties_30d` using `counterparty` or account IDs. |
| [`ml/anomaly_detector.py`](../ml/anomaly_detector.py) | `analyze_transactions` | Added conservative population-baseline calibration (`status=PARTIAL`) when `has_historical_baseline is False`, preserving extreme outlier detection (`raw < -0.18`). |
| [`detection/service.py`](../detection/service.py) | `run_analysis` | Passed `has_historical_baseline` from enrichment into `IsolationForestDetector`. |
| [`graph/graph_builder.py`](../graph/graph_builder.py) | `build_transaction_graph` / edge builder | Propagated `purpose`, normalized `purpose_code`, and `metadata_json` onto NetworkX edges. |
| [`graph/graph_detector.py`](../graph/graph_detector.py) | `analyze` (`FAN_IN`, `FAN_OUT`, `CASH_50K_BAND`) | Restricted `CASH_50K_BAND` to `is_cash_transaction`; added multi-signal commercial context (`is_commercial_profile`, `purpose_code`, `node_pt_ratio < 0.30`, origin/destination risk) without blanket exemptions. |
| [`tests/test_false_positive_adversarial.py`](../tests/test_false_positive_adversarial.py) | 19 paired adversarial tests | **Created** Phase 6 paired tests (payroll 5/10/50/100, marketplace 10/50/100, PG normal vs funnel, seasonal retail vs cash, cold-start normal vs suspicious, cash vs electronic channels, unverified purpose label). |

---

## 4. Remaining False Positives & Known Limitations

1. **Remaining FP (`NEG_15_SEASONAL_BIZ` -> `0.4736 MEDIUM`):**
   - `NEG_15_SEASONAL_BIZ` has 22 transactions spanning `10` days within a single calendar month (`observed_months_count = 1`). Because `backend/enrichment.py` uses a 7-day alert window (`alert_start = reference_end - 7d`), days `8–10` created `observed_months_count = 1` (`has_historical_baseline = True`), causing `AML-010` to treat days `1–7` counterparties as a sudden shift relative to days `8–10`.
   - **Recommended Future Enhancement:** Define `has_historical_baseline` as `observed_months_count >= 2` (or `>= 30` days of prior history before `alert_start`) rather than `>= 1` partial calendar month.
2. **Autoencoder:** Not implemented in `ml/`; only Isolation Forest (`isoforest-v1.3-artifact`) is active.
3. **Synthetic Benchmark Scope:** All 85 scenarios are synthetic Custom Studio scenarios; production deployment requires institution-specific threshold calibration.
