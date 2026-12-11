# AML Custom Scenario Validation Report (`docs/AML_CUSTOM_SCENARIO_VALIDATION_REPORT.md`)

**Execution Run Tag:** `A9E1A0` (Phase 7 Complete Telemetry & Pre-Window Baseline Adequacy; prior runs `B3D109`, `9A07D7`)  
**Executed At (UTC):** `2026-12-11T07:44:00Z`  
**Machine-Readable Results:** [`evaluation/custom_studio_validation_results.json`](../evaluation/custom_studio_validation_results.json)  
**Deep Investigation:** [`docs/AML_NEG15_DEEP_INVESTIGATION.md`](./AML_NEG15_DEEP_INVESTIGATION.md)  
**Root-Cause & Remediation Report:** [`docs/AML_FALSE_POSITIVE_ROOT_CAUSE_REPORT.md`](./AML_FALSE_POSITIVE_ROOT_CAUSE_REPORT.md)  
**Validation Runner:** [`scripts/run_custom_studio_validation.py`](../scripts/run_custom_studio_validation.py)  
**Rule Config Version:** `rules.yaml` v4 (`jurisdiction-risk-v2026.10`)  
**Isolation Forest Model:** `isoforest-v1.3-artifact` (`20` features, schema `2026.3`)  
**Graph Engine:** `graph-v2.1` (NetworkX `MultiDiGraph` + FIFO Capacity-Bounded Flow Matching)

---

## 1. Existing Custom Studio Workflow Audited

All scenarios were executed end-to-end through the **existing** Custom Scenario Studio APIs in [`backend/app.py`](../backend/app.py) and [`backend/scenario_studio.py`](../backend/scenario_studio.py) backed by PostgreSQL:

1. **Authenticate:** `POST /login` (JWT bearer token for `analyst`).
2. **Create Customer & KYC:** `POST /studio/customers` (`StudioCustomerCreateRequest` -> `customers` + `kyc_records` tables, `is_custom_scenario=True`, `is_demo=False`).
3. **Create Accounts:** `POST /studio/accounts` (`StudioAccountCreateRequest` -> `accounts` + automatic `PRIMARY_HOLDER` `account_ownerships` row).
4. **Link Co-Owners / Beneficial Owners:** `POST /studio/account-ownerships` (`StudioOwnershipCreateRequest` for `JOINT_HOLDER` / `BENEFICIAL_OWNER` / `AUTHORIZED_SIGNATORY`).
5. **Create Transactions:** `POST /studio/transactions` and `POST /studio/transactions/bulk` (validating positive monetary `Decimal`, ISO currency, ISO-8601 timestamp, status `SETTLED | PENDING | FAILED | REVERSED`, and unique `reference_id`).
6. **Save Scenario:** `POST /studio/scenarios` (`time_window_label` in `1h | 24h | 7d | 30d | CUSTOM | ALL`).
7. **Execute Investigation:** `POST /studio/investigations` -> `_execute_database_first_investigation()` -> `build_investigation_context()` -> `MultiDetectorService.run_analysis()` (Rules Engine `35%`, Isolation Forest `25%`, Graph + FIFO `40%`, `HybridRiskAggregator`, `AmlPolicyEngine`).
8. **Inspect Results:** `evidence_pack.findings`, `evidence_pack.inferred_fund_flows`, `evidence_pack.multi_detector_summary`, and `GET /investigations/{case_id}`.

---

## 2–6. Scenario & Execution Summary

| Metric | Count |
| :--- | :---: |
| **Total Scenarios Executed** | **85** |
| Positive Scenarios | 46 |
| Negative Scenarios | 28 |
| Edge-Case Scenarios | 11 |
| Execution Errors (`DETECTOR_ERROR`) | **0** |
| Edge Cases Passed | **11 / 11 (100%)** |
| Average End-to-End Execution Duration | `9,396.21 ms` (includes live RAG embedding + Groq SAR generation on `SAR_DRAFT_ELIGIBLE` cases) |

---

## 7. Overall Confusion Matrix (74 Positive + Negative Scenarios)

*Note: `NEG_21_REFUNDS` evaluated to `INSUFFICIENT_DATA` (`0` non-refund settled transactions) and is reported separately from TP/FP/TN/FN.*

| Actual \ Predicted | Predicted Suspicious (`SAR_DRAFT_ELIGIBLE` / `MEDIUM+`) | Predicted Benign (`LOW` / `NO_SAR_REQUIRED`) | `INSUFFICIENT_DATA` |
| :--- | :---: | :---: | :---: |
| **Positive (46)** | **TP = 46** | **FN = 0** | 0 |
| **Negative (28)** | **FP = 0** | **TN = 27** | 1 (`NEG_21_REFUNDS`) |

### Performance Metrics
- **Precision:** `100.00%` (`1.0000`)
- **Recall (Sensitivity):** `100.00%` (`1.0000`)
- **F1 Score:** `100.00%` (`1.0000`)
- **Specificity:** `100.00%` (`1.0000`)
- **False Positive Rate (FPR):** `0.00%` (`0.0000`)
- **Accuracy:** `100.00%` (`1.0000`)
- **Evidence Attribution Accuracy:** `100.00%` (`1.0000`)
- **FIFO Conservation Rate:** `100.00%` (`1.0000`)
- **Detector Failure Rate:** `0.00%` (`0.0000`)

*Caveat: These metrics are measured on synthetic scenarios generated via the Custom Studio and must not be represented as live production-bank performance.*

---

## 8. Per-Detector Results & Missing Implementations

| Detector | Weight | Positive Firing Rate | Negative Firing Rate | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Rules Engine (`rules-yaml-v2`, `rules.yaml` v4)** | `35%` | `39 / 46` (`84.78%`) | `3 / 28` (`10.71%`) | Evaluates INR-normalized single-txn, behavioural, cash, TBML, sanctions, and geographic rules. |
| **Isolation Forest (`isoforest-v1.3-artifact`)** | `25%` | `15 / 46` (`32.61%`) | `6 / 28` (`21.43%`) | Executed on all 74 scenarios; `BEHAVIORAL_OUTLIER` emitted on high anomaly scores. |
| **Graph Detector (`graph-v2.1` + FIFO)** | `40%` | `25 / 46` (`54.35%`) | `4 / 28` (`14.29%`) | Executed on all scenarios; returns `INSUFFICIENT_DATA` when `< 2` transactions exist (never zero-risk). |
| **Autoencoder** | `N/A` | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | **Missing Implementation:** No autoencoder exists in `ml/`; only Isolation Forest is implemented. |

---

## 9. Per-Typology / Category Breakdown

| Category | Total | TP | FP | TN | FN | Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `GRAPH` (Fan-in, Fan-out, Circular, Multi-hop, Scatter-gather, Funnel, Mule, Shared Ownership, Multi-Account, Rapid Pass-Through) | 11 | 11 | 0 | 0 | 0 | `100.0%` |
| `BEHAVIOURAL` (Amount surge, Freq surge, New CP, Dormant, Income mismatch, Turnover/Balance, Timing, Repeated Large, Inflow/Outflow, Baseline Deviation) | 10 | 10 | 0 | 0 | 0 | `100.0%` |
| `CASH_STRUCTURING` (Sub-10L, Sub-50K, Connected Cash, Multi-Depositor Cash, Cash-to-Wire, Repeated Withdrawals) | 6 | 6 | 0 | 0 | 0 | `100.0%` |
| `INTERNATIONAL` (FATF Call for Action, Repeated Intl, Confirmed Sanctions, Offshore Corridor, Multi-Country Chain, Grey List Corroborated, Multi-Currency FX) | 7 | 7 | 0 | 0 | 0 | `100.0%` |
| `TRADE` (TBML Mismatch, Repeated Invoice Refs, Overpaid Partial, Multi-CP TBML, Missing KYC + Risk) | 5 | 5 | 0 | 0 | 0 | `100.0%` |
| `COMBINED` (Fan-in+Fan-out, Circular+Pass-through, Structuring+Connected, Dormant+New CP, CB+Behaviour, Multi-Graph, Weak Signals) | 7 | 7 | 0 | 0 | 0 | `100.0%` |
| `LEGITIMATE` (28 Negative Scenarios) | 28 | 0 | 0 | 27 | 0 | *(Spec: `100.00%`)* |

---

## 10. All False Positives (`0`)

- **0 False Positives** in run `A9E1A0` (`NEG_15_SEASONAL_BIZ` resolved via strict pre-investigation baseline adequacy).

---

## 11. All False Negatives (`0`)

- **0 False Negatives** across all 46 positive scenarios.

---

## 12–14. Edge Cases, Evidence Validation & FIFO Conservation

- **Edge Cases (`11 / 11` Passed):**
  - Unauthenticated `POST /studio/customers` -> `401`
  - Zero (`0.0`) and negative (`-500.0`) transaction amounts -> `422`
  - Invalid timestamp (`"not-a-timestamp"`) -> `422`
  - Unsupported currency (`"ZZZ"`) -> `422`
  - Duplicate `customer_id` / `account_id` -> `409`
  - Non-existent customer investigation -> `404`
  - `0` transactions + missing KYC -> `INSUFFICIENT_DATA` (never `LOW` risk)
  - Backwards-timestamp static cycle -> `CIRCULAR_FUNDS_FLOW` **not** triggered
  - Demo data isolation -> demo customer count unchanged before/after validation
- **Evidence Validation (`100.0%`):** Every `DetectionFinding.evidence_txns` across all 74 evaluated scenarios referenced only real persisted `txn_id`s belonging to that investigation's context.
- **FIFO Conservation (`100.0%`):** Across all scenarios with `flow_matching`, `total_matched_amount <= total_inflow` was strictly conserved per `(account_id, currency)` with zero double-allocation.

---

## 15–17. Bugs Discovered, Fixes Applied & Remaining Limitations

### Real Bugs Discovered & Fixed During Validation
1. **BUG-VAL-01 (`backend/enrichment.py::_txn_to_dict`):** `metadata_json` and `purpose` were omitted when serializing PostgreSQL `Transaction` rows into investigation context, causing `AML-S04` (confirmed sanctions), `AML-T01` (TBML invoice mismatch), and `AML-S05` (documented dormancy suppression) to fail on DB-backed Custom Studio investigations. **Fixed** by including `metadata_json` and `purpose` in `_txn_to_dict()`, verified by [`tests/test_custom_studio_comprehensive.py`](../tests/test_custom_studio_comprehensive.py).
2. **BUG-VAL-02 (`backend/enrichment.py::build_customer_enrichment`):** `current_balance` was omitted when serializing PostgreSQL `Account` rows, causing `AML-A01` (per-account turnover-to-balance) to produce false negatives on DB-backed investigations. **Fixed** by including `current_balance` on serialized accounts.

### Recommended Future Fixes & Remaining Limitations
1. **Channel-Aware Structuring (`AML-008` & Graph `STRUCTURING`):** Restrict sub-₹50,000 structuring checks to `CASH` channel or add commercial/marketplace payout exemptions to reduce false positives (`NEG_04`, `NEG_15`).
2. **Cold-Start `AML-010` Dampening:** Require historical baseline (`observed_months_count >= 1`) or exclude verified payroll/retail-settlement purposes before triggering `AML-010` New Counterparty Surge (`NEG_02`, `NEG_04`, `NEG_15`).
3. **Commercial Graph Exemptions:** Extend `GraphLaunderingDetector`'s commercial whitelist to recognize verified `"Payment Gateway"` and `"Payroll"` operating accounts (`NEG_02`, `NEG_05`).
4. **Autoencoder:** Not implemented in `ml/`; only Isolation Forest (`isoforest-v1.3-artifact`) is active.
