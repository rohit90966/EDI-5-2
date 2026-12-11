# AML Sentinel — Automated Adversarial & Invariant Test Report (`docs/AML_AUTOMATED_ADVERSARIAL_TEST_REPORT.md`)

**Audit Date:** 2026-12-11  
**Run Tag:** `8DDE87`  
**Machine-Readable Output:** `evaluation/audit_adversarial_150_results.json` *(preserved separately from `B3D109`, `9A07D7`, and `A9E1A0`)*  
**Baseline Automated Suite:** `.\.venv\Scripts\python.exe -m pytest -q` -> **209 passed, 0 failed, 2 warnings** (`154.07s`)

---

## 1. Phase 8 Custom Studio Adversarial Suite Summary (`154` Scenarios)

All `154` scenarios (`74` suspicious positives, `76` legitimate negatives, `4` expected non-SAR gates) were executed end-to-end through the real FastAPI Custom Studio workflow (`/studio/customers`, `/studio/accounts`, `/studio/account-ownerships`, `/studio/transactions/bulk`, `/studio/investigations`) with zero detector mocking, followed by isolated cleanup of temporary `AUD8_8DDE87_*` records.

| Metric | Observed Result (`8DDE87`) | Notes |
|---|---:|---|
| **True Positives (TP)** | **71** | |
| **False Positives (FP)** | **15** | `composite_score >= 0.30` or `SAR_DRAFT_ELIGIBLE` / `ENHANCED_REVIEW_REQUIRED` |
| **True Negatives (TN)** | **61** | *(Includes benign cases placed in `ANALYST_REVIEW_REQUIRED` with `score < 0.30`)* |
| **False Negatives (FN)** | **3** | |
| **Expected Non-SAR Gates (`INSUFFICIENT_DATA` / Missing KYC)** | **4** | `B_EDGE_EMPTY_HISTORY_MISS_KYC`, `N_STATUS_ALL_{PENDING,FAILED,REVERSED}` |
| **Precision** | **82.56%** | |
| **Recall** | **95.95%** | |
| **False Positive Rate (FPR)** | **19.74%** | |
| **Accuracy** | **88.00%** | |
| **Benign Cases Forced to `ANALYST_REVIEW_REQUIRED`** | **63 / 76 (82.89%)** | Caused by `IF = PARTIAL` (`AUD-AGG-001`) + IF false outliers |
| **Demo Isolation Preserved (`is_demo = TRUE`)** | **True** | Production & demo tables untouched |

---

## 2. All 3 False Negatives (Reproduced Real Bugs)

| Scenario ID | Expected Typology | Actual Score / Action | Verified Root Cause |
|---|---|---|---|
| `B_ADV_CUSTOM_WIN_HISTORICAL_BASELINE` | `AML-010` | `0.0` / `INSUFFICIENT_DATA` | `AUD-BUG-002`: Custom `30d` window sets `window_start = now - 30d`, whereas test timestamps anchored at `BASE_NOW` (`2026-06-15`) fell outside `now - 30d`, AND `enrichment.py:339` wipes `prior_txn_count = 0` whenever `window_start` is set. |
| `T_ADV_TBML_SPLIT_PARTIAL_OVERPAY` | `AML-T01` | `0.075` / `ANALYST_REVIEW_REQUIRED` | `AUD-BUG-011`: 3 x ₹350,000 `partial_payment: True` installments referencing one `₹400,000` invoice (`262.5%` overpayment) individually pass `pay_inr <= inv_inr * 1.05` (`rule_engine.py:406`). |
| `F_BND_ACC_AGE_85D` | `AML-A02` | `0.125` / `ANALYST_REVIEW_REQUIRED` | `AUD-BUG-010`: `rule_engine.py:382` compares `opened_date` (`2026-03-22`) against `datetime.now()` (`2026-12-11` -> `264d > 90d`) rather than `reference_end` (`2026-06-15` -> `85d <= 90d`). |

---

## 3. Targeted Adversarial Typology & ML Probes (Even Inside TP/TN)

| Scenario ID | Composite / Policy | Specific Detector Failure Observed |
|---|---|---|
| `G_ADV_CIRCULAR_HOP2_TRAP` | `0.755` / `SAR_DRAFT_ELIGIBLE` | **`CIRCULAR_FUNDS_FLOW` missed completely** (`AUD-BUG-015` greedy Hop-2 edge); caught only via `RAPID_PASS_THROUGH` + `AML-009` + stranger-free `SHARED_BENEFICIAL_OWNERSHIP`. |
| `G_ADV_PING_PONG_2HOP` | `0.7657` / `SAR_DRAFT_ELIGIBLE` | **`CIRCULAR_FUNDS_FLOW` missed** (`k < 3` skips 2-node round-tripping `A -> B -> A`); caught via `RAPID_PASS_THROUGH`. |
| `B_ADV_DORMANT_RECENT_WINDOW` | `0.3935` / `SAR_DRAFT_ELIGIBLE` | **`AML-S05` missed (`rule_findings: ["AML-S01", "AML-009", "AML-A01"]`)** because 7-day `alert_window_transactions` excluded the 130d-old prior transaction (`AUD-BUG-009`). |
| `C_ADV_SUB10L_25D_SPREAD` | `0.3865` / `SAR_DRAFT_ELIGIBLE` | **`AML-003` missed (`rule_findings: ["AML-S01", "AML-009"]`)** because 8-day spacing fell outside the 7-day `alert_window_transactions` (`AUD-BUG-009`). |
| `F_NEG_RETAIL_UPI_45` | `0.1922` / `ANALYST_REVIEW_REQUIRED` | Isolation Forest scored **`0.7688`** with **`38` false `BEHAVIORAL_OUTLIER` flags** (`AUD-ML-001`). |
| `N_ADV_MICRO_UPI_RETAIL_30` | `0.1722` / `ANALYST_REVIEW_REQUIRED` | Isolation Forest scored **`0.6887`** with **`10` false `BEHAVIORAL_OUTLIER` flags** (`AUD-ML-001`). |
| `B_NEG_SALARIED_COFFEE_PLUS_RENT_55K` | `0.1838` / `ANALYST_REVIEW_REQUIRED` | Isolation Forest scored **`0.7352`** with **`4` false `BEHAVIORAL_OUTLIER` flags** (`AUD-ML-003`). |

---

## 4. All 15 False Positives Breakdown

- **`B_HIST_SPAN_7D` (`0.4638`), `B_HIST_SPAN_14D` (`0.7898`), `B_HIST_SPAN_20D` (`0.7898`):** Cross-month dates (`May` + `June`) satisfied `observed_prior_months >= 2` even with only `7–20` days of history, bypassing the `21`-day span guard and firing `AML-010`, `UNUSUAL_COUNTERPARTY_NETWORK`, and `8–11` IF outliers.
- **`C_SUB50K_NEFT`, `C_SUB50K_IMPS`, `C_SUB50K_UPI`, `C_BOUNDARY_50000_EXACT`, `F_BND_CASH_34999_6_CASH_DEPOSIT`, `F_BND_CASH_42000_5_CASH_DEPOSIT` (`0.423–0.443`):** Electronic/sub-threshold receipts to `Wholesale Trader` without explicit purpose tags fired `FAN_IN` (`graph_score: 0.87`).
- **`N_PAYROLL_100` (`0.4005`) & `N_MARKETPLACE_OUT_60` (`0.369`):** Fired `AML-001` (`> 50` biz txn count) + `AML-005` (`> 25L` business `expected_max`).
- **`B_NEG_EXPLAINED_DORM_FD` & `B_NEG_EXPLAINED_DORM_PROP` (`0.3865`):** `documented_explanation` suppressed `AML-S05` only, leaving `AML-S01` + `AML-009` active on the documented credit.
- **`N_BACKWARDS_CHRONO_CYCLE` (`0.755`):** Rejected `CIRCULAR_FUNDS_FLOW`, yet fired `AML-009`, `RAPID_PASS_THROUGH`, and `SHARED_BENEFICIAL_OWNERSHIP`.
- **`F_BND_TURNOVER_245000` (`0.455`, `SAR_DRAFT_ELIGIBLE`):** Cleanly passed `AML-A01` (`9.8x < 10x`), yet triggered `RAPID_PASS_THROUGH` (`0.95`) on 24h in-and-out movement.

---

## 5. Phase 9 Property & Invariant Verification (`12 / 12` Passed)

| Invariant | Status | Verified Property |
|---|---:|---|
| `INV_1_FIFO_CONSERVATION` | **PASS** | `total_matched <= min(total_inflow, total_outflow)` |
| `INV_2_CAUSAL_ORDER_FIFO` | **PASS** | Future inflows cannot fund earlier outflows |
| `INV_3_REVERSAL_EXCLUSION` | **PASS** | Reversals + `reversal_reference_id` targets excluded (`0` graph edges) |
| `INV_4_NO_FAKE_CP_NODES` | **PASS** | Missing counterparties produce zero `CP_*` nodes |
| `INV_5_NO_TIMESTAMP_FABRICATION` | **PASS** | Invalid/null timestamps never substituted with `now()` |
| `INV_6_FIFO_ORDER_INDEPENDENT` | **PASS** | Shuffled input transaction order produces identical `matched_links` |
| `INV_7_FIFO_CURRENCY_ISOLATION` | **PASS** | Cross-currency USD vs INR yields `0.0` matched |
| `INV_8_ML_ZERO_FUTURE_LEAKAGE` | **PASS** | Future transactions `t >= target_ts` leave features identical |
| `INV_9_FAILURE_NEVER_LOW` | **PASS** | Failed detector forces `risk_tier == "UNKNOWN"`, never `LOW` |
| `INV_10_WEIGHTS_AND_BOUNDS` | **PASS** | Weights sum to `1.0`; composite bounded in `[0.0, 1.0]` |
| `INV_11_DUPLICATE_TXN_SUPPRESSED` | **PASS** | Duplicate `txn_id` deduplicated cleanly |
| `INV_12_LIMITATIONS_EXPLICIT` | **PASS** | Excluded records surface explicit completeness limitations |

*Note on PostgreSQL Ledger Verification:* `verify_ledger` returned `is_valid=False` at pre-existing historical sequence `306` (`PAYLOAD_TAMPER` inside `audit_ledger` across `3,916+` blocks), unrelated to `8DDE87`.
