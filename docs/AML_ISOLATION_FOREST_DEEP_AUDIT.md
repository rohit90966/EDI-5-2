# AML Sentinel — Deep ML Audit: Isolation Forest (`docs/AML_ISOLATION_FOREST_DEEP_AUDIT.md`)

**Audit Date:** 2026-12-11  
**Model Artifact Inspected:** `ml/artifacts/isoforest_v1.pkl`, `ml/artifacts/isoforest_v1_meta.json`  
**Source Modules:** `ml/train_isoforest.py`, `ml/features.py`, `ml/anomaly_detector.py`

---

## Executive Verdict: **UNRELIABLE FOR PRODUCTION GENERALIZATION**

The managed Isolation Forest artifact (`isoforest-v1.3-artifact`) runs deterministic inference through a real `scikit-learn` `IsolationForest` object, **not** a mock. However, inspection of `ml/train_isoforest.py`, unpickling of `ml/artifacts/isoforest_v1.pkl`, and live behavioral probes prove that the trained model learned artifacts of an **unsegregated 88-row toy synthetic cohort** rather than generalizable customer transaction normality.

---

## 1. Exact Training Dataset & Artifact Forensics

Direct inspection of `ml/train_isoforest.py` and `pickle.load(open("ml/artifacts/isoforest_v1.pkl", "rb"))` establishes:

| Property | Measured Value in Code & Artifact | Audit Impact |
|---|---|---|
| **Total Training Samples (`n_samples`)** | **`88`** transactions total (`TRAIN_SAL`: 40, `TRAIN_SME`: 30, `TRAIN_INTL`: 18) | Statistically insufficient (~4.4 rows per feature across 20 dimensions) for tree-based density estimation. |
| **Unique Customers / Accounts in Training** | **`0` explicit `customer_id` or `account_id` keys** | **CRITICAL TRAINING DEFECT:** `train_and_save_artifact()` concatenates all 3 cohorts into one list and calls `build_validated_feature_matrix(txns)`, computing rolling counts, medians, and counterparties across all 3 personas **as if they were a single customer**! |
| **Algorithm & Parameters** | `IsolationForest(n_estimators=150, contamination=0.05, max_samples='auto', random_state=42)`, `offset_ = -0.579713` | `max_samples='auto'` = `88` rows. |
| **Observed `ref_medians` (`v1.pkl`)** | `[27396.03, 0.694, -0.316, 0.0, 0.0, 5.0, 209131.88, 22.0, 901674.80, 15.0, 0.0, 0.714, -0.5, -0.866, 3.0, 0.272, 0.0, 0.0, 1.0, 1.04]` | Because the 3 personas were pooled, `rolling_count_30d` median = **`22.0`**, `rolling_amount_30d` median = **`901,674.80`**, `unique_counterparties_30d` median = **`15.0`** (`MAD = 0.0`!). |
| **Zero-Variance Features in Training (`ref_mads == 0.0`)** | **8 of 20 features have `MAD = 0.0`** in training: `rolling_count_24h`, `rolling_amount_24h`, `unique_counterparties_30d`, `new_counterparties_ratio_30d`, `is_cross_border`, `cash_txn_ratio_30d`, `channel_diversity_30d` | Every training transaction omitted `channel` (defaulted to `"ONLINE"`), so `cash_txn_ratio_30d == 0.0` and `channel_diversity_30d == 1.0` for 100% of training rows. Any normal UPI+NEFT user (`channel_diversity >= 2`) or legitimate cash shopkeeper looks out-of-distribution! |
| **Real vs Synthetic / Label Overlap** | 100% synthetic rule-authored script; zero real banking data; no out-of-time validation split recorded in `isoforest_v1_meta.json` | No benchmark evidence justifies generalizing this artifact beyond synthetic scenarios matching its mean scale. |

---

## 2. 20-Feature Schema & Leakage / Quality Audit (`ml/features.py` v`2026.3`)

1. **Temporal Leakage Check (PASSED for intra-matrix extraction):** `extract_transaction_features()` strictly filters `t_dt < min(target_ts, as_of_dt)`. Future transactions inside the passed list never leak into earlier feature vectors.
2. **CRITICAL FEATURE DEFECT #1 — Zero Currency / FX Normalization (`features.py:58, 100-104`):**
   - `target_amount`, `rolling_amount_24h/7d/30d`, and `credits_30d`/`debits_30d` read raw numeric `amount` **without `convert_to_inr()`**.
   - **Empirical Reproduction (`jpy_currency_no_fx`):** Sending `150,000 JPY` (~₹84,000 INR) feeds `150,000` raw against INR training medians -> scores **`0.7341`** with **`10/10`** transactions flagged `BEHAVIORAL_OUTLIER`. Conversely, `$40,000 USD` (~₹33.6 Lakh) looks numerically close to the `27,396 INR` median!
3. **CRITICAL FEATURE DEFECT #2 — Direction Bug in `inflow_outflow_ratio` (`features.py:129-130`):**
   - Uses `str(t.get("txn_type", "")).lower() == "credit"` instead of checking account ownership. Inbound `from_account_id` -> `to_account_id` transfers logged from sender's perspective (`txn_type="debit"`) invert `credits_30d`/`debits_30d`.
4. **FEATURE DEFECT #3 — Mixed Network / Window Truncation Consistency:**
   - When `customer_id` has 365 days in `enrichment["transactions"]`, **all** prior months are passed sequentially in `build_validated_feature_matrix`, meaning **every historical transaction from 11 months ago** is ALSO scored, not just transactions inside the alert window! Wait: look at `ml/anomaly_detector.py:329-384` — **`overall_norm = max(normalized_scores)` across ALL transactions in history!** Thus a benign salaried user who had one anomalous expense 10 months ago retains `norm = 0.70+` permanently in every future investigation!
5. **FEATURE DEFECT #4 — Zero Rolling History Confounded With Anomaly:**
   - The first `k` transactions of any legitimate retail customer start with `rolling_count_30d = 0..5`, `unique_counterparties_30d = 0..4`. Because the pooled training model expects `rolling_count_30d ≈ 22`, `unique_counterparties_30d ≈ 15`, **early legitimate transactions score `> 0.65` (`raw < 0`) purely for having normal low initial activity**!

---

## 3. Empirical Generalization & Failure Modes (`ml/anomaly_detector.py`)

Verified live via `audit_oracles_and_reconciliation.py` against the actual loaded `isoforest_v1.pkl`:

1. **Failure Mode A — Normal Micro-Retail UPI Merchant (`benign_micro_retail_upi`):**
   - **Input:** 40 normal UPI credits of ₹450–₹750 (`20 days` retail sales).
   - **Actual Output:** `normalized_score = 0.7079` (`raw_score = -0.0885`), **`38 / 40` transactions flagged `BEHAVIORAL_OUTLIER`**!
   - **Root Cause (`sample_finding`):** Even on `POS_0`, `rolling_count_30d = 0.0 (z=14.84)`, `unique_counterparties_30d = 0.0 (z=10.0)` vs the pooled `ref_medians` (`22.0` / `15.0`)!
2. **Failure Mode B — Normal Salaried Coffee Spends + One Monthly Rent Payment (`salaried_single_rent_55k`):**
   - **Input:** 18 coffee/grocery UPI spends (`₹1,200–₹1,900`, personal median `1,500`, `MAD = 500`) + ONE normal NEFT rent transfer (`₹55,000`).
   - **Actual Output:** Small ₹1,500 spends triggered **`BEHAVIORAL_OUTLIER` (HIGH, `0.7079`)** AND the single ₹55k rent transfer computed **`amount_mad_zscore = 71.9007`**, triggering **`Severity.CRITICAL`** via rule override (`L339: z_score >= 10.0 and amt_val >= 50000.0`)!
   - **Defect in `L335 & L339`:** `anomaly_detector.py` overrides `IsolationForest.predict` with a rigid univariate Z-score heuristic (`z_score >= 5.0` -> outlier; `z_score >= 10.0 & amt >= 50k` -> `CRITICAL`) AND uses hardcoded feature attribution against the flawed global `ref_medians` instead of Tree SHAP / local tree path depth attribution.
3. **Training/Inference Parity Gaps:**
   - `load_model()` (`L170-183`) never verifies `feature_schema_version` or `feature_names` compatibility on disk, nor verifies HMAC/SHA integrity before `pickle.load()`.
   - `sigmoid_normalize` (`-10.0 * raw_score`) hardcodes a steep slope centered at `0.0` (`offset_` boundary) instead of quantile/Empirical CDF calibration, yet `L335` checks BOTH `pred == -1` (i.e. `norm >= 0.50`) and `norm >= 0.65`, while `detect_score` `L382` takes `max(normalized_scores)` across the entire customer timeline (`365d`) instead of only the active investigation window!
   - When `len(X) < 5` or `has_historical_baseline is False`, `L275-293` emits `DetectorStatus.PARTIAL` with `normalized_score in [0.05, 0.30]`, which downstream `HybridRiskAggregator` + `AmlPolicyEngine` misinterpret as requiring mandatory manual review even with zero findings.
