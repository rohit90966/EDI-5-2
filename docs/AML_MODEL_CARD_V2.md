# AML Sentinel — Model Card (`isoforest-v2.0-segmented`)

**Model Version:** `isoforest-v2.0-segmented`  
**Artifact Path:** [`ml/artifacts/isoforest_v2.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2.pkl)  
**Artifact Metadata:** [`ml/artifacts/isoforest_v2_meta.json`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2_meta.json)  
**Artifact SHA-256:** `e5fc6f34e26e57be8a98b7b5d649be71aab0490e03d64f876d0027c237815289`  
**Preserved Baseline Artifact:** [`ml/artifacts/isoforest_v1.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v1.pkl) (untouched for lineage & A/B regression comparison)  
**Feature Schema Version:** `2026.4` (`21` FX-normalized, ownership-aware behavioral features)  
**Contamination Setting:** `0.015` | **Random State:** `202612` | **Trained Timestamp:** `2026-12-11T09:29:16.893453+00:00`

---

## 1. Architecture & Why `isoforest-v2` Replaced `isoforest-v1`
- **Root Defects Solved (`AUD-ML-001`..`006`):**
  1. `isoforest-v1` was trained on `n = 88` pooled synthetic samples across 3 personas, producing degenerate zero MAD (`MAD = 0`) across 8 of 20 features and flagging `105 / 118` (`88.98%`) legitimate customers in out-of-time cohort evaluation (100% false-outlier rate on `MICRO_UPI_RETAIL`, `PAYMENT_GATEWAY_MERCHANT`, `CORPORATE_PAYROLL_TREASURY`, `IMPORT_EXPORT_TRADER`).
  2. `isoforest-v1` lacked INR FX normalization (`amount` vs converted INR), failed to isolate own-account ownership for `inflow_outflow_ratio`, included deterministic `z_score >= 10` `CRITICAL` overrides, scored historical 365-day background transactions rather than strictly alert-window transactions, and lacked SHA-256 artifact integrity verification.
- **v2 Design (`ml/train_isoforest_v2.py`, `ml/peer_scorer.py`, `ml/anomaly_detector.py`):**
  1. **Cohort-Segmented Models (`segment_models`):** Independent `IsolationForest(n_estimators=200, max_samples=min(512, n), contamination=0.015)` fit strictly on **21,619 benign TRAIN windows**:
     - `INDIVIDUAL_RETAIL`: `8,625` benign windows
     - `MICRO_UPI_MERCHANT`: `3,461` benign windows
     - `SME_CORPORATE_PG`: `8,585` benign windows
     - `CROSS_BORDER_TRADE`: `948` benign windows
     - Plus `GLOBAL` fallback model (`21,619` windows).
  2. **Deterministic Cohort Routing (`resolve_customer_cohort`):** Routes strictly from customer profile (`customer_type`, `occupation`, `declared_income`) and ticket-size/velocity structure — **never** uses `alert_type` or `pattern`.
  3. **Companion `PeerRobustScorer`:** Non-parametric cohort median + floored MAD scoring over non-calendar dimensions, avoiding single-feature rent/bonus escalation.
  4. **Out-of-Time ECDF Calibration (`calibration_raw`):** Monotonic empirical tail percentile mapping calibrated on held-out **VAL** benign windows (`+7d`).
  5. **Strict Inference Guardrails:** SHA-256 hash & schema version (`2026.4`) validation at load time; alert-window scoping (`alert_window_txn_ids`); maturity check (`idx >= 5` prior transactions & explicit `has_historical_baseline` cold-start gating); point-in-time cutoff (`dt <= as_of_time`) in [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py).

---

## 2. Feature Schema `2026.4` (`21` Dimensions)
Defined in `FEATURE_NAMES_V2` ([`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py)):
1. `amount_log_inr`, `amount_to_median_ratio`, `amount_mad_zscore` (INR FX-normalized via `convert_to_inr()` with floored MAD)
2. `rolling_count_24h`, `velocity_ratio_24h_to_30d`, `rolling_count_7d`, `amount_7d_to_30d_ratio`, `rolling_count_30d`, `rolling_amount_30d_log_inr`
3. `unique_counterparties_30d`, `new_counterparties_ratio_30d`, `velocity_txns_per_day`
4. `hour_sin`, `hour_cos`, `day_of_week`
5. `inflow_outflow_ratio` (ownership-resolved using `owned_account_ids`), `is_cross_border`, `cash_txn_ratio_30d`, `channel_diversity_30d`, `dormancy_gap_days`, `burst_concentration_ratio`

---

## 3. Held-Out Promotion Gate Benchmark (`TEST` Split: 126 Unseen Customers, `+14d`)
Re-executed post-final-edit against all **126 unseen customers** (118 benign + 8 suspicious) from [`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py):

| Metric / Cohort | `isoforest-v1` (Legacy Baseline) | `isoforest-v2` (Promoted) | Delta / Gate Status |
|---|---|---|---|
| **True Positives (TP)** | `8` | `8` | Parity (`100%` suspicious recall) |
| **False Positives (FP)** | `105` | `2` | **-103 FPs** |
| **True Negatives (TN)** | `13` | `116` | **+103 TNs** |
| **False Negatives (FN)** | `0` | `0` | Zero missed anomalies |
| **Precision** | `0.0708` (`7.08%`) | `0.8000` (`80.00%`) | **+72.92 pp (PASS)** |
| **Recall** | `1.0000` (`100.00%`) | `1.0000` (`100.00%`) | **100.00% (PASS)** |
| **False Positive Rate (FPR)** | `0.8898` (`88.98%`) | `0.0169` (`1.69%`) | **-87.29 pp (PASS)** |
| `SALARIED_RETAIL` Flagged | `35 / 40` (`87.5%`) | `0 / 40` (`0.0%`) | PASS |
| `MICRO_UPI_RETAIL` Flagged | `16 / 16` (`100.0%`) | `0 / 16` (`0.0%`) | PASS |
| `AFFLUENT_SALARIED` Flagged | `11 / 12` (`91.7%`) | `0 / 12` (`0.0%`) | PASS |
| `SEASONAL_SME_RETAIL` Flagged | `15 / 16` (`93.8%`) | `0 / 16` (`0.0%`) | PASS |
| `PAYMENT_GATEWAY_MERCHANT` Flagged | `10 / 10` (`100.0%`) | `0 / 10` (`0.0%`) | PASS |
| `CORPORATE_PAYROLL_TREASURY` Flagged | `8 / 8` (`100.0%`) | `2 / 8` (`25.0%`) | 2 benign batch spikes residual |
| `IMPORT_EXPORT_TRADER` Flagged | `10 / 10` (`100.0%`) | `0 / 10` (`0.0%`) | PASS |
| `COLD_START_BENIGN` Flagged | `0 / 6` (`0.0%`) | `0 / 6` (`0.0%`) | PASS |
| `SUSPICIOUS_STRUCTURING_SMURFING` | `4 / 4` (`100.0%`) | `4 / 4` (`100.0%`) | PASS |
| `SUSPICIOUS_LAYERING_PASS_THROUGH` | `4 / 4` (`100.0%`) | `4 / 4` (`100.0%`) | PASS |
| **FX Invariance (`50,000 INR` vs `JPY`)** | Raw FX distortion (unconverted) | `0.4339` vs `0.4339` (`diff = 0.0`) | **PASS** |

---

## 4. Known Limitations
1. Trained and calibrated on synthetic cohort trajectories (`cohort_v2`), not production bank labeled alerts; real deployment requires re-fitting `segment_models` and `calibration_raw` on institution-specific clean historical transactions.
2. Residual `2 / 8` flagged rate in `CORPORATE_PAYROLL_TREASURY` occurs when sudden batch treasury spikes coincide with elevated outlier dispersion across >2 dimensions; downstream rule & graph purpose context prevents standalone ML scores from auto-generating SARs (`25%` aggregator weight).
3. Does **not** employ an Autoencoder (explicitly omitted per project architecture constraints; `autoencoder_status` remains explicitly `NOT_IMPLEMENTED`).
