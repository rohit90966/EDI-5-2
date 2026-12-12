# ML Training & Baseline vs. Candidate Evaluation

*All evaluation metrics below reflect **synthetic evaluation performance** on customer-disjoint held-out `TEST` splits (`data_generator/cohort_v2.py`, schema `2026.4`, 21 features), not real-world banking production performance.*

## 1. Active vs. Candidate Model Artifacts
- **Active Baseline Artifact:** [`ml/artifacts/isoforest_v2.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2.pkl) (`isoforest-v2.0-segmented`, schema `2026.4`, SHA-256 `e5fc6f34e26e57be8a98b7b5d649be71aab0490e03d64f876d0027c237815289`)
- **Candidate Artifact:** [`ml/artifacts/isoforest_v2_candidate.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2_candidate.pkl) (`isoforest-v2.0-segmented`, schema `2026.4`, SHA-256 `2a34650959c8c462f4aeac10fa72b798dbe0a7d31ee7d061288577a86ef92f97`)
- **Training Configuration:** `n_estimators=200`, `contamination=0.015`, `random_state=202612`, trained strictly on `20,798` benign `TRAIN` windows (`526` TRAIN customers, `0` suspicious/VAL/TEST leakage), calibrated via ECDF on `VAL` benign windows (`162` VAL customers), and evaluated on `162` held-out `TEST` customers (`7,513` windows) across seeds `[42, 101, 202]`.

## 2. Paired Baseline A vs. Candidate B Results (`evaluation/baseline_vs_candidate.py`)
| Metric (3-Seed Mean ± Std) | Baseline A (`isoforest_v2.pkl`) | Candidate B (`isoforest_v2_candidate.pkl` + `CustomerBehaviorProfiler`) |
|---|---|---|
| Precision | `0.5538 ± 0.0000` | `0.5538 ± 0.0000` |
| Recall | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` |
| F1 | `0.7129 ± 0.0000` | `0.7129 ± 0.0000` |
| FPR | `0.2302 ± 0.0000` | `0.2302 ± 0.0000` |
| PR-AUC (Composite) | `0.9207 ± 0.0028` | `0.9209 ± 0.0026` |
| ROC-AUC (Composite) | `0.9683 ± 0.0018` | `0.9683 ± 0.0018` |
| ML-Only PR-AUC | `0.9951 ± 0.0043` | `0.9897 ± 0.0071` |
| ML-Only ROC-AUC | `0.9986 ± 0.0012` | `0.9971 ± 0.0019` |
| Hard-Negative FPR | `0.5833 ± 0.0000` | `0.5833 ± 0.0000` |
| Alerts / 1,000 Customers | `401.23 ± 0.00` | `401.23 ± 0.00` |
| Mean Latency (ms) | `175.80 ± 10.92` | `189.30 ± 22.49` |
| Behavioural Evidence Completeness | `0.0000` | `1.0000` |

## 3. Behavioural-Specific Dimension Evaluation
All `9/9` controlled behavioural correctness checks passed (`correctness_rate = 1.0`):
- `amount_deviation_detected`, `familiar_beneficiary_low_novelty`, `familiar_country_low_novelty`, `new_beneficiary_high_novelty`, `new_country_high_novelty`, `new_channel_detected`, `off_hour_temporal_detected`, `single_outlier_no_drift`, `empty_history_insufficient_data`.

## 4. Promotion Gate Decision: `RETAIN_BASELINE`
- `zero_leakage`: **PASS**
- `schema_compatible`: **PASS**
- `no_f1_or_recall_regression`: **PASS**
- `hard_negative_fpr_bounded`: **FAIL** (`0.5833 > 0.15`, driven by rule/graph escalations on `SEASONAL_SME_RETAIL`, `PAYMENT_GATEWAY_MERCHANT`, `LEGIT_PROPERTY_OR_MEDICAL`, and `LEGIT_FAMILIAR_REMITTANCE_SURGE`)
- `multi_seed_stability`: **PASS**
- `meaningful_improvement`: **PASS**

Per promotion policy, **`isoforest_v2.pkl` is retained as the active production model**, while `CustomerBehaviorProfiler` is active in the pipeline providing 100% behavioural evidence completeness (`evidence_completeness_rate = 1.0`).
