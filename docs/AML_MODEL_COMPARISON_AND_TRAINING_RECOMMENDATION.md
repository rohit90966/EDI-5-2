# AML Sentinel — Anomaly Model Comparison & Training Architecture Recommendation (`docs/AML_MODEL_COMPARISON_AND_TRAINING_RECOMMENDATION.md`)

**Audit Date:** 2026-12-11  
**Question Evaluated:** Should the platform replace Isolation Forest with a Deep Autoencoder, upgrade Isolation Forest, or use segment-normalized statistical peer baselines?

---

## Executive Recommendation

**DO NOT deploy a Deep Autoencoder under the current dataset regime (`n = 88` training samples, `0` real labeled bank transactions).**  
**DO** adopt a **two-stage architecture**:
1. **Stage 1 (Short/Medium Term):** Robust **Peer-Group & Customer-Relative Statistical Baseline (`PeerRobustScorer`) + Rebuilt Segment-Stratified Isolation Forest (`isoforest-v2`)** trained strictly on **per-customer isolated**, **INR-normalized**, **log-transformed** features over `>= 10,000+` realistic multi-segment trajectories (Salaried Individual, Student/Low-Income, Small Retail/UPI, Corporate/Treasury, Payment Gateway/Marketplace, Import-Export).
2. **Stage 2 (Long Term with Real Production Telemetry):** Only evaluate an **Autoencoder** or **Gradient Boosted / Semi-Supervised Anomaly Ensemble** once real bank history reaches `>= 50,000` customer-months across verified cohorts with proper out-of-time calibration sets.

---

## 1. Systematic Technical Comparison

| Evaluation Criterion | Current Isolation Forest (`v1.3`) | Upgraded Isolation Forest (`v2.0` Segmented + Relative) | Deep Autoencoder (MLP / Tabular AE) | Robust Statistical & Peer-Group Baselines |
|---|---|---|---|---|
| **Minimum Data Volume Needed** | 88 samples used (severely underpowered) | 5,000–20,000 per-customer-isolated windows across peer cohorts | **50,000–500,000+ diverse rows** to avoid memorization/overfitting across dense layers | Works on small/moderate cohorts (`>= 30` peers per segment) + personal `>= 5` txns & `>= 21d` |
| **Sensitivity to Feature Scaling / INR** | **Unusable:** raw unscaled INR + foreign currencies mixed (`MAD=0` on 8/20 dims) | `log1p(amount_inr)` + `convert_to_inr()` + per-customer ratios (`amt / median`, `vel_ratio`) | **Extremely sensitive:** requires strict `RobustScaler` + quantile clipping + missingness embeddings; explodes on tail events | Native per-peer Modified Z-score & quantile ranks (`IQR`, `MAD` with floor) |
| **Missing Data / Cold-Start Behaviour** | Emits `PARTIAL` (`0.05..0.30`) which downstream `PolicyEngine` escalates wrongly | Explicit `INSUFFICIENT_DATA` (`score=None`, zero penalty to risk) vs peer-only rank with clear confidence discount | Requires imputation or masking vectors; naive zero-imputation creates artificial reconstruction error spikes | Native skip of unavailable dimensions (no fabricated median or score) |
| **False-Positive Resistance (Business vs Salaried)** | Fails on micro-retail UPI (`0.7079`) and single ₹55k rent (`CRITICAL`) | Stratified or conditioned by `customer_type` & peer segment (`INDIVIDUAL`, `RETAIL_POS`, `B2B_CORP`, `PG_SETTLEMENT`) | Prone to flagging valid rare business tails as high reconstruction error unless trained on huge diverse corporate corpora | Directly compares SME to SME peer group and Salaried to Salaried peer group |
| **Explainability to AML Examiner** | Attribution against pooled 88-row synthetic median (`z=14.84`) | Exact TreeSHAP / path-depth attribution per feature against customer + peer cohort | Poor native explainability (requires Integrated Gradients / Shapley approximations over latent bottleneck) | Directly human-auditable (`3.2x peer 95th percentile; 1.8x personal median`) |
| **Calibration Stability & Reproducibility** | Uncalibrated `sigmoid(-10*raw)` ignoring `offset_` | Empirical CDF / isotonic calibration on held-out benign validation partition | Unstable reconstruction MSE scales across retrains; requires separate threshold calibration per architecture | Exact percentile rank `[0, 1]` natively calibrated (`0.99` = top 1% of peer cohort) |
| **Operational Compute & Footprint** | ~1 ms inference, `scikit-learn` only (`requirements.txt` compliant) | ~1–3 ms inference, deterministic RNG, no GPU or PyTorch/TF bloat | Adds PyTorch/TensorFlow (>1 GB container weight, slower cold starts, GPU ops for retraining) | Sub-millisecond vectorized NumPy, zero ML framework bloat |

---

## 2. Why an Autoencoder Is Unjustified Right Now

1. **Data Starvation:** Current `ml/train_isoforest.py` has 88 training rows, `data/synthetic/transactions.csv` has only `1,474` total synthetic rows across `39` accounts (`30` customers). Training an Autoencoder on `<= 1,500` tabular synthetic rows memorizes the generator's parametric distributions rather than real financial behaviour, causing brittle failure on any unseen Custom Studio input.
2. **Reconstruction Error Bias on Legitimate Tails:** Unsupervised tabular Autoencoders learn dominant modes well (e.g., ₹500–₹25,000 retail spends) and assign high MSE reconstruction error to valid infrequent corporate or life-event transactions (bonus, property closing, quarterly tax, B2B wire), worsening the exact false-positive problem already seen on micro-UPI and single rent transfers.
3. **Auditability Mandate:** Regulatory examiners (RBI / FIU-IND / FATF risk-based guidance) expect transparent, defensible feature explanations. Modified Z-scores and peer-quantile statistical baselines + segmented Isolation Forests provide auditable, deterministic reasoning; neural latent bottlenecks do not.

---

## 3. Recommended Re-Architecture for Layer B ML & Training

1. **Per-Customer Feature Extraction Guarantee:** Never pool multiple customers into one `build_validated_feature_matrix` call during training. Extract features strictly partitioned by `account_id` / `customer_id`, using only **valid settled** transactions (`convert_to_inr()` applied first!).
2. **Scale-Invariant Relative Features (`FEATURE_SCHEMA_VERSION = "2026.4"`):**
   - Replace raw `amount` / `rolling_amount_30d` dominance with `log1p(amount_inr)`, `log1p(rolling_amount_30d_inr)`, `ratio_to_customer_median`, `velocity_ratio_7d_to_90d` (current vs own baseline!), and `inflow_outflow_balance_ratio`.
   - Scope **evaluation scoring strictly to alert-window transactions** (`t_alert_start <= t <= reference_end`) while using strictly prior history (`t < t_target`) ONLY as context — **never** let `max(scores)` over 10-month-old history trigger an alert today!
3. **Segment-Conditioned Models + Peer Statistical Hybrid:**
   - Train separate Isolation Forest estimators (or include explicit calibrated cohort normalization) for at least **Individual Retail** vs **Commercial / Business** cohorts on `>= 25,000` customer-isolated rows (`>= 500` synthetic/realistic accounts) containing genuine channel diversity (`UPI`, `NEFT`, `IMPS`, `CASH`, `WIRE`), legitimate cash merchants, payrolls, and periodic spikes.
   - Remove the uncalibrated `z_score >= 5.0` / `z_score >= 10.0` unilateral `CRITICAL` override (`anomaly_detector.py:335,339`), keeping ML outputs calibrated in `[0.0, 1.0]` as advisory behavioral anomalies requiring deterministic/graph corroboration for SAR eligibility.
