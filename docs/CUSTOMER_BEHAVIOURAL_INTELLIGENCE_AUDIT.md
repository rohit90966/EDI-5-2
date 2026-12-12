# AML Sentinel — Deep Audit of Customer Behavioural Intelligence & Existing ML Architecture

**Audit Date:** 2026-12-11  
**Audit Type:** Read-Only Architectural & Code-Level Technical Audit  
**Repository:** `d:\Hackathon\HB`  
**Scope:** End-to-end inspection of [`backend/`](file:///d:/Hackathon/HB/backend/app.py), [`detection/`](file:///d:/Hackathon/HB/detection/service.py), [`ml/`](file:///d:/Hackathon/HB/ml/anomaly_detector.py), [`rag_pipeline/`](file:///d:/Hackathon/HB/rag_pipeline/rule_engine.py), [`graph/`](file:///d:/Hackathon/HB/graph/graph_detector.py), [`data_generator/`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py), and [`evaluation/`](file:///d:/Hackathon/HB/evaluation/evaluator.py).  

---

## Part 1 — Executive Summary

AML Sentinel currently operates three independent detection engines—a YAML-driven **Rules Engine** (`rules.yaml`, `version: 4`, weight `0.35`), a **Segmented Isolation Forest + Peer Robust Scorer** (`isoforest-v2.0-segmented`, schema `2026.4`, weight `0.25`), and a **NetworkX Graph Detector** (`networkx-multigraph-v2.0-causal`, weight `0.40`)—orchestrated by [`MultiDetectorService`](file:///d:/Hackathon/HB/detection/service.py#L26) and combined by [`HybridRiskAggregator`](file:///d:/Hackathon/HB/detection/aggregator.py#L31) and [`AmlPolicyEngine`](file:///d:/Hackathon/HB/detection/policy.py#L16).

**Core finding in plain English:**  
**AML Sentinel does not yet model individual customer financial behaviour in depth.** It has strong **population-segment (cohort) baselines**, **ownership-aware cashflow accounting**, and **coarse customer-level rule checks** (monthly deposit deviation and new-counterparty counts in [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py)), **but its ML scoring and `PeerRobustScorer` primarily compare transactions against broad peer-cohort medians rather than a customer's own multi-dimensional behavioural baseline.**

Specifically, if **Customer A** routinely wires ₹35,000–₹50,000 internationally twice a month to the same beneficiary in the same country and suddenly makes an emergency ₹2,50,000 transfer to that *same* beneficiary and country, the platform can see a high amount ratio (`amount_to_median_ratio`, `amount_mad_zscore`), **but it has zero awareness of beneficiary familiarity, beneficiary concentration, country familiarity, or customer-specific frequency baselines inside `PeerRobustScorer` or the ML feature vector**. Conversely, **Customer B** shifting from domestic ₹40,000 transfers to a ₹2,50,000 wire to a brand-new foreign beneficiary in a new country is caught mostly through generic `rolling_count` / `new_counterparties` / `is_cross_border` flags rather than true multi-dimensional personal novelty attribution (`beneficiary_novelty = HIGH`, `country_novelty = HIGH`).

The most valuable next step is **not** adding a fourth model (such as an Autoencoder or LSTM), which the current synthetic dataset (`50` suspicious customers across `2` archetypes, `90`-day windows) cannot justify. Instead, the platform needs a **Point-in-Time Customer Behavioural Profiling Layer** combining robust personal baselines, empirical-Bayes shrinkage toward `PeerRobustScorer` cohort priors for sparse histories, categorical novelty modeling (beneficiary, country, channel), and fast-vs-slow drift tracking—producing structured, explainable behavioural evidence without ever suppressing independent rules, sanctions, or graph findings.

---

## Part 2 — Verified Existing Architecture

Verified directly from source code (ignoring documentation claims unless confirmed in code):

```
PostgreSQL (customers, kyc_records, accounts, account_ownerships, transactions, alerts)
   │
   ▼
[backend/enrichment.py :: build_investigation_context()]
   ├── Computes dynamic pre-alert baseline (prior_txn_count >= 5 AND span >= 21d)
   ├── Computes ownership-resolved cashflows (classify_customer_direction) in INR
   ├── Extracts 3-hop ego-network (network_transactions, network_accounts)
   │
   ▼
[detection/service.py :: MultiDetectorService.run_analysis()]
   ├── Strips untrusted upstream `pattern` & `alert_type` labels (L63-66)
   ├── Freezes deterministic snapshot (create_analysis_snapshot)
   │
   ├──► [Detector A: RulesEngineDetector -> rag_pipeline/rule_engine.py] (weight 0.35)
   │       Evaluates `rules.yaml` (version: 4) over derived INR/lookback/30d/alert-window metrics
   │
   ├──► [Detector B: IsolationForestDetector -> ml/anomaly_detector.py] (weight 0.25)
   │       1. ml/features.py :: build_validated_feature_matrix(schema="2026.4", 21 features)
   │       2. ml/peer_scorer.py :: resolve_customer_cohort() -> 1 of 4 cohorts
   │       3. Segmented IsolationForest decision_function -> ECDF calibration (calibrate_ecdf_score)
   │       4. PeerRobustScorer.score_row() -> 0.60 * if_norm + 0.40 * peer_score
   │
   └──► [Detector C: GraphLaunderingDetector -> graph/graph_detector.py] (weight 0.40)
           1. graph/graph_builder.py :: build_validated_transaction_graph()
           2. graph/flow_matcher.py :: Decimal FIFO match_financial_flows()
           3. Detects cycles, 2-node ping-pong, fan-in/out, multi-hop, hubs, structuring, dormancy
   │
   ▼
[detection/aggregator.py :: HybridRiskAggregator.aggregate()]
   ├── Clamps scores [0, 1], renormalizes on FAILED / INSUFFICIENT_DATA (never silent 0 risk)
   ├── Bounded overlap penalty (<= 0.08) for correlated rule/graph/ML signals
   │
   ▼
[detection/policy.py :: AmlPolicyEngine.evaluate()]
   └── Separates STATUTORY_REPORTING_CONDITION / KYC_REVIEW / AML-S04F from SAR_DRAFT_ELIGIBLE
```

### Verified Claims vs Reality Check
| Reported Claim | Verified Reality in Repository | Source Reference |
|---|---|---|
| YAML rules version 4 | **Verified** (`version: 4`, `effective_date: "2026-12-10"`) | [`rules.yaml`](file:///d:/Hackathon/HB/rules.yaml#L1-L5) |
| Segmented Isolation Forest + 21 features | **Verified** (`isoforest-v2.0-segmented`, `FEATURE_SCHEMA_VERSION_V2 = "2026.4"`, `21` features, 4 cohorts + `GLOBAL`) | [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py#L14-L61), [`ml/train_isoforest_v2.py`](file:///d:/Hackathon/HB/ml/train_isoforest_v2.py#L93-L106) |
| Peer Robust Scorer integrated into ML | **Verified, but segment-level only** (`0.60 * if_norm + 0.40 * peer_score`) | [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py#L66-L154), [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py#L429-L434) |
| Customer-isolated splits & ECDF calibration | **Verified** (`TRAIN`/`VAL +7d`/`TEST +14d`, ECDF fitted on `VAL` benign raw scores) | [`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py#L280-L333), [`ml/train_isoforest_v2.py`](file:///d:/Hackathon/HB/ml/train_isoforest_v2.py#L38-L126) |
| Graph typologies (cycle, ping-pong, fan-in/out, layering) | **Verified** in `graph/graph_detector.py` | [`graph/graph_detector.py`](file:///d:/Hackathon/HB/graph/graph_detector.py#L192-L1329) |

---

## Part 3 — Peer Robust Scorer Audit (`ml/peer_scorer.py`)

### Exact Implementation Trace
1. **Cohort Routing (`resolve_customer_cohort`, [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py#L23-L63)):**  
   Routes a customer deterministically into one of four broad segments using occupation keywords, `customer_type`, `declared_income`, and median 30d ticket/velocity:
   - `CROSS_BORDER_TRADE` (keywords: `import`, `export`, `trader`, `forex`, `remittance`)
   - `MICRO_UPI_MERCHANT` (business/retail with `med_amt <= 5000` & `med_vel >= 10`, or retail with `med_amt <= 4000` & `med_vel >= 12`)
   - `SME_CORPORATE_PG` (`BUSINESS`/`CORPORATE`/`SME`, PG/marketplace/payroll/merchant keywords, or `declared_income >= 500000`)
   - `INDIVIDUAL_RETAIL` (default fallback)
2. **Baseline Fitting (`PeerRobustScorer.fit`, [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py#L83-L111)):**  
   During offline training (`ml/train_isoforest_v2.py` L109), fits **per-cohort** `median`, `mad`, `p95`, `p99`, and `scale = np.maximum(1.4826 * mad, np.maximum(np.abs(med) * 0.25, 0.25))` across all clean `TRAIN` benign windows in that cohort (fallback to `global_stats` if `< 10` rows).
3. **Scoring (`PeerRobustScorer.score_row`, [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py#L113-L154)):**  
   - Evaluates `16` of the `21` features (excludes `hour_sin`, `hour_cos`, `day_of_week`, `amount_to_median_ratio`, `rolling_amount_30d_log_inr`, L78–81).
   - Uses one-sided positive excess `max(val - m, 0.0)` on 11 risk dimensions (`amount_log_inr`, `rolling_count_*`, `velocity_*`, `new_counterparties_ratio_30d`, `cash_txn_ratio_30d`, `dormancy_gap_days`, `burst_concentration_ratio`) and `abs(val - m)` on the remaining 5 (`amount_mad_zscore`, `unique_counterparties_30d`, `inflow_outflow_ratio`, `is_cross_border`, `channel_diversity_30d`).
   - Caps each robust Z-score at `8.0`, sorts descending, keeps `top_drivers[:3]`, computes `rms_z = sqrt(sum(top5_z^2) / len(top5))`, and maps to `[0, 1]` via `1 / (1 + exp(-(rms_z - 3.4) * 0.95))`.

### Direct Answers to the 10 Audit Questions
| Question | Actual Behaviour |
|---|---|
| 1. Compares customer's current activity against customer's own history? | **No** directly—only indirectly via `amount_mad_zscore` and `new_counterparties_ratio_30d` already baked into `x_vec` by `ml/features.py`. |
| 2. Compares customer against a peer group? | **Yes.** Compares `x_vec` against the cohort's `median` and `scale`. |
| 3. Uses both personal history and peer-group statistics? | **Partially/implicitly only** on `amount_mad_zscore` and `new_counterparties_ratio_30d`; the other 14 scored features are compared solely against the cohort baseline. |
| 4. Calculates median, MAD, quantiles, robust z-scores? | **Yes** (`median`, `mad`, floored `scale`, `p95`, `p99` stored in `cohort_stats`; `p95`/`p99` are stored at L109–110 but **unused** in `score_row`). |
| 5. Accounts for different customer types? | **Yes**, at a coarse 4-cohort level (`INDIVIDUAL_RETAIL`, `MICRO_UPI_MERCHANT`, `SME_CORPORATE_PG`, `CROSS_BORDER_TRADE`). |
| 6. Handles customers with limited history? | **Only via `IsolationForestDetector` bypass** (`len(X) < 5 or has_historical_baseline is False` exits at `ml/anomaly_detector.py` L324–387 before `PeerRobustScorer.score_row` is ever called). `PeerRobustScorer` itself has no sample-size `n` parameter. |
| 7. Uses smoothing/shrinkage toward peer baselines? | **No.** Zero Bayesian or empirical shrinkage (`n / (n + k)`) exists anywhere. |
| 8. Identifies unfamiliar beneficiaries, countries, channels, patterns? | **No** for target-transaction country/channel novelty; only coarse 30d `new_counterparties_ratio_30d` and binary `is_cross_border` (which flags *every* foreign transfer equally, familiar or not). |
| 9. Detects changes in transaction frequency? | **Only vs cohort median**, not vs the customer's own historical frequency (e.g., an active customer at 20 txns/week vs a dormant customer jumping to 5 txns/week). |
| 10. Point-in-time correct? | **Depends on upstream `ml/features.py`**, which strictly enforces `t_dt < min(target_ts, as_of_dt)`. `PeerRobustScorer` itself is stateless at inference. |

**Verdict on Peer Robust Scorer:**  
**`PeerRobustScorer` is strictly a segment-level (cohort) statistical baseline scorer, NOT a customer-behaviour-aware profiler.** Two customers in `INDIVIDUAL_RETAIL` making an identical ₹2,50,000 international wire to `AE` receive nearly identical `PeerRobustScorer` penalties on `is_cross_border`, `amount_log_inr`, `rolling_count_*`, and `channel_diversity_30d`, regardless of whether one customer sends ₹40,000–₹50,000 to `AE` every month and the other has never transacted abroad.

---

## Part 4 — Feature Engineering Audit (`ml/features.py` & `backend/enrichment.py`)

### Complete ML Feature Inventory (`FEATURE_NAMES_V2`, Schema `2026.4`)
Source: [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py#L39-L61) and [`compute_transaction_feature_dict`](file:///d:/Hackathon/HB/ml/features.py#L113-L273). Note: `amount` (raw INR) is computed in `compute_transaction_feature_dict` for v1 compatibility & explanations, while `FEATURE_NAMES_V2` passes the `21` features below to `isoforest-v2` and `PeerRobustScorer`.

| # | Feature (`FEATURE_NAMES_V2`) | Exact Calculation (`ml/features.py`) | Historical Data Used? | Customer-Specific? | Peer-Relative? | Used by `isoforest-v2` / `PeerRobustScorer`? |
|---|---|---|---|---|---|---|
| 1 | `amount_log_inr` | `log1p(convert_to_inr(amount, currency))` | No | Current txn only | Yes (cohort in `PeerScorer`) | Both |
| 2 | `amount_to_median_ratio` | `target_inr / (median(prior_amounts) + 1e-4)`, cap `100.0` (default `1.0`) | Yes (`t_dt < effective_upper`) | **Yes** (personal prior median) | No (excluded in `PeerScorer` L80) | IF v2 only |
| 3 | `amount_mad_zscore` | `(target_inr - median) / (1.4826 * max(mad, 0.2*med, 1000) + 1e-4)`, `[-20, 50]` | Yes (`t_dt < effective_upper`) | **Yes** (personal median & MAD) | Yes (in `PeerScorer`) | Both |
| 4 | `rolling_count_24h` | Count of prior settled txns in `[target_ts - 24h, target_ts)` | Yes (24h prior) | Absolute count (not ratio to own baseline) | Yes (cohort) | Both |
| 5 | `velocity_ratio_24h_to_30d` | `rolling_count_24h / max(rolling_count_30d / 30, 1.0)` if `c30 >= 3` else `min(c24, 2.0)` | Yes (24h & 30d prior) | Partial (short vs 30d own rate, floored at `1/day`) | Yes (cohort) | Both |
| 6 | `rolling_count_7d` | Count of prior settled txns in `[target_ts - 7d, target_ts)` | Yes (7d prior) | Absolute count | Yes (cohort) | Both |
| 7 | `amount_7d_to_30d_ratio` | `rolling_amount_7d / rolling_amount_30d` (clamped `[0, 1]`) | Yes (7d & 30d prior) | Partial (short/30d concentration) | Yes (cohort) | Both |
| 8 | `rolling_count_30d` | Count of prior settled txns in `[target_ts - 30d, target_ts)` | Yes (30d prior) | Absolute count | Yes (cohort) | Both |
| 9 | `rolling_amount_30d_log_inr` | `log1p(rolling_amount_30d)` | Yes (30d prior) | Absolute log volume | No (excluded in `PeerScorer` L80) | IF v2 only |
| 10 | `unique_counterparties_30d` | Distinct `_counterparty_for_accounts` in 30d prior | Yes (30d prior) | Absolute count | Yes (cohort) | Both |
| 11 | `new_counterparties_ratio_30d` | `count(cp_30d not in cp_before_30d) / unique_cps_30d` | Yes (`< 30d` vs `30d`) | **Yes** (30d window novelty, NOT target txn!) | Yes (cohort) | Both |
| 12 | `velocity_txns_per_day` | `rolling_count_7d / 7.0` | Yes (7d prior) | Absolute rate | Yes (cohort) | Both |
| 13 | `hour_sin` | `sin(2π * (hour + min/60) / 24)` | No | Current txn only (no personal hour baseline) | No (excluded in `PeerScorer` L80) | IF v2 only |
| 14 | `hour_cos` | `cos(2π * (hour + min/60) / 24)` | No | Current txn only | No (excluded in `PeerScorer` L80) | IF v2 only |
| 15 | `day_of_week` | `float(target_ts.weekday())` | No | Current txn only | No (excluded in `PeerScorer` L80) | IF v2 only |
| 16 | `inflow_outflow_ratio` | `credits_30d / debits_30d` (ownership-resolved, cap `10.0`) | Yes (30d prior) | Window balance ratio | Yes (cohort) | Both |
| 17 | `is_cross_border` | `1.0` if origin or destination is foreign (`!= IN`), else `0.0` | No | **No** (ignores whether customer is regularly cross-border) | Yes (cohort) | Both |
| 18 | `cash_txn_ratio_30d` | Fraction of 30d prior txns with `"CASH"` channel/type | Yes (30d prior) | Window cash share (not deviation from own prior cash share) | Yes (cohort) | Both |
| 19 | `channel_diversity_30d` | Distinct channels in 30d prior | Yes (30d prior) | Absolute count | Yes (cohort) | Both |
| 20 | `dormancy_gap_days` | `(target_ts - max(prior_dt)).total_seconds() / 86400.0` | Yes (latest prior) | **Yes** (time since own last txn) | Yes (cohort) | Both |
| 21 | `burst_concentration_ratio` | `(rolling_amount_24h + target_inr) / max(rolling_amount_30d + target_inr, 1.0)` | Yes (24h & 30d prior) | Partial (short-term share) | Yes (cohort) | Both |

*(Note: `PeerRobustScorer` also references `"amount"` implicitly via `resolve_customer_cohort` L48/55 which reads `f.get("amount", 0.0)` from `feat_dicts`, present in `compute_transaction_feature_dict` L246 even under v2.)*

### Behavioural Dimension Coverage Check (A–F)
- **A. Transaction Amount Behaviour:** Personal median (`amount_to_median_ratio`) and floored MAD z-score (`amount_mad_zscore`) **exist**. Customer historical mean, historical quantile rank (`p50/p75/p90/p95`), and short-vs-long amount baseline drift (`7d` vs `90d` avg ticket) are **missing**.
- **B. Beneficiary Behaviour:** `new_counterparties_ratio_30d` measures 30d window novelty vs pre-30d, and `enrichment.py` computes alert-window `new_counterparties_count`. **Target-transaction first-time beneficiary flag, beneficiary transaction frequency, beneficiary share/concentration (HHI / top-1 share), and sudden beneficiary mix shift are completely missing** from ML. (Because `new_counterparties_ratio_30d` only looks at `cps_30d` prior to `target_ts`, a brand-new beneficiary on `target_txn` itself is NOT even reflected in `target_txn`'s own feature vector!)
- **C. Geographic Behaviour:** Only binary `is_cross_border` exists in ML. **Previously used country, first-time destination country, historical country distribution/concentration, customer-specific cross-border frequency, and geographic shift are completely missing.**
- **D. Frequency Behaviour:** Raw `rolling_count_24h/7d/30d`, `velocity_txns_per_day`, and `velocity_ratio_24h_to_30d` (floored at `1.0` txn/day!) exist. **Note:** Flooring the denominator at `max(rate_30d_per_day, 1.0)` destroys sensitivity for low-frequency customers (Customer A at `2 txns/month = 0.067/day` has the same `1.0/day` denominator as someone making `30 txns/month`!). Inter-transaction interval median/MAD and long-term frequency baselines are **missing**.
- **E. Temporal Behaviour:** Raw `hour_sin`, `hour_cos`, `day_of_week`, and `dormancy_gap_days` exist. **Personal time-of-day deviation, weekend/weekday shift, seasonal pattern adjustment, and fast-vs-slow drift are missing.**
- **F. Financial Context:** `declared_income`, `customer_type`, `occupation`, and `current_balance` are stored in PostgreSQL and used by **`rules_engine`** (`AML-S01`, `AML-A01`) and **cohort routing** (`resolve_customer_cohort`), **not** as normalized customer-relative features inside `FEATURE_NAMES_V2` (e.g., `amount_to_declared_income_ratio` is absent from ML).

---

## Part 5 — Isolation Forest Audit (`ml/anomaly_detector.py`)

### Exact End-to-End Prediction Path
1. **Inputs (`analyze_transactions`, [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py#L242-L315)):**  
   Receives `transactions` (full customer lookback+alert window), `as_of_time`, `has_historical_baseline`, `alert_window_txn_ids`, `owned_account_ids`, and `customer_context`.
2. **Feature Extraction:** Calls `build_validated_feature_matrix(transactions, as_of_time=..., owned_account_ids=..., schema_version=self.schema_version)`. Validates `status` (settled only), excludes reversals and invalid/future timestamps (`dt > as_of_dt`), deduplicates `txn_id`, converts currencies via `convert_to_inr()`, and sorts chronologically.
3. **Segmentation:** `resolve_customer_cohort(customer_context, feat_dicts)` selects 1 of 4 cohorts (`L314`), picking `active_model = self.segment_models.get(cohort_name) or self.model` (`L322`).
4. **Cold-Start Gate (`L324-L387`):** If `len(X) < 5` OR `has_historical_baseline is False`, returns `DetectorStatus.PARTIAL` with conservative population-weighted score (`calibrate_ecdf_score * 0.40`, clamped `[0.05, 0.30]`) and emits at most `COLD_START_POPULATION_ANOMALY` (`Severity.LOW`). Does **not** call `PeerRobustScorer`.
5. **Mature Scoring (`L408-L493`):** For `active_indices` (transactions in `alert_window_txn_ids`):
   - `raw_s = active_model.decision_function(X)[idx]`
   - `if_norm = calibrate_ecdf_score(raw_s, cal_arr)` (piecewise ECDF mapping calibrated on clean `VAL` cohort scores in `ml/train_isoforest_v2.py` L38–68)
   - `peer_score, peer_drivers = self.peer_scorer.score_row(X[idx], cohort_name)`
   - Blended transaction score: `norm_s = round(0.60 * if_norm + 0.40 * peer_score, 4)` (`L434`)
   - Outlier flag (`L436-L438`): `is_mature_point = (idx >= 5) or bool(alert_window_txn_ids)`; `is_outlier = is_mature_point and ((pred == -1 and norm_s >= 0.64) or (norm_s >= 0.68))`
   - Final detector `normalized_score = max(normalized_scores)` across active alert-window transactions (`L494`).

### Key Findings & Subtle Defect Discovered
- **Can two customers making identical transactions get different scores?** **Only slightly** via `amount_to_median_ratio`, `amount_mad_zscore`, `rolling_count_*`, and `dormancy_gap_days`—and **not at all** on familiarity with beneficiary, country, channel, or hour-of-day.
- **Latent attribution fallback defect (`L439`):** If `peer_drivers` is ever empty on a `v2` (`21`-feature) run, `compute_feature_attributions` (`L99-L123`) loops over `FEATURE_NAMES` (`20` v1 names) instead of `self.feature_names`, which would misalign feature indices `1..19` against `FEATURE_NAMES_V2`. (In normal `isoforest_v2.pkl` execution, `peer_scorer` is non-None and returns 3 drivers, masking this bug.)
- **Immature bypass when `alert_window_txn_ids` is set (`L436`):** `is_mature_point = (idx >= 5) or bool(alert_window_txn_ids)` allows `idx < 5` transactions inside an alert window to trigger full outliers if `has_historical_baseline` wasn't `False` (e.g. unit/direct calls where `has_historical_baseline=None`).

---

## Part 6 — Historical Behaviour Profiling Audit (`backend/database.py` & `backend/enrichment.py`)

| Question | Verified Finding | Source Reference |
|---|---|---|
| 1. Is a customer behavioural profile persisted in PostgreSQL? | **No.** `Customer`, `KycRecord`, `Account`, `AccountOwnership`, `Transaction`, and `AlertRecord` store static master/KYC metadata only—no baseline table, EWMA state, or beneficiary/country counters exist. | [`backend/database.py`](file:///d:/Hackathon/HB/backend/database.py#L63-L200) |
| 2–4. Dynamic calculation vs incremental update? | **Calculated dynamically on every investigation** via full SQL scan of the customer's transactions (`build_investigation_context`). Not updated incrementally on txn ingestion. | [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py#L370-L497) |
| 5. Is current transaction excluded from its own baseline? | **Yes** in `ml/features.py` (`t_dt < effective_upper` and `history = sorted_txns[:idx]`) and in `enrichment.py` (`baseline_lookback_start <= dt < alert_start` strictly excludes `alert_window_txns`). | [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py#L149), [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py#L423-L426) |
| 6. Can future transactions leak into historical calculations? | **Prevented in ML and customer enrichment, partial gap on 3-hop network when `window_end is None`:** `ml/features.py` excludes `dt > as_of_dt`; `enrichment.py` filters `dt <= reference_end` on customer txns (`L392`), **but** only filters `Transaction.timestamp <= reference_end` on 3-hop queries when `window_end is not None` (`L534-535`). | [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py#L343-L344), [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py#L392,L534-L535) |
| 7–8. New & inactive customers handled? | **Yes explicitly:** `has_historical_baseline = (prior_txn_count >= 5) and (prior_history_span_days >= 21)` (`enrichment.py` L435). Dormancy gaps are measured by `AML-S05` (full lookback) and `dormancy_gap_days` (`ml/features.py` L239–243). | [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py#L427-L435), [`rag_pipeline/rule_engine.py`](file:///d:/Hackathon/HB/rag_pipeline/rule_engine.py#L386-L418) |
| 9–10. Fast vs slow baselines / gradual drift? | **Missing.** `enrichment.py` uses a single flat monthly deposit average (`historical_avg`); `ml/features.py` only compares 24h/7d vs 30d. No 90d–180d slow baseline, EWMA, CUSUM, or drift detector exists. | [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py#L449-L454) |

---

## Part 7 — Risk Aggregation Audit (`detection/aggregator.py`, `detection/policy.py`, `detection/service.py`)

- **Weighted Composite Formula:** `0.35 * rules_engine + 0.25 * isolation_forest + 0.40 * graph_detector`, renormalized over active weights when any detector is `FAILED` or `INSUFFICIENT_DATA` (`detection/aggregator.py` L13–17, L67–133).
- **Correlation / Double-Counting Controls:** Applies explicit bounded penalty (`overlap_penalty <= 0.08`, L102–122) for known multi-detector overlaps (Structuring, Cross-Border/Pass-Through, Dormancy, Counterparty Surge, Tri-detector volume/velocity).
  - *Gap noted:* `PeerRobustScorer` (`0.40` inside IF's `0.25` = `0.10` effective weight) and `IsolationForest` both read `x_vec`; there is no deduplication between `AML-009` (historical deposit deviation) and `BEHAVIORAL_OUTLIER` if `graph_codes` is empty (`L118` requires `and graph_codes`).
- **Non-Suppression Check (Critical Requirement):**
  - **Behavioural familiarity does NOT suppress sanctions, statutory controls, rules, or graph findings.** `isolation_forest` contributes at most `0.25` to composite score and cannot veto `rules_engine` or `graph_detector` findings.
  - `AmlPolicyEngine` (`detection/policy.py` L90–127) cleanly separates `STATUTORY_REPORTING_CONDITION` (CTR/CBWTR), `KYC_REVIEW`, `INSUFFICIENT_DATA`, `NOT_APPLICABLE`, and unconfirmed `AML-S04F` fuzzy hits from `SAR_DRAFT_ELIGIBLE`.
  - Confirmed sanctions (`AML-S04`), critical rule/graph findings, or `composite >= 0.50` / `>= 2` high/critical rules or graph patterns trigger `SAR_DRAFT_ELIGIBLE` regardless of low ML scores.
- **Evidence Ledger & Provenance:** Every `AnalysisRunRecord` preserves `snapshot_hash`, `rules_version`, `rules_hash`, `feature_schema_version`, `model_versions`, per-detector `DetectionFinding` lists with verified `evidence_txns`, `flow_matching`, and `data_completeness`, recorded to hash-chained `audit_ledger` (`detection/service.py` L172–230).

---

## Part 8 — Behavioural Intelligence Gap Analysis

| Capability | Classification | Evidence & Current Behaviour |
|---|---|---|
| Ownership-aware inflow/outflow & FX normalization | **IMPLEMENTED** | `classify_customer_direction` & `convert_to_inr` in `backend/enrichment.py` & `ml/features.py` |
| Strict pre-window baseline adequacy (`>=5` txns, `>=21` days) | **IMPLEMENTED** | `backend/enrichment.py` L423–435 |
| Coarse customer deposit deviation & new-CP count rules (`AML-009`, `AML-010`) | **IMPLEMENTED** | `backend/enrichment.py` L484–496; `rag_pipeline/rule_engine.py` |
| Cohort-level robust scoring (`PeerRobustScorer`) | **IMPLEMENTED** | `ml/peer_scorer.py` L66–154 (segment-level only) |
| Personal amount median & floored MAD z-score | **IMPLEMENTED** | `ml/features.py` L154–164 |
| Personal frequency baseline & velocity vs own history | **PARTIALLY IMPLEMENTED** | `velocity_ratio_24h_to_30d` floored at `1.0` txn/day (`ml/features.py` L198), blinding low-frequency accounts |
| Target-transaction beneficiary familiarity, frequency & concentration | **MISSING** | `new_counterparties_ratio_30d` ignores `target_txn`'s own recipient/sender; no beneficiary share/HHI |
| Country familiarity, new-country novelty & geographic distribution | **MISSING** | Only binary `is_cross_border` exists (`ml/features.py` L225–228) |
| Channel & time-of-day deviation vs customer's own history | **MISSING** | Raw `hour_sin/cos`, `day_of_week`, `channel_diversity_30d` only |
| Personal-to-peer empirical shrinkage (`n / (n + k)`) | **MISSING** | Cold-start binary cut at `len(X) < 5` or `has_historical_baseline is False`; zero continuous shrinkage |
| Fast-vs-slow behavioural baselines / drift detection | **MISSING** | No 7d/30d vs 90d–180d EWMA or shift tracking |
| Persistent or materialized customer behavioural profile store | **MISSING** | Recomputed per-request from raw `transactions` table |
| Multi-dimensional behavioural explanation output | **MISSING** | Collapsed into a single `BEHAVIORAL_OUTLIER` scalar score (`norm_s`) with generic top-3 feature drivers |

---

## Part 9 — Architecture Recommendation

### Evaluation of Candidate Options
- **Option D (Autoencoder) / Option E (LSTM/Sequence Model): NOT RECOMMENDED.** With only `50` synthetic suspicious customers across `2` archetypes and `90`-day histories (`4`–`85` txns/customer), deep reconstruction or sequence models risk memorizing synthetic templates, degrade under sparse histories, and obscure examiner-auditable AML reasons.
- **Option F — Recommended Direction: Combine a Point-in-Time Customer Behavioural Profiling Layer (B) + Customer-Relative Features in `isoforest-v2` (C) + Shrinkage Integration in `PeerRobustScorer` (A).**

### Concrete Target Design (Grounded in Existing Data & Pipeline)
1. **Dynamic / Cacheable `CustomerBehaviourProfile` Computed Point-in-Time (`t_dt < target_ts`):**
   - **Continuous baselines with personal-to-peer shrinkage (`w = n / (n + k)`):** Apply shrinkage *only* to scale-compatible continuous metrics (log-INR amount median/MAD, log daily/weekly frequency, inter-transaction interval median):  
     `blended_loc = w * personal_loc + (1 - w) * peer_cohort_loc`  
     *(Do **not** apply arithmetic `w * p + (1-w) * q` blending to arbitrary categorical IDs.)*
   - **Categorical familiarity via Empirical Dirichlet / Laplace Smoothing (per customer):**
     - `beneficiary_novelty`: `1.0` if target counterparty count in prior history == `0`, else smoothed `1 - (cp_count + alpha_0) / (n + K * alpha_0)` + `beneficiary_hhi` concentration.
     - `country_novelty`: `1.0` if target destination country has `0` prior occurrences for this customer (regardless of `is_cross_border`), decaying smoothly as prior cross-border history to that same country grows.
     - `channel_novelty`: novelty of target transaction channel relative to customer's prior channel distribution.
   - **Fast vs Slow Baseline Drift:** Compare 14d–30d fast EWMA/median against 90d–180d slow baseline (ratio & MAD shift) without requiring an LSTM.
2. **Multi-Dimensional Behavioural Evidence Object (Not One Opaque Score):**  
   Emit explicit sub-scores (`amount_deviation`, `frequency_deviation`, `beneficiary_novelty`, `country_novelty`, `channel_novelty`, `temporal_deviation`, `dormancy_change`, `drift_signal`) and interaction tags (e.g., `UNUSUAL_AMOUNT_FAMILIAR_BENEFICIARY` for Customer A vs `UNUSUAL_AMOUNT_NEW_CP_NEW_COUNTRY_BURST` for Customer B), while preserving the strict **non-suppression guardrail** over rules, sanctions, and graph detections.

---

## Part 10 — Evaluation and Data Quality Audit

### Audit of Existing Synthetic Data & Methodology
1. **Positive Scenario Scarcity in `cohort_v2.py` TEST Split:**  
   [`evaluation/dataset_v2_manifest.json`](file:///d:/Hackathon/HB/evaluation/dataset_v2_manifest.json) confirms `TEST` has **`126` customers**: `118` benign and **only `8` suspicious** (`4` `SUSPICIOUS_STRUCTURING_SMURFING` + `4` `SUSPICIOUS_LAYERING_PASS_THROUGH`). With `n_pos = 8`, every single missed or caught case shifts Recall by `±12.5 pp`, creating high statistical uncertainty and risk of overfitting to 2 synthetic burst templates (all suspicious cases occur in days `76`–`86` after calm baselines).
2. **Missing Realistic Behavioural Test Scenarios in `cohort_v2.py`:**  
   Inspecting [`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py#L112-L248) confirms:
   - **Present:** Salaried recurring + rent (`SALARIED_RETAIL`), micro-UPI (`MICRO_UPI_RETAIL`), seasonal SME (`SEASONAL_SME_RETAIL`), PG settlements (`PAYMENT_GATEWAY_MERCHANT`), payroll (`CORPORATE_PAYROLL_TREASURY`), regular FX trader (`IMPORT_EXPORT_TRADER`), cold-start (`COLD_START_BENIGN`), structuring (`SUSPICIOUS_STRUCTURING_SMURFING`), layering (`SUSPICIOUS_LAYERING_PASS_THROUGH`).
   - **Missing (needed to validate behavioural profiling):** Emergency high-value transfer to a familiar beneficiary (**Customer A**), domestic-to-international + new beneficiary + burst (**Customer B**), gradual amount escalation drift, familiar beneficiary used for suspicious onward layering, legitimate income jump / property sale, and return-after-dormancy benign cases.
3. **Evaluator Mismatch (`evaluation/evaluator.py` & `scripts/multi_seed_evaluation.py`):**  
   `evaluation/evaluator.py` (`L14, L35`) still imports `extract_transaction_features` (v1 20-feature schema) rather than `extract_transaction_features_v2`, and `scripts/multi_seed_evaluation.py` (`L15, L29`) benchmarks `evaluation/synthetic_generator.py` (`normal_accounts_count=20`) rather than `cohort_v2.py`.
4. **Recommended Paired Evaluation Protocol (Baseline A vs Candidate B):**  
   Run **Baseline A** (current `MultiDetectorService` + `isoforest-v2` + `PeerRobustScorer`) and **Candidate B** (Baseline A + Customer Behavioural Profiling Layer) over identical customer-disjoint, multi-seed (`>= 5` seeds), out-of-time histories expanded with the missing paired Customer A / Customer B / drift scenarios, measuring: additional suspicious cases detected, Customer A false-escalation rate vs Customer B recall, alerts per `1,000` customers, precision/recall/F1, latency per investigation, and per-dimension explanation accuracy. *All synthetic results must be reported strictly as development benchmarks, never production performance.*

---

## Part 11 — Prioritised Roadmap

- **P0 — Correctness, Safety & Leakage:**
  1. Enforce `Transaction.timestamp <= reference_end` on 3-hop `enrichment.py` network queries even when `window_end is None` (`L534-535`), preventing future third-party transactions from leaking into ego-networks.
  2. Fix `compute_feature_attributions` in `ml/anomaly_detector.py` (`L110, L439`) to iterate `self.feature_names` instead of hardcoded v1 `FEATURE_NAMES`.
  3. Tighten `is_mature_point` in `ml/anomaly_detector.py` (`L436`) so `alert_window_txn_ids` alone cannot bypass `idx >= 5` maturity gating when prior baseline is absent.
  4. Update `evaluation/evaluator.py` (`L14, L35`) to check v2 `2026.4` schema rather than v1.
- **P1 — Highest-Value Behavioural Intelligence (B + C + A):**
  1. Build a point-in-time `CustomerBehaviourProfiler` computing personal robust baselines (`log_amount` median/MAD, personal daily frequency median/MAD without the `1.0/day` floor, inter-transaction intervals, 14d-vs-90d drift) with `n / (n + k)` shrinkage to `PeerRobustScorer` cohort priors.
  2. Add categorical novelty & concentration features (`target_is_new_beneficiary`, `target_beneficiary_freq_ratio`, `beneficiary_hhi`, `target_is_new_country`, `target_country_freq_ratio`, `target_is_new_channel`, `personal_hour_deviation`).
  3. Emit multi-dimensional behavioural evidence + interaction tags (`UNUSUAL_AMOUNT_FAMILIAR_BENEFICIARY`, `NEW_CP_AND_NEW_COUNTRY_SURGE`) into `AnalysisRunRecord` while preserving strict non-suppression of rules/sanctions/graph.
- **P2 — Evaluation & Synthetic Data Improvements:**
  1. Expand `cohort_v2.py` with paired Customer A/B scenarios, gradual drift, legitimate income jumps, and benign dormancy returns (increasing `TEST` suspicious diversity beyond `n=8` / `2` archetypes).
  2. Run multi-seed paired Baseline A vs Candidate B benchmarks and report alerts per `1,000` customers.
- **P3 — Future Advanced ML Research (Deferred Until Real Labeled Data Exists):**
  - Evaluate sequence models / graph embeddings only after institution-specific labeled alert history and persistent feature store infrastructure exist.

---

## Part 12 — Key Evidence & Source References

| Area | File & Symbol | Lines | Key Observation |
|---|---|---|---|
| Cohort Scorer | [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py) :: `PeerRobustScorer.fit`, `score_row` | `83–154` | Cohort-only `median`/`scale`; no customer history `n` or shrinkage; `p95`/`p99` stored but unused |
| Cohort Routing | [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py) :: `resolve_customer_cohort` | `23–63` | 4-cohort deterministic routing from profile + 30d median ticket/velocity |
| ML Features | [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py) :: `compute_transaction_feature_dict` | `113–273` | `17/21` features not normalized to customer history; `velocity_ratio_24h_to_30d` floored at `1.0/day`; binary `is_cross_border`; `new_counterparties_ratio_30d` misses target txn |
| Temporal Cutoff | [`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py) :: `build_validated_feature_matrix` | `326–358` | Strictly excludes `dt > as_of_dt`, non-settled, reversals, invalid timestamps |
| IF Inference | [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py) :: `analyze_transactions` | `242–517` | `0.60 * if_norm + 0.40 * peer_score`; cold-start exits `L324–387`; attribution fallback `L110,L439` uses v1 `FEATURE_NAMES` |
| DB Schema | [`backend/database.py`](file:///d:/Hackathon/HB/backend/database.py) :: `Customer`..`AlertRecord` | `63–200` | No persisted customer behavioural profile table |
| Enrichment | [`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py) :: `build_investigation_context` | `370–647` | Dynamic `historical_avg`, `deviation_percent`, `prior_counterparties`; 3-hop `reference_end` cutoff gated on `window_end is not None` (`L534`) |
| Risk Aggregation | [`detection/aggregator.py`](file:///d:/Hackathon/HB/detection/aggregator.py) :: `HybridRiskAggregator.aggregate` | `42–150` | `0.35 / 0.25 / 0.40` weights, `<= 0.08` overlap cap, safe renormalization |
| Policy Engine | [`detection/policy.py`](file:///d:/Hackathon/HB/detection/policy.py) :: `AmlPolicyEngine.evaluate` | `27–165` | Non-suppression of sanctions/statutory/graph/rules; separates `STATUTORY_REPORTING_CONDITION` |
| Synthetic Data | [`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py) :: `_generate_customer_series` | `85–259` | 10 cohorts, only 2 suspicious archetypes (`8` suspicious in `TEST`), missing Customer A/B paired cases |
