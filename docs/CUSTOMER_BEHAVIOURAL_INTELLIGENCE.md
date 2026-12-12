# Customer Behavioural Intelligence (`ml/customer_behavior_profiler.py`)

**Version:** `cbp-v1.0`  
**Status:** Implemented, Integrated, and Tested  

## 1. Purpose
`CustomerBehaviorProfiler` adds point-in-time, customer-specific behavioural intelligence to AML Sentinel without introducing a fourth weighted model or altering statutory/graph/rule thresholds. It distinguishes between transactions that are unusual *for a specific customer* and transactions that are routine for that customer's own history.

## 2. Point-in-Time Safety & Data Hygiene
Before computing any baseline, `_clean_prior_transactions()` in [`ml/customer_behavior_profiler.py`](file:///d:/Hackathon/HB/ml/customer_behavior_profiler.py):
- Deduplicates transactions by `txn_id`.
- Excludes non-settled (`FAILED`, `PENDING`, `CANCELLED`, `REJECTED`) and reversal transactions.
- Strictly excludes the target transaction (`tid != target_id`) and any transaction at or after the target timestamp (`t_dt < min(target_ts, as_of_dt)`).

## 3. Behavioural Dimensions
1. **Personal Amount Behaviour (`amount_deviation`)**: Personal median, MAD (with relative floor `0.20 * med` and absolute floor `INR 1,000`), p95, p99, IQR, and ratio-to-baseline in INR via `convert_to_inr()`.
2. **Personal Transaction Frequency (`frequency_deviation`)**: Personal daily rate (`n / max(span_days, 1)`), 24h and 7d burst ratios, and inter-transaction interval median/MAD in hours. Avoids clamping low-frequency customers to high minimum daily denominators.
3. **Beneficiary Familiarity & Concentration (`beneficiary_novelty`, `beneficiary_concentration`)**: Ownership-resolved counterparty normalization (`_normalize_beneficiary`), excluding internal own-account transfers, tracking first-time beneficiaries, prior frequency, top beneficiary share, and HHI.
4. **Geographic Familiarity (`country_novelty`)**: Direction-aware country resolution (`destination_country` for outflows, `origin_country` for inflows). Foreign transactions to a customer's established corridor are `LOW` novelty; new foreign corridors are `HIGH`.
5. **Channel & Circular Temporal Behaviour (`channel_novelty`, `temporal_deviation`, `dormancy_change`)**: Channel familiarity, circular hour-of-day mean and resultant concentration $R$, and dormancy gap (`DORMANT_GAP_DAYS = 45.0`).
6. **Sustained Behavioural Drift (`drift_signal`)**: Compares recent 21-day window (`>= 3` txns) against prior 21–90-day baseline (`>= 5` txns) across amount medians, frequency, and Total Variation Distance (TVD) on beneficiaries, countries, and channels. A single outlier never triggers sustained drift.
7. **Sparse-History Shrinkage (`history_quality`)**: Empirical-Bayes shrinkage `w = n / (n + 10.0)` toward `PeerRobustScorer` cohort priors, explicitly tagging `PERSONAL`, `SHRUNK`, `COHORT_ONLY`, or `INSUFFICIENT_DATA`.

## 4. Safety Invariant
`CustomerBehaviorProfiler` provides structured contextual evidence (`interaction_tags`, `supporting_statistics`, and per-dimension explanations) in `AnalysisRunRecord.behavioural_profile` and `evidence_pack["behavioural_profile"]`. Behavioural familiarity **never** suppresses sanctions, statutory reporting (`CTR`/`CBWTR`), rules, or graph findings.
