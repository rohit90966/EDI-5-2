# Deep Investigation of `NEG_15_SEASONAL_BIZ` & Detector Observability (`docs/AML_NEG15_DEEP_INVESTIGATION.md`)

**Baseline Run Investigated:** `9A07D7` (`NEG_15_SEASONAL_BIZ` = `0.4736 MEDIUM / ANALYST_REVIEW_REQUIRED`)  
**Post-Fix Validation Run:** `A9E1A0` (`NEG_15_SEASONAL_BIZ` = `0.075 LOW / ANALYST_REVIEW_REQUIRED`, `0` false findings)

---

## 1. Investigation of `NEG_15_SEASONAL_BIZ`

**Scenario Inputs:** `22` legitimate electronic (`UPI`) seasonal retail receipts of `₹35,000` each (`₹770,000` total inflow) across `10` days (`2026-12-01` to `2026-12-10`), `0` outgoing transactions, `customer_type="BUSINESS"`, `occupation="Business"`, `declared_income=₹400,000/month`.

### A. Root Cause of `AML-010` (`rules_engine`: `0.81 * 0.35 = 0.2835`)
1. **Temporal Boundaries (`backend/enrichment.py`):**
   - `reference_end = 2026-12-10T07:26:12Z` (max settled timestamp).
   - `alert_start = reference_end - 7 days = 2026-12-03T07:26:12Z`.
   - **Investigation Window (`alert_window_transactions`, `18` txns):** `2026-12-03` .. `2026-12-10` (`EXT_RET_0..7`, `10..17`, `20..21`).
   - **Strictly Prior Transactions (`4` txns):** `2026-12-01` (`EXT_RET_9`, `EXT_RET_19`) and `2026-12-02` (`EXT_RET_8`, `EXT_RET_18`).
   - **Leakage Verification:** `prior_counterparties` (`dt < alert_start`) strictly excluded all `18` investigation-window transactions.
2. **Why Every Counterparty Appeared New & Why `has_historical_baseline` Was `True`:**
   - All `18` investigation-window counterparties were distinct retail customers from the `4` counterparties on days `1–2`.
   - `monthly_deposits[_month_key(dt)]` aggregated across **all `settled_lookback` deposits** (including the `18` investigation-window transactions!). Because all `22` transactions fell in `2026-12`, `observed_months_count` evaluated to `1`, setting `has_historical_baseline = True` even though only **2 days / 4 transactions** preceded `alert_start`.

### B. Root Cause of `BEHAVIORAL_OUTLIER` (`isolation_forest`: `0.7509 * 0.25 = 0.1877`)
1. **Two Drivers:**
   - **Transaction `0` (`2026-12-01`, `raw=-0.1104`, `calibrated=0.7509`, `HIGH`):** Had `0` prior transactions, producing `rolling_count_30d = 0.0` (`z=14.84` vs training median `22.0`), `unique_counterparties_30d = 0.0` (`z=10.0` vs median `15.0`), `rolling_amount_30d = 0.0`, `rolling_count_7d = 0.0`, and `inflow_outflow_ratio = 0.0`.
   - **Day-10 Transactions (e.g. `TXN_STU_D5A8D52577` / `TXN_STU_BE57BBCA9E`, `raw=-0.0165`, `calibrated=0.5410`, `MEDIUM`):** All 20 features: `amount=35000.0`, `amount_to_median_ratio=1.0`, `amount_mad_zscore=0.0`, `rolling_count_24h=3.0`, `rolling_amount_24h=105000.0` (`z=105000.0` vs median `0.0`), `rolling_count_7d=15.0`, `rolling_amount_7d=525000.0`, `rolling_count_30d=19.0`, `rolling_amount_30d=665000.0`, `unique_counterparties_30d=19.0`, `new_counterparties_ratio_30d=1.0`, `velocity_txns_per_day=2.1429` (`z=6.75`), `hour_sin=0.9304`, `hour_cos=-0.3665`, `day_of_week=3.0`, `inflow_outflow_ratio=2.0` (`z=20.86` vs median `0.2723`), `is_cross_border=0.0`, `cash_txn_ratio_30d=0.0`, `channel_diversity_30d=1.0`, `dormancy_gap_days=1.0`.
2. **Conclusion:** Because `has_historical_baseline` was erroneously `True`, `IsolationForestDetector` ran in full-confidence `COMPLETE` mode instead of conservative `PARTIAL` cold-start mode. The receipts were benign retail volume with insufficient prior history.

---

## 2. Historical-Baseline Adequacy Fix (`backend/enrichment.py` & `rag_pipeline/rule_engine.py`)

`has_historical_baseline` is now computed **strictly from settled transactions preceding `alert_start` (`lookback_start <= dt < alert_start`)**:
- `prior_txn_count >= 5` **AND** (`prior_history_span_days >= 21` **OR** `observed_prior_months >= 2`).
- `rag_pipeline/rule_engine.py` treats enrichment's `has_historical_baseline` as authoritative, with an identical pre-window fallback (`dt < max_ts - 7d`) for raw-only payloads.
- **Result on `NEG_15_SEASONAL_BIZ` (`A9E1A0`):** `prior_txn_count = 4`, `prior_history_span_days = 1`, `observed_prior_months = 1` -> `has_historical_baseline = False`. `rules_engine = 0.0`, `graph_detector = 0.0`, `isolation_forest = 0.30 (PARTIAL)`, composite = **`0.075` (`LOW`)**, `0` findings.

---

## 3. Detector Observability Fix (`backend/app.py` & `scripts/run_custom_studio_validation.py`)

- **Root Cause:** `backend/app.py::build_case_response()` returns the saved run under `response["latest_analysis_run"]`, whereas `scripts/run_custom_studio_validation.py` looked for `case_json.get("analysis_run")` and `evidence_pack.multi_detector_summary` omitted `detector_results` and `model_versions`.
- **Fix:** Added `detector_results`, `rules_version`, and `model_versions` to `evidence_pack.multi_detector_summary` in `backend/app.py`, and updated `scripts/run_custom_studio_validation.py` to read `latest_analysis_run` directly from `GET /investigations/{case_id}` and export `detector_telemetry` (`status`, `raw_score`, `normalized_score`, `weight`, `score_contribution`, `detector_version`, `caveats`, `error_message`, `finding_codes`) for every scenario.
- **Verification (`A9E1A0`):** `0 / 74` scenarios have null `detector_telemetry`, `rule_score`, `isolation_forest_score`, or `graph_score`.
