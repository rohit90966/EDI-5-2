# Detection, Machine Learning, Graph & Policy Engine

## 1. Data Contracts (`detection/contracts.py`)

All detection subsystems communicate through strict Pydantic v2 models:
- **Enums:**
  - `DetectorStatus`: `COMPLETE`, `PARTIAL`, `FAILED`, `INSUFFICIENT_DATA`, `SKIPPED`
  - `Severity`: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
  - `PolicyAction`: `NO_ADDITIONAL_REVIEW_TRIGGERED`, `ANALYST_REVIEW_REQUIRED`, `ENHANCED_REVIEW_REQUIRED`, `INSUFFICIENT_DATA`, `ANALYSIS_INCOMPLETE`, `SAR_DRAFT_ELIGIBLE`
- **Core Models:**
  - `DetectionFinding`: Normalized finding (`score` in `[0.0, 1.0]`, `raw_score`, `finding_code`, `typology`, `reason_code`, `evidence_txns`, `evidence_entities`, `computed_features`, `graph_path`, `safe_evidence_summary`).
  - `DetectorExecutionResult`: Per-detector output (`status`, `normalized_score`, `weight`, `score_contribution`, `findings`, `execution_time_ms`, `caveats`).
  - `AnalysisSnapshot`: Frozen input state with `snapshot_hash`.
  - `CompositeScoreResult`: Aggregated score, `risk_tier`, `overall_status`, `data_quality_warnings`, `reason_codes`, `config_hash`.
  - `PolicyDecision` & `AnalysisRunRecord`: Complete persisted run record.

---

## 2. Deterministic Snapshot (`detection/snapshot.py`)

`create_analysis_snapshot()` creates a reproducible input snapshot before any detector runs:
- Extracts `enrichment["transactions"]` (or `raw_transactions`).
- Normalizes each transaction (`txn_id`, `account_id`, `amount` rounded to 2 decimals, lowercase `txn_type`, uppercase `country`, `timestamp`, `counterparty`).
- Sorts deterministically by `(timestamp, txn_id)`.
- Computes `snapshot_hash = SHA256(canonical_json(payload_for_hashing))` over `customer_id`, `as_of_time`, `time_window_days`, `customer_profile`, and `transactions`.

---

## 3. Orchestration (`detection/service.py`)

`MultiDetectorService.run_analysis()` executes the three detectors independently:
1. **Snapshot:** Calls `create_analysis_snapshot()`.
2. **Detector A (`RulesEngineDetector`):** Evaluates `rules.yaml` on `alert_for_rules`.
3. **Detector B (`IsolationForestDetector`):** Instantiates a fresh `IsolationForestDetector` per case (preventing small-sample fit leakage across independent cases) and runs `analyze_transactions(transactions, as_of_time=snapshot.as_of_time)`.
4. **Detector C (`GraphLaunderingDetector`):** Runs `analyze(graph_transactions)` using the 2-hop `network_transactions` when available.
5. **Aggregation & Policy:** Passes all three `DetectorExecutionResult` objects to `HybridRiskAggregator.aggregate()`, then to `AmlPolicyEngine.evaluate()`.
6. **Audit:** Appends a `DETECTION_RUN_COMPLETED` block to `audit_ledger`.

---

## 4. Deterministic Rules Adapter (`detection/rules_adapter.py` & `rules.yaml`)

`RulesEngineDetector` wraps `rag_pipeline.rule_engine.evaluate_rules()` and `calculate_risk_score()`:
- Computes `rules_hash` (SHA-256 of `rules.yaml`) and `rules_version` for reproducibility.
- Maps each triggered rule block to a `DetectionFinding` with severity thresholds: `>= 0.90` `CRITICAL`, `>= 0.75` `HIGH`, `>= 0.50` `MEDIUM`, else `LOW`.
- Attaches rule-specific `evidence_txns` (e.g., high-risk country transactions for `AML-006`, amounts `>= 1,000,000` for `AML-004`).
- **Weight:** `0.35`.

### Configured Rules in `rules.yaml`
| Rule ID | Name | Condition / Threshold | Confidence | Regulation |
| :--- | :--- | :--- | :--- | :--- |
| `AML-001` | Structuring / Smurfing | `txn.transaction_count > 20` | `scaled_cap` (mult `0.5`, cap `0.95`) | FIU-IND Guideline Section 3.2 |
| `AML-002` | High Velocity Transactions | `derived.txn_per_day > 5` | `scaled_cap` (mult `0.6`, cap `0.95`) | RBI AML Guidelines - Velocity Check |
| `AML-003` | Below Threshold Structuring | `derived.avg_amount` in `(0.7 * 1M, 1M)` | `0.88` | PMLA 2002 - Structuring Definition |
| `AML-004` | Large Value Transaction | `txn.total_amount > 1,000,000` | `scaled_cap` (mult `0.16`, cap `0.95`) | RBI Master Direction 2023 - CTR Filing |
| `AML-005` | Profile Inconsistency | `txn.total_amount > derived.expected_max` | `0.82` | PMLA KYC Guidelines |
| `AML-006` | High Risk Jurisdiction Transfer | `derived.destination` in `high_risk_countries` | `0.91` | FATF High Risk Jurisdictions 2024 |
| `AML-007` | Rapid Fund Movement / Layering | `time_window_days <= 3` & non-empty destination | `0.87` | FATF Recommendation 16 |
| `AML-008` | Deposit Aggregation Then Transfer | Pattern substring match | `0.85` | FATF Typology Report 2023 |
| `AML-009` | Round Tripping | Pattern contains `"round trip"` | `0.90` | FATF Typology Report 2023 |
| `AML-010` | Cash Intensive Activity | Pattern contains `"cash deposit"` | `0.75` | FATF Typology Report 2023 |
| `AML-011` | Multi Account Layering | Pattern contains `"multiple accounts"` | `0.83` | FATF Typology Report 2023 |
| `AML-012` | Confirmed Structuring Pattern | Pattern contains `"structuring"` | `0.92` | FATF Typology Report 2023 |
| `AML-013` | Account Type Mismatch | `account_type == "Savings"` & `count > 15` | `0.78` | RBI KYC Master Direction |

---

## 5. Behavioral Anomaly Detection (`ml/features.py` & `ml/anomaly_detector.py`)

### Leakage-Free Feature Engineering (`ml/features.py`)
`extract_transaction_features()` computes **16 features** (`FEATURE_SCHEMA_VERSION = "2026.1"`) for each transaction using **strictly prior** transactions (`timestamp < target_ts`) to guarantee zero future leakage:
1. `amount`, `amount_to_median_ratio`, `amount_mad_zscore` (using `1.4826 * MAD`; cold-start fallback `median=5000`, `mad=2000`)
2. Rolling counts and sums: `rolling_count_24h`, `rolling_amount_24h`, `rolling_count_7d`, `rolling_amount_7d`, `rolling_count_30d`, `rolling_amount_30d`
3. Counterparty dynamics: `unique_counterparties_30d`, `new_counterparties_ratio_30d`
4. Velocity & temporal: `velocity_txns_per_day`, `hour_sin`, `hour_cos`, `day_of_week`
5. Flow balance: `inflow_outflow_ratio`

### Isolation Forest (`ml/anomaly_detector.py`)
- **Model:** `sklearn.ensemble.IsolationForest(n_estimators=100, contamination=0.05, random_state=42)`.
- **Edge Cases:**
  - `0` transactions -> `DetectorStatus.INSUFFICIENT_DATA`.
  - `< 5` transactions -> `DetectorStatus.PARTIAL` (normalized score `0.1`).
  - **Anti-Self-Masking:** If `< 50` transactions form a homogeneous high-value burst (`amt_cv < 0.25` and `amt_mean >= 25000.0`), fits on `_build_reference_baseline_cohort()` (60 normal retail samples) + `X` so identical structuring deposits do not mask each other.
- **Scoring & Attribution:**
  - Maps `decision_function` via `sigmoid_normalize(raw) = 1 / (1 + exp(10 * raw))`.
  - Flags a transaction if `pred == -1`, `norm_s >= 0.65`, or `|amount_mad_zscore| >= 5.0`.
  - `compute_feature_attributions()` ranks the top 3 features by robust Z-score against reference medians/MADs.
- **Weight:** `0.25`.

---

## 6. Graph Laundering Detector (`graph/graph_detector.py`)

`GraphLaunderingDetector` constructs a `networkx.MultiDiGraph` where `credit` edges flow `counterparty -> account_id` and `debit` edges flow `account_id -> counterparty`. Safety budgets (`max_transactions=1000`, `max_nodes=250`, `max_cycle_length=5`, `time_budget_sec=3.0`) prevent unbounded runtime, marking `DetectorStatus.PARTIAL` if exceeded.

Three topological motifs are detected:
1. **Rapid Pass-Through (`RAPID_PASS_THROUGH`, score `0.88` / `0.87`, `HIGH`):**
   - *Direct 1-to-1:* Outbound debit within `pass_through_hours` (`72h`) with `out_amt / in_amt >= 0.75`.
   - *Windowed Split/Aggregation:* Within `72h` (`sum_in >= 250,000` and `0.80 <= sum_out / sum_in <= 1.15`), classifies `ONE_TO_MANY_SPLIT_DISSIPATION`, `MANY_TO_ONE_SMURF_AGGREGATION`, or `MULTI_HOP_CONDUIT_FLOW`.
2. **Circular Funds Flow (`CIRCULAR_FUNDS_FLOW`, score `0.95`, `CRITICAL`):**
   - Inspects strongly connected components (`len(scc) >= 3`) using `nx.simple_cycles` up to length `5`.
   - `_find_causal_flow_conserving_cycle()` verifies a rotation of the cycle admits **time-respecting edges** (`t(e_0) <= t(e_1) <= ... <= t(e_{k-1})`), total duration `<= 168h`, and flow conservation `min(amt) / max(amt) >= 0.50`.
3. **Fan-In / Fan-Out Hub (`FAN_IN_FAN_OUT_HUB`, score `0.89`, `HIGH`):**
   - Flags nodes with `in_degree >= 3` and `out_degree >= 3` as money mule aggregation hubs.
- **Weight:** `0.40`.

---

## 7. Hybrid Risk Aggregator & AML Policy (`detection/aggregator.py` & `detection/policy.py`)

### `HybridRiskAggregator`
- **Default Weights:** `rules_engine: 0.35`, `isolation_forest: 0.25`, `graph_detector: 0.40` (validated to sum to `1.0 ± 0.01`).
- **Missing/Failed Detector Handling:** Never treats `FAILED` or `INSUFFICIENT_DATA` detectors as `0.0`. Instead, re-normalizes `effective_score / active_weight_sum` across completed detectors and downgrades `overall_status` to `PARTIAL`, `FAILED`, or `INSUFFICIENT_DATA` with explicit `data_quality_warnings`.
- **Risk Tiers:** `>= 0.75` `CRITICAL`, `>= 0.50` `HIGH`, `>= 0.25` `MEDIUM`, `< 0.25` `LOW`.

### `AmlPolicyEngine`
Evaluates `CompositeScoreResult` and `findings` in strict priority order:
1. `FAILED` -> `ANALYSIS_INCOMPLETE` (`is_sar_draft_eligible=False`, `requires_analyst_review=True`).
2. `INSUFFICIENT_DATA` -> `INSUFFICIENT_DATA` (`is_sar_draft_eligible=False`, `requires_analyst_review=False`).
3. Any `CRITICAL` finding, `composite_score >= 0.50`, or `>= 2` rule findings -> `SAR_DRAFT_ELIGIBLE` (`is_sar_draft_eligible=True`, escalation `ENHANCED` if `CRITICAL` or `score >= 0.75`, else `STANDARD`).
4. `composite_score >= 0.25`, any finding, or `PARTIAL` status -> `ANALYST_REVIEW_REQUIRED` (`is_sar_draft_eligible=False`, `requires_analyst_review=True`).
5. Otherwise -> `NO_ADDITIONAL_REVIEW_TRIGGERED`.
