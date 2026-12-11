# AML Sentinel — Master Bug & Defect Register (`docs/AML_MASTER_BUG_REGISTER.md`)

**Audit Date:** 2026-12-11  
**Audit Mode:** Strictly Read-Only (zero source, DB, config, or model modifications)  
**Classification Discipline:** Every item below distinguishes **Confirmed Bug** (reproduced in code & live execution), **Architectural / ML Design Weakness**, **Security / RBAC Gap**, or **Observability / Benchmark Gap**.

---

## Summary Counts

| Category | CRITICAL | HIGH | MEDIUM | LOW | Total |
|---|---:|---:|---:|---:|---:|
| **Confirmed Functional / Algorithmic / Data Bugs** | 5 | 9 | 7 | 1 | **22** |
| **Security, Auth & RBAC Gaps** | 0 | 4 | 3 | 0 | **7** |
| **ML Training & Generalization Defects** | 2 | 3 | 1 | 0 | **6** |
| **Observability, Benchmark & Sync Gaps** | 0 | 3 | 4 | 2 | **9** |
| **Total Registered Issues** | **7** | **19** | **15** | **3** | **44** |

---

## Detailed Defect Register

### 1. Data Integrity & Database Context Bugs

#### `AUD-BUG-001` — Inbound Transfers Logged as Sender `debit` Underreport Customer Inflow as Zero
- **Severity:** **CRITICAL** (`Confirmed Bug`)
- **File & Function:** `backend/enrichment.py::build_investigation_context` (`L348, L384`)
- **Evidence & Actual Behaviour:** Queries transactions where `account_id IN account_ids OR from_account_id IN account_ids OR to_account_id IN account_ids`, then filters deposits/inflow solely with `str(t.txn_type).lower() == "credit"`. Verified live: sending `400,000 INR` from `ACC_RB -> ACC_RA` (`account_id="ACC_RB", txn_type="debit"`) yielded `alert_window_total_inflow = 0.0` for `ACC_RA`'s owner.
- **Expected Behaviour:** Derive inbound vs outbound direction relative to `customer_account_ids` (`to_account_id in acc_set` vs `from_account_id in acc_set`), falling back to `txn_type` only when endpoints are absent.
- **Downstream Impact:** Suppresses `income_multiple`, `deviation_percent`, and PDF `total_amount` whenever inter-customer transfers are stored under the sender's account row.
- **Recommended Correction:** Compute signed directional flows against `set(account_ids)`.
- **Required Regression Test:** `test_inter_customer_transfer_stored_as_sender_debit_counts_as_recipient_inflow`

#### `AUD-BUG-002` — `window_start` Mathematically Eliminates Prior Historical Baseline (`prior_txn_count = 0`)
- **Severity:** **CRITICAL** (`Confirmed Bug`)
- **File & Function:** `backend/enrichment.py::build_investigation_context` (`L323, L339, L360-374`)
- **Evidence & Actual Behaviour:** When `window_start` is provided (`1h`, `24h`, `7d`, `30d`, `CUSTOM` in Custom Studio), `L323` sets `lookback_start = window_start` and `L339` sets `alert_start = lookback_start`. Line `361` then filters `lookback_start <= dt < alert_start` (`window_start <= dt < window_start`), which is **mathematically empty**. Verified live: a customer with 6 prior transactions (`-50d..-25d`) evaluated with `window_start = t0 - 7d` returned `prior_txn_count = 0`, `has_historical_baseline = False`.
- **Expected Behaviour:** Anchor historical baseline evaluation (`prior_settled_pairs`) strictly to `[alert_start - baseline_lookback_days, alert_start)` independent of `window_start`.
- **Recommended Correction:** Separate `baseline_lookback_start` (`alert_start - lookback_days`) from `alert_start`.
- **Required Regression Test:** `test_custom_studio_window_start_preserves_prior_historical_baseline`

#### `AUD-BUG-003` — 3-Hop Ego-Network Query Leaks Future Transactions Past `window_end`
- **Severity:** **CRITICAL** (`Confirmed Bug`)
- **File & Function:** `backend/enrichment.py::build_investigation_context` (`L428-438`)
- **Evidence & Actual Behaviour:** `next_batch` filters `Transaction.timestamp >= lookback_start` with **no `<= reference_end` upper bound**. Verified live: running a historical `window_end = t0` investigation pulled `TMP_FUTURE` at `t0 + 15d` directly into `network_transactions` (graph & FIFO).
- **Expected Behaviour:** Temporal point-in-time isolation (`Transaction.timestamp <= reference_end`).
- **Recommended Correction:** Add `Transaction.timestamp <= reference_end` filter on every hop query and record explicit warnings if `.limit(1500)` truncates results.
- **Required Regression Test:** `test_point_in_time_window_end_excludes_future_hop_transactions`

#### `AUD-BUG-004` — Non-UUID `case_id` / `investigation_id` Crashes Endpoints with Unhandled 500
- **Severity:** **HIGH** (`Confirmed Bug`)
- **File & Function:** `backend/database.py::get_case` (`L520`), `list_analysis_runs`, `get_audit_events`; `backend/app.py` (`/cases/{case_id}*`, `/investigations/{investigation_id}*`)
- **Evidence & Actual Behaviour:** `cases.case_id` is typed PostgreSQL `UUID`. Sending `GET /cases/NONEXISTENT_CASE` raised unhandled `psycopg2.errors.InvalidTextRepresentation` (`HTTP 500`, reproduced via `TestClient`).
- **Expected Behaviour:** Return clean `HTTP 404` or `HTTP 422` validation error without exposing DB tracebacks.
- **Recommended Correction:** Parse/validate `UUID(case_id)` cleanly via FastAPI path type `uuid.UUID` or helper guard returning `None`/404.
- **Required Regression Test:** `test_non_uuid_case_id_returns_404_or_422_not_500`

#### `AUD-BUG-005` — Cross-Currency & Window Contamination in `monthly_deposits` / `historical_avg`
- **Severity:** **HIGH** (`Confirmed Bug`)
- **File & Function:** `backend/enrichment.py::build_investigation_context` (`L348-355, L376, L368-370`)
- **Actual Behaviour:** `monthly_deposits` sums raw `float(txn.amount)` across mixed currencies inside `settled_lookback` (which includes current `alert_window_txns`!), while `total_inflow_alert_window` restricts to `dominant_curr`. Also contaminates historical denominator with current-month spike.
- **Recommended Correction:** Use strictly pre-window transactions normalized to INR via `convert_to_inr()` for `historical_avg`.

#### `AUD-BUG-006` — Stranger 3-Hop Neighbor Accounts Missing `current_balance`/`opened_date` & Contaminating `accounts`
- **Severity:** **HIGH** (`Confirmed Bug`)
- **File & Function:** `backend/enrichment.py` (`L458-468, L486`) & `graph/graph_detector.py:1140-1148`
- **Actual Behaviour:** `enrichment["accounts"]` appends stranger neighbor `Account` rows (omitting `current_balance` and `opened_date`), and `GraphLaunderingDetector` treats `accounts` as customer-related accounts for `SHARED_BENEFICIAL_OWNERSHIP`!
- **Recommended Correction:** Keep `customer_accounts` strictly separate from `network_accounts`, populate `current_balance`/`opened_date` for neighbor accounts, and scope `SHARED_BENEFICIAL_OWNERSHIP` only to customer-owned/jointly-owned accounts.

#### `AUD-BUG-007` — Studio Transaction Validator Allows Mismatched `account_id` & Stale Update Country/Ref
- **Severity:** **MEDIUM** (`Confirmed Bug`)
- **File & Function:** `backend/scenario_studio.py` (`_prepare_transaction_row:343-363`, `update_studio_transaction:463-503`)
- **Actual Behaviour:** `_prepare_transaction_row` does not check `primary_acc_id in (from_acc, to_acc)`, silently setting wrong `txn_type`; `update_studio_transaction` omits syncing legacy `country` or validating `reference_id` uniqueness.

---

### 2. Rule Engine Bugs

#### `AUD-BUG-008` — Hardcoded `time_window_days: 7` Inflates Velocity 11x & Breaks `AML-007`
- **Severity:** **CRITICAL** (`Confirmed Bug`)
- **File & Function:** `backend/app.py::_execute_database_first_investigation` (`L786`) + `rag_pipeline/rule_engine.py::_build_context` (`L137`)
- **Evidence & Actual Behaviour:** `app.py:786` hardcodes `"time_window_days": 7`. `rule_engine.py:137` prefers `txn.get("time_window_days")` over computed `span_days`. Reproduced live: 40 benign transactions over **78 days** (`0.51 txn/day`) computed `40 / 7 = 5.71 txn/day`, falsely firing **`AML-002` (HIGH)**! Conversely, 2 rapid cross-border wires over 2 days get `time_window_days = 7 > 3`, breaking `AML-007`.
- **Recommended Correction:** Compute `time_window_days` from actual timestamp span (`span_days`) or requested `window_start`/`window_end`.

#### `AUD-BUG-009` — `AML-S05` (90d Dormancy), `AML-003` (30d 10L Structuring) & `AML-H01` Blind in 7d Alert Slice
- **Severity:** **CRITICAL** (`Confirmed Bug`)
- **File & Function:** `detection/service.py:89` -> `rag_pipeline/rule_engine.py::_extract_settled_transactions` (`L63-68, L311-334`)
- **Evidence & Actual Behaviour:** `service.py` passes `alert_window_transactions` (only last 7 days when `window_start is None`) as `raw_transactions`. Reproduced live: a customer inactive for 120 days who receives ₹450,000 today has only 1 transaction inside the 7-day window -> `len(ts_vals) == 1` -> `AML-S05` never fires (`rules_fired_on_7d_slice = []`)! Similarly splits across days 8–30 evade `AML-003` and `AML-H01`.
- **Recommended Correction:** Evaluate `AML-S05` against full lookback (`enrichment["transactions"]`) and scope `AML-003` / `AML-008` / `AML-H01` to 30-day calendar windows.

#### `AUD-BUG-010` — `AML-A02` Compares `opened_date` to Wall-Clock `datetime.now()` Instead of `reference_end`
- **Severity:** **HIGH** (`Confirmed Bug`)
- **File & Function:** `rag_pipeline/rule_engine.py::_build_context` (`L337, L382`)
- **Actual Behaviour:** `now_utc = datetime.now(timezone.utc)`; historical cases opened >90 days ago cannot trigger new-account spike monitoring even if the burst happened on day 5 after opening.

#### `AUD-BUG-011` — `AML-T01` Evaded by Multiple `partial_payment` Installments Exceeding Invoice Total
- **Severity:** **HIGH** (`Confirmed Bug`)
- **File & Function:** `rag_pipeline/rule_engine.py::_build_context` (`L392-411`)
- **Actual Behaviour:** Each transaction flagged `partial_payment: True` is individually skipped whenever `pay_inr <= inv_inr * 1.05`. Three ₹350,000 partial installments referencing one ₹400,000 invoice (`₹10.5L` = 262.5% overpayment) skip `AML-T01`.

#### `AUD-BUG-012` — `AML-K01` Skips Completely Missing KYC (`kyc_obj is None`)
- **Severity:** **MEDIUM** (`Confirmed Bug`)
- **File & Function:** `rag_pipeline/rule_engine.py::_build_context` (`L414-416`)
- **Actual Behaviour:** `kyc_unverified = bool(kyc_obj is not None and kyc_status_u in ("PENDING", "REJECTED", "FAILED"))`. When a customer has **no** KYC row at all (`MISSING`), `AML-K01` fails to trigger CDD remediation.

#### `AUD-BUG-013` — Single-Scalar `derived.destination` Priority Masks Co-Occurring Jurisdiction Risks
- **Severity:** **MEDIUM** (`Confirmed Bug`)
- **File & Function:** `rag_pipeline/rule_engine.py::_build_context` (`L160-172`)
- **Actual Behaviour:** If a customer sends both to `KE` (Grey) and `AE` (Offshore Corridor), `derived.destination` selects `KE`, masking `AML-G03` (`AE`), and vice-versa. Should use set/list membership (`destination_countries`).

#### `AUD-BUG-014` — Stale/Arbitrary Evidence Mapping in `rules_adapter.py` & Conflicting Severity Derivation
- **Severity:** **MEDIUM** (`Confirmed Bug`)
- **File & Function:** `detection/rules_adapter.py` (`_match_evidence_transactions:65,87-94,127,134,189`; `severity:285-289`)
- **Actual Behaviour:** `AML-001/002/013` return arbitrary `settled_txns[:25]`; `AML-S04`/`S04F` fall back to `settled_txns[:5]`; `AML-010` misses null `counterparty` (`to_account_id` transfers); `rules_adapter` discards YAML `severity` on non-statutory rules in favor of confidence bands (`AML-007` YAML `MEDIUM` becomes `HIGH`).

---

### 3. FIFO Flow Matching & Graph Detection Bugs

#### `AUD-BUG-015` — Greedy Non-Backtracking Cycle Edge Matcher Misses Valid Cycles
- **Severity:** **HIGH** (`Confirmed Bug`)
- **File & Function:** `graph/graph_detector.py::_find_causal_flow_conserving_cycle` (`L75-82`)
- **Evidence & Actual Behaviour:** Uses single `next(...)` at hops `1..k-1` without backtracking. Reproduced live (`hop2_cycle_miss`): Hop 2 (`B -> C`) having an earlier ₹5,000 tx + later ₹295,000 tx causes `CIRCULAR_FUNDS_FLOW` to be **completely missed**. Also skips 2-node ping-pong (`A -> B -> A`).

#### `AUD-BUG-016` — `SHARED_BENEFICIAL_OWNERSHIP` Mixes Stranger Accounts & Sums Unconverted Foreign Currencies
- **Severity:** **CRITICAL** (`Confirmed Bug`)
- **File & Function:** `graph/graph_detector.py::analyze` (`L1140-1148`)
- **Evidence & Actual Behaviour:** Sums raw `inter_vol = sum(float(t["amount"]))` without currency isolation (`100k INR + 60k JPY + 50k INR = 210k -> TRIGGERED`) across `enrichment["accounts"]` which includes stranger 3-hop neighbor accounts.

#### `AUD-BUG-017` — Graph `STRUCTURING` Unconverted Cross-Currency & `DORMANT_ACCOUNT_ACTIVATION` Ignores Explained Flag
- **Severity:** **HIGH** (`Confirmed Bug`)
- **File & Function:** `graph/graph_detector.py::analyze` (`L958, L969-979, L1028-1078`)
- **Actual Behaviour:** `STRUCTURING` compares raw `float(t["amount"])` against INR `[35k, 50k)` and `[700k, 1M)` bands without `convert_to_inr()`, and groups by `t["account_id"]` instead of sender/receiver resolution. `DORMANT_ACCOUNT_ACTIVATION` ignores `documented_explanation` metadata, firing `0.84` on verified FD maturities (`EXPLAINED_DORMANCY_GRAPH_VS_RULES` reproduced live).

#### `AUD-BUG-018` — FIFO Direct-Reference Pass Bypasses `max_window_hours` & Overstates `retained_amount`
- **Severity:** **MEDIUM** (`Confirmed Bug`)
- **File & Function:** `graph/flow_matcher.py::match_financial_flows` (`L114-149, L226`)
- **Evidence & Actual Behaviour:** Reproduced live: `DIRECT_REFERENCE_LINKED` matched across `240h` despite `max_window_hours = 72h`, and late post-window outflows (`500k` Day 10 on `500k` Day 0 inflow) report `retained_amount = 500,000.0` despite zero net ending balance.

#### `AUD-BUG-019` — Multi-Hop DFS Global Path Cap (`50`) Truncates Late Deep Chains; Commercial Hubs Lack Context Guard
- **Severity:** **MEDIUM** (`Design Weakness / Confirmed Bug`)
- **File & Function:** `graph/graph_detector.py` (`L290-399, L683-711`)
- **Actual Behaviour:** `candidate_chains` stops globally at `50` earliest chronological 3-hop paths before checking depth; `RAPID_PASS_THROUGH`, `POTENTIAL_MULE_NETWORK`, and `COLLECTION_DISTRIBUTION_HUB` inspect external `ACC_*` neighbors (`L292`) and lack commercial purpose/verified counterparty differentiation.

---

### 4. Isolation Forest ML Defects (`docs/AML_ISOLATION_FOREST_DEEP_AUDIT.md`)

| ID | Severity | Location & Summary | Verified Empirical Evidence |
|---|---|---|---|
| `AUD-ML-001` | **CRITICAL** | `ml/train_isoforest.py:28-96` pools 3 synthetic personas (`n=88` total!) without `customer_id`/`account_id` partitioning | `ref_medians` converged to `rolling_count_30d=22`, `unique_counterparties_30d=15 (MAD=0)`, `cash_txn_ratio_30d=0 (MAD=0)` -> normal micro-retail UPI triggers **38/40 false `BEHAVIORAL_OUTLIER` flags (`0.7079`)** |
| `AUD-ML-002` | **CRITICAL** | `ml/features.py:58,100-104` uses raw transaction amounts with zero `convert_to_inr()` FX normalization | `150,000 JPY` (~₹84k) triggers `0.7341` on 10/10 txns vs `₹27k` median; `$40,000 USD` (`₹33.6L`) looks near-median |
| `AUD-ML-003` | **HIGH** | `ml/anomaly_detector.py:335,339` forces `is_outlier=True` when `z_score >= 5.0` and `CRITICAL` when `z_score >= 10.0 & amt >= 50k` | Normal ₹55k monthly rent payment after ₹1.5k coffee spends produced `z_score = 71.90 -> CRITICAL (0.6806)` |
| `AUD-ML-004` | **HIGH** | `ml/anomaly_detector.py:382` takes `max(normalized_scores)` across full 365-day history + `L170` skips schema/hash verification before `pickle.load` + `detection/service.py:103` re-unpickles `.pkl` per call | Historical 10-month-old outlier permanently elevates today's score; repeated disk I/O per investigation |
| `AUD-ML-005` | **HIGH** | `ml/features.py:129-130` derives `inflow_outflow_ratio` blindly from `txn_type`, ignoring account ownership | Reversed ratio whenever inbound credits arrive as sender-logged `debit` rows |
| `AUD-ML-006` | **MEDIUM** | Cold-start `PARTIAL` (`0.05..0.30`) + `_build_reference_baseline_cohort` fallback | Forces `ANALYST_REVIEW_REQUIRED` downstream; legacy synthetic 4,500 INR fallback still exists if `use_managed_artifact=False` |

---

### 5. Aggregation, Policy & SAR Pipeline Bugs

- **`AUD-AGG-001` (`CRITICAL`):** `detection/policy.py:129` (`or status == DetectorStatus.PARTIAL or len(findings) > 0`) forces benign cold-start customers (`composite=0.025`, `risk_tier=LOW`, `0` findings) and statutory-only CTR/CDD cases into `ANALYST_REVIEW_REQUIRED`.
- **`AUD-AGG-002` (`HIGH`):** `detection/policy.py:108` escalates any `len(rule_findings) >= 2` to **`SAR_DRAFT_ELIGIBLE`** even for two `LOW`-severity rules totaling `composite_score = 0.0895`.
- **`AUD-AGG-003` (`HIGH`):** `detection/aggregator.py:111,127` reweights `rules` (`0.467`) and `graph` (`0.533`) when IF is `INSUFFICIENT_DATA`, applies narrow correlation penalties only on 4 rule-graph pairs, and can label a failed-detector run `CRITICAL` while policy says `MANUAL_REVIEW_REQUIRED`.
- **`AUD-SAR-001` (`HIGH`):** `backend/app.py:401-403, 285-306` calls `enrich_narrative_with_pii` and immediately runs `_sanitise_narrative_text`, stripping reinserted identity fields; meanwhile `mask_alert` (`pipeline_service.py:137-141`) leaves nested PII inside `masked_alert["enrichment"]`.
- **`AUD-SAR-002` (`MEDIUM`):** `rag_pipeline/pipeline_service.py:426-451` raises on Groq `429 rate_limit_exceeded` (`SAR_GENERATION_FAILED`) without invoking `_build_deterministic_fallback_narrative()` (`L464`, currently only triggered on malformed JSON!); `pipeline_service.py` vs `sar_safety.py` conflict on 500 vs 600 word caps.

---

### 6. Security, Concurrency, API, Observability & Benchmark Gaps

- **`AUD-SEC-001` (`HIGH`):** `backend/app.py:140` falls back to ephemeral `secrets.token_hex(32)` JWT secret if unset (no production guard); `L155-171` enables default `"password123"` credentials outside development mode; `audit/ledger.py:102` has default HMAC secret.
- **`AUD-SEC-002` (`HIGH`):** `POST /cases/{id}/review` (`app.py:1473`) and `POST /demo/reset` (`L1181`) permit `"analyst"` role, and `GET /cases/{id}/export/pdf` (`L1545`) permits any role (no manager/admin four-eyes gate; no record-level ACL).
- **`AUD-REL-001` (`HIGH`):** Non-atomic cross-DB commits (`app.py:797-954`, `scenario_studio.py:416-428`); `audit/ledger.py:134-165` relies on single-process `threading.Lock` and `LIMIT 1 FOR UPDATE` under `READ COMMITTED` and silently swallows query exceptions into `_in_memory_ledger`.
- **`AUD-OBS-001` (`HIGH`):** `backend/database.py:372-387, 553-583` (`analysis_runs`) omits `rules_version`, `rules_hash`, `model_versions`, `flow_matching`, `as_of_time` -> **`model_versions` null in 74/74 scenarios** in `A9E1A0` JSON.
- **`AUD-EVAL-001` (`HIGH`):** `data_generator/benchmark.py:110-124` bypasses `RulesEngineDetector` and uses stale weights `(0.35, 0.35, 0.30)`. `scripts/run_custom_studio_validation.py:1052` checks non-existent `matched_pass_through_amount` (`fifo_conserved` vacuously `True`) and masks `ANALYST_REVIEW_REQUIRED` false positives.
- **`AUD-FE-001` (`MEDIUM`):** Root `index.html` points to stale `v=5` vs `frontend/index.html` `v=6`; `frontend/api.js` omits `Content-Type: application/json` on newer POST helpers; `docs/MODEL_CARD.md`, `docs/ARCHITECTURE.md`, and `reports/reproducibility_manifest.json` reflect obsolete `16-feature` / `(0.35,0.35,0.30)` architecture.
