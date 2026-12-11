# AML Sentinel — Database & Data Integrity Audit (`docs/AML_DATA_INTEGRITY_AUDIT.md`)

**Audit Date:** 2026-12-11  
**Audit Mode:** Read-Only Verification  
**PostgreSQL State Observed (`sar_audit`):** `customers=4`, `kyc_records=4`, `accounts=4`, `account_ownerships=4`, `transactions=94`, `alerts=3`, `cases=36`, `analysis_runs=23`, `audit_events=139`, `audit_ledger=3916`, `custom_scenarios=0`

---

## 1. Schema & Relational Integrity Review (`backend/database.py`)

| Area | Schema / Code Location | Audit Assessment | Defect / Gap Identified |
|---|---|---|---|
| **Directional Endpoints** | `Transaction` ORM (`from_account_id`, `to_account_id`, `account_id`, `txn_type`, `counterparty`) | Supports dual-account + external counterparties | **BUG-DATA-01:** Direction derivation in `enrichment.py` & `ml/features.py` ignores `to_account_id in customer_accounts` and relies blindly on `txn_type == "credit"`. |
| **Studio Primary Account Validation** | `backend/scenario_studio.py:343-363` (`_prepare_transaction_row`) | Checks DB existence of `primary_acc_id` | **BUG-DATA-02:** Never verifies `primary_acc_id in (from_acc, to_acc)`. Supplying arbitrary `account_id` corrupts `txn_type` and `counterparty`. |
| **Update Consistency** | `backend/scenario_studio.py:463-503` (`update_studio_transaction`) | Updates mutable fields | **BUG-DATA-03:** Modifying `origin_country`/`destination_country` never updates legacy `country`; modifying `reference_id` skips uniqueness check present in `_prepare_transaction_row`. |
| **UUID Path Casting** | `backend/database.py:520` (`get_case`), `app.py:1100,1448,1475` | Raw `WHERE case_id = %s` on PostgreSQL `UUID` column | **BUG-DATA-04:** Non-UUID string (e.g., `"NONEXISTENT_CASE"`) throws unhandled `psycopg2.errors.InvalidTextRepresentation` -> HTTP `500` instead of `404`/`422` (reproduced via `TestClient`). |
| **Analysis Run Schema** | `backend/database.py:372-387, 553-583` (`analysis_runs`, `save_analysis_run`) | Stores `detector_results`, `findings`, `warnings` JSONB | **BUG-DATA-05:** Missing `rules_version`, `rules_hash`, `model_versions`, `flow_matching`, `as_of_time` columns. Empirically verified in `evaluation/custom_studio_validation_results.json` (`A9E1A0`): `model_versions` is `null` for **74 / 74** scenarios! |
| **Neighbor Account Fields** | `backend/enrichment.py:458-468` (`extra_acc_ids`) | Appends neighbor `Account` metadata to `network_accounts` | **BUG-DATA-06:** Omits `current_balance` and `opened_date` for neighbor accounts while populating them for `customer_accounts`. |
| **Amounts & Rounding** | `scenario_studio.py:60-64` uses `Decimal`, stores `Float` (`amount`); `graph/flow_matcher.py` uses `float` | `0.01` rounding on input; Python `float` downstream | **Design Weakness:** Monetary persistence and FIFO accounting rely on IEEE-754 `float` with `1e-6` epsilon guards rather than exact `NUMERIC(18,2)` / `Decimal`. |
| **Foreign Key & Cascade Semantics** | `audit_ledger.case_id REFERENCES cases(case_id) ON DELETE SET NULL`; `accounts.opened_date NOT NULL` | Good PK/FK coverage & composite indexes (`idx_transactions_account_ts`, etc.) | **Finding:** Note `accounts.opened_date` is `NOT NULL` in DDL while `database.py` ORM defines nullable column default; ORM inserts without `opened_date` fail with `NotNullViolation` (observed directly in SQLAlchemy test). |

---

## 2. Live Data Reconciliation Report (Authoritative SQL vs Downstream Modules)

An in-session PostgreSQL rollback reconciliation test (`audit_security_and_recon.py`) constructed a customer `CUST_TARGET` (`ACC_RA`) with 6 historical credits (`-50d..-25d`), 1 current-window inbound transfer `TMP_IN_DEBIT` (`400,000 INR` from `ACC_RB -> ACC_RA`, stored with `account_id="ACC_RB", txn_type="debit"`), and 1 future transaction `TMP_FUTURE` at `t0 + 15d`, investigated with `window_start = t0 - 7d`, `window_end = t0 + 1h`.

| Metric / Slice | Authoritative Expected Value | Actual Module Output | Discrepancy & Exact Root Cause |
|---|---|---|---|
| **Alert Window Inflow (`ACC_RA`)** | `400,000.00 INR` (`TMP_IN_DEBIT`) | **`0.00 INR`** (`alert_window_total_inflow`) | **CRITICAL MISMATCH:** `backend/enrichment.py:348, 384` filters `str(t.txn_type).lower() == "credit"` instead of resolving `t.to_account_id in customer_account_ids`. |
| **Historical Baseline Flag (`window_start` set)** | `has_historical_baseline = True` (`prior_txn_count = 6`, span `25d`) | **`False`** (`prior_txn_count = 0`) | **CRITICAL MISMATCH:** `backend/enrichment.py:339` sets `alert_start = lookback_start` when `window_start is not None`, making `lookback_start <= dt < alert_start` (`L361`) impossible! |
| **Network Graph Horizon (`window_end` set)** | Exclusively `[t0 - 7d, t0 + 1h]` (excludes `TMP_FUTURE`) | Contains **`TMP_FUTURE`** at `t0 + 15d` | **CRITICAL LEAKAGE:** `backend/enrichment.py:430-436` filters `Transaction.timestamp >= lookback_start` with **no `<= reference_end` upper bound**. |
| **Multi-Currency Monthly Deposits vs Alert Window** | Currency-isolated or FX-normalized | `monthly_deposits` sums raw mixed currencies (`L353`) vs `alert_window` filters `dominant_curr` (`L384`) | `deviation_percent` (`L368`) compares single-currency numerator against un-normalized multi-currency denominator AND contaminates `monthly_deposits` with current window transactions (`L348: settled_lookback`). |
| **Effective Time Window Days (`app.py -> rule_engine.py`)** | `78` days (`0.51 txn/day` for 40 txns over 78d) | `time_window_days = 7` -> **`5.71 txn/day`** (11x inflation) | `backend/app.py:786` hardcodes `"time_window_days": 7`, overriding `span_days` in `rag_pipeline/rule_engine.py:137` (`int(txn.get("time_window_days") or span_days)`). Triggers false `AML-002` HIGH alert! |
| **Data Science Workbench (`backend/ds_analytics.py`)** | Explicit `None` / unavailable on missing income; real DB only | Imputes missing `monthly_income` as **`100,000.0`** (`L148`); falls back to synthetic 94 rows when DB non-demo txns = 0 (`L123`) | Masked missing-data imputation; joins only on `t.account_id = a.account_id` (`L41`), missing counterparty inflows. |

---

## 3. Additional Data Integrity Findings

1. **Silent Per-Hop Truncation (`backend/enrichment.py:440`):** The 3-hop ego-network query executes `.limit(1500)` per hop without recording any truncation flag in `readiness["missing_items"]` or `data_completeness`.
2. **Multi-Account Joint Ownership Isolation Gap (`backend/enrichment.py:486`):** `enrichment["accounts"]` mixes customer-owned accounts (`customer_accounts`) with stranger 3-hop neighbor accounts (`network_accounts`), causing downstream consumers (`graph_detector.py:1141`) to mistake unrelated neighbor accounts for co-owned customer accounts.
3. **Rule 3(1)(A)/(B) & Window Mismatch (`enrichment.py:344-345`):** When the 7-day `alert_window_txns` is empty, enrichment falls back to the full 365-day `settled_lookback`, feeding 1 year of transactions into rules labeled `"Within 7 days"`.
4. **Demo Isolation Status:** Confirmed intact: `is_demo = TRUE` filtering cleanly isolates demo data (`delete_demo_data` preserves non-demo records), though `cust` deletion cascade should guard `account_ownerships`.
