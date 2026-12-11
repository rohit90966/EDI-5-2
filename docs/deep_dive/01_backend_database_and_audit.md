# Backend, Database, Enrichment & Cryptographic Audit Ledger

## 1. FastAPI Application (`backend/app.py`)

The API server is initialized as `app = FastAPI(title="SAR Narrative Generator API", version="1.0.0")` with CORS enabled for `http://localhost:8080`, `http://127.0.0.1:8080`, and `http://localhost:3000`. At module load, it instantiates two singletons:
- `service = SarRagService()`
- `multi_detector = MultiDetectorService()`

On startup (`@app.on_event("startup")`), `init_db()` creates all SQLAlchemy and raw DDL tables/indexes in PostgreSQL.

### Authentication (`get_current_user`, `/login`)
- **Users:** Hardcoded demo accounts in `USERS` (`analyst`, `manager`, `admin`, all with password `password123`).
- **Tokens:** `POST /login` signs a JWT (`HS256`, secret `JWT_SECRET_KEY = "sar-narrative-secret"`) containing `username`, `role`, and `iat`.
- **Guard:** Protected endpoints depend on `get_current_user`, which parses `Authorization: Bearer <token>` and raises HTTP `401` if missing or invalid.

### Core Endpoints
| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Returns `{"status": "ok", "service": "sar-narrative-generator", "timestamp": ...}`. |
| `POST /login` | Public | Authenticates credentials and returns `access_token`, `token_type`, `username`, `role`. |
| `GET /cases` | Bearer | Lists all cases ordered by `risk_score DESC NULLS LAST, updated_at DESC`. |
| `POST /cases` | Bearer | Ingests `AlertPayload`, runs enrichment, multi-detector analysis, optional RAG SAR generation, persists state, and appends audit events. |
| `GET /cases/{case_id}` | Bearer | Returns full case record, `audit_events`, and `latest_analysis_run`. |
| `GET /cases/{case_id}/audit` | Bearer | Returns chronological `audit_events` for a case. |
| `POST /cases/{case_id}/review` | Bearer | Records `ReviewRequest` (`APPROVE` / `REJECT`, `comment`, optional `edited_narrative`), computes unified diff (`build_text_diff`) and SHA-256 hashes, updates `final_sar`, and logs `ANALYST_REVIEW_SUBMITTED` (+ `EXPORT_TRIGGERED` on approval). |
| `POST /cases/{case_id}/replay` | Bearer | Re-runs the stored `prompt_payload` via `service.replay_case()` and compares `replay_matches_original`. |
| `GET /cases/{case_id}/export/pdf` | Bearer | Streams a sanitized ReportLab PDF (`SAR_{case_id}.pdf`). |
| `GET /cases/{case_id}/analysis-runs` | Bearer | Lists all `analysis_runs` for a case. |
| `GET /cases/{case_id}/analysis-runs/latest` | Bearer | Returns the latest `analysis_runs` row for a case. |
| `GET /analysis-runs/{run_id}` | Bearer | Fetches a specific analysis run. |
| `GET /analysis-runs/{run_id}/findings` | Bearer | Returns the `findings` array for a specific run. |
| `GET /cases/{case_id}/ledger` | Bearer | Returns `audit_ledger` blocks scoped to `case_id`. |
| `GET /audit/ledger/verify` | Bearer | Runs `verify_ledger()` over all `audit_ledger` rows and returns `LedgerVerificationResult`. |
| `GET /analytics/data-science` | Bearer | Executes `compute_data_science_workbench()` and returns Units I–VI analytics. |

### `POST /cases` Execution Flow
1. **Enrichment:** Calls `enrich_case(alert_payload)` to pull customer KYC, 12-month history, and 2-hop ego-network transactions. Overwrites `customer_profile`, `customer_financials`, and alert-window summary fields (`transaction_count`, `total_amount`, `destination_country`) when enriched data is present.
2. **Masking & Persistence:** Generates `case_id = str(uuid4())`, masks PII via `mask_alert(alert_payload)`, and inserts an `INGESTED` row via `create_case()`.
3. **Multi-Detector Layer:** Calls `multi_detector.run_analysis(...)` and persists the `AnalysisRunRecord` via `save_analysis_run()`.
4. **Policy Gate:** Checks `analysis_run.policy_decision.is_sar_draft_eligible`. If `False`, short-circuits with `status = "NO_SAR_REQUIRED"` without calling the LLM. If `True`, invokes `service.process_alert(alert_payload)` (marking the case `FAILED` and raising HTTP `500` on exception).
5. **Finalization:** Uses `analysis_run.composite_score` and `analysis_run.risk_tier` as the authoritative risk score/level, updates the `cases` row, and appends every event from `result["audit_events"]` into both `audit_events` and `audit_ledger`.

### ReportLab PDF Export & Hardening (`_build_pdf`)
- **Sanitization (`_sanitise_narrative_text`):**
  1. `_clean_evidence_tags()` strips `[E1]`, `(E1)`, `[E#12]`, `[TXN:...]`, and `(TXN:...)`.
  2. `_format_iso_dates()` converts ISO-8601 timestamps to `DD Mon YYYY`.
  3. Hard-strips `customer_name` (replaced with `"the account holder"`) and `customer_id` (removed).
- **Controlled Re-insertion (`enrich_narrative_with_pii`):** Restores verified `account_type` and `customer_profile` into generic placeholders, while keeping `customer_name` and `customer_id` isolated in the Page 1 **Identity Verification Notice** box.
- **Dynamic Watermark/Footer (`_make_footer`):** Renders `Reviewed and APPROVED...`, `Reviewed and REJECTED...`, or `Pending analyst review` in the page footer, alongside `NumberedCanvas` (`Page X of Y`).
- **Audit Reference Table:** Prints `Prompt SHA256`, `Snapshot SHA256`, `Narrative SHA256`, `Corpus Snapshot`, `Model`, `Temperature`, and `Pipeline Version`.

---

## 2. Database Layer (`backend/database.py`)

Uses both **SQLAlchemy 2.x** (for `Customer`, `Account`, `Transaction` ORM models) and **psycopg2** (for `cases`, `audit_events`, `analysis_runs`, and `audit_ledger` JSONB-heavy tables).

### Tables
- **ORM Entities:**
  - `customers` (`customer_id` PK, `name`, `occupation`, `monthly_income`, `risk_rating`)
  - `accounts` (`account_id` PK, `customer_id` FK -> `customers`, `account_type`, `opened_date`)
  - `transactions` (`txn_id` PK, `account_id` FK -> `accounts`, `amount`, `txn_type`, `country`, `timestamp`, `counterparty`)
- **Operational & Audit Tables (DDL in `init_db`):**
  - `cases`: Stores `alert_payload`, `masked_alert_payload`, `evidence_pack`, `retrieval_payload`, `prompt_payload`, `validation_payload`, `final_sar`, `analyst_review`, and `replay_payload` as `JSONB`.
  - `audit_events`: Case-scoped event log (`event_id` BIGSERIAL, `case_id` FK, `event_type`, `event_payload` JSONB).
  - `analysis_runs`: Stores `run_id`, `snapshot_hash`, `composite_score`, `risk_tier`, `policy_action`, `policy_decision`, `detector_results`, `findings`, `warnings`.
  - `audit_ledger`: Append-only hash-chained ledger (`sequence_number` PK, `event_uuid` UNIQUE, `payload_hash`, `prev_hash`, `block_hash`, `schema_version`, `hash_version`, `event_payload`).

Every call to `append_audit_event()` or `save_analysis_run()` atomically writes to `audit_ledger` via `append_ledger_block(..., connection=connection)` within the same database transaction.

---

## 3. Request Schemas (`backend/schemas.py`)

- `Transactions`: `transaction_count`, `total_amount`, `time_window_days`, plus optional `destination_country`, `reporting_threshold`, `min_transaction_amount`, `max_transaction_amount`.
- `CustomerFinancials`: Optional `declared_monthly_income`, `avg_monthly_deposits_12m`, `historical_baseline_txn_count`.
- `AlertPayload`: Configured with `extra="allow"`; requires `alert_id`, `customer_id`, `customer_name`, `account_type`, `customer_profile`, `alert_type`, `transactions`, `pattern`.
- `ReviewRequest`: `analyst_id` (min length 2), `decision` (`"APPROVE"` | `"REJECT"`), `comment` (min length 10), optional `edited_narrative`.
- `ReplayResponse`: `replayed`, `replayed_at`, `replay_matches_original`, `replayed_narrative`, `original_narrative`, `reason`, `raw_response`.

---

## 4. Enrichment Engine (`backend/enrichment.py`)

`enrich_case(alert_json)` queries PostgreSQL via SQLAlchemy:
1. Looks up `Customer` and their `Account` rows. If missing, returns a safe minimal enrichment dict so the pipeline never crashes.
2. Determines `reference_end` from the customer's latest transaction timestamp and `lookback_start = reference_end - 365 days`.
3. Splits transactions into:
   - `all_12m` (full 12-month history)
   - `alert_window_txns` (within `time_window_days`, default `3`)
4. Computes `historical_avg` (12-month average monthly credit volume), `alert_window_total_inflow`, and `deviation_percent`.
5. Computes **Counterparty Intelligence**: `unique_counterparties_count`, `prior_counterparties_count` (seen before `alert_start`), `new_counterparties_count`, and `has_prior_relationship`.
6. **2-Hop Ego-Network Extraction:** Forms `ego_entities = set(account_ids) | counterparties_12m` and queries up to 1,000 `Transaction` rows where `account_id` or `counterparty` is in `ego_entities`. Deduplicates and sorts into `network_transactions` for downstream multi-hop graph cycle/hub detection.

---

## 5. Cryptographic Audit Ledger (`audit/ledger.py`)

Implements a tamper-evident, thread-safe (`_ledger_lock`) sequential SHA-256 hash chain with an in-memory fallback (`_in_memory_ledger`) for unit tests:
- **Canonicalization:** `canonical_serialize()` sorts keys, removes whitespace (`separators=(",", ":")`), and normalizes timestamps to UTC ISO-8601.
- **Hashing:**
  - `payload_hash = SHA256(canonical_serialize(payload))`
  - `block_hash = SHA256(canonical_serialize({sequence_number, event_uuid, action_type, actor_id, timestamp, aggregate_type, aggregate_id, payload_hash, prev_hash, schema_version, hash_version}))`
- **Concurrency:** When a PostgreSQL `connection` is provided, `append_ledger_block()` locks the latest row with `SELECT sequence_number, block_hash FROM audit_ledger ORDER BY sequence_number DESC LIMIT 1 FOR UPDATE`.
- **Verification (`verify_ledger`):**
  1. Checks monotonic `sequence_number` (`SEQUENCE_GAP`).
  2. Recomputes `payload_hash` (`PAYLOAD_TAMPER`).
  3. Checks `prev_hash == expected_prev` (`LINK_TAMPER`, starting from `GENESIS_PREV_HASH = "0" * 64`).
  4. Recomputes `block_hash` (`HASH_TAMPER`).
  5. Computes a binary SHA-256 **Merkle Root** (`compute_merkle_root`) and an **HMAC-SHA256 Checkpoint** (`compute_hmac_checkpoint` using `LEDGER_HMAC_SECRET`).

---

## 6. Data Science Workbench (`backend/ds_analytics.py`)

`compute_data_science_workbench()` powers the Data Science Lab UI across six analytical modules:
- **Unit I (Inference):** Compares domestic baseline vs. cross-border sample using a two-sample Z-test (`z_statistic`, `p_value = math.erfc(|z| / sqrt(2))`, α = 0.01).
- **Unit II (Descriptive):** Attribute taxonomy, mean/median/mode, IQR, variance, std dev, skewness, excess kurtosis, 8-bin histogram, and per-customer boxplot stats.
- **Unit III (Preprocessing):** Deduplication, missing-value imputation, `StandardScaler`, `MinMaxScaler`, and IQR/Z-score (`|Z| > 1.8`) outlier detection.
- **Unit IV (PCA):** Builds standardized 5-feature matrix (`volume_inr`, `velocity_txns_day`, `income_ratio`, `foreign_wire_pct`, `pass_through_pct`), computes covariance matrix, and projects to 2D via `PCA(n_components=2)`.
- **Unit V (EDA & Evaluation):** Pearson correlation matrix (`np.corrcoef`), country-level aggregations, 75/25 stratified train-test split with `RandomForestClassifier(n_estimators=50, max_depth=4)`, confusion matrix, and 5-fold CV.
- **Unit VI (Regression):** Fits `LinearRegression` predicting `risk_score` from velocity, income ratio, foreign wire %, and pass-through %; reports `r2_score`, `adjusted_r2`, `mse`, `rmse`, and residuals.
