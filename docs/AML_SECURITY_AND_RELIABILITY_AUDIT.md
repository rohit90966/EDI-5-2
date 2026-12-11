# AML Sentinel — Security, Reliability, API & Observability Audit (`docs/AML_SECURITY_AND_RELIABILITY_AUDIT.md`)

**Audit Date:** 2026-12-11  
**Audit Mode:** Read-Only Security & Reliability Assessment  
**Modules Inspected:** `backend/app.py`, `backend/database.py`, `backend/scenario_studio.py`, `audit/ledger.py`, `detection/service.py`, `ml/anomaly_detector.py`, `rag_pipeline/pipeline_service.py`, `frontend/`

---

## 1. Authentication, Cryptography & Secrets Audit

| Control | Implementation (`file:line`) | Observed Reality | Severity |
|---|---|---|---|
| **JWT Signing Secret** | `backend/app.py:140` (`JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY") or secrets.token_hex(32)`) | Generates ephemeral random key per worker process if env var unset; invalidates all sessions across multi-worker uvicorn or restarts; lacks fail-closed guard when `APP_ENV=production`. | **HIGH** |
| **Default Credentials** | `backend/app.py:155-171` (`_USERS_DB`) | Hardcoded `"password123"` fallback for `analyst`, `manager`, and `admin` regardless of deployment environment (`APP_ENV`). Uses PBKDF2-HMAC-SHA256 (`120k` iters), constant-time `hmac.compare_digest`. | **HIGH** |
| **JWT Expiration / Invalid** | `backend/app.py:213-227` (`get_current_user`) | **VERIFIED SECURE:** Expired JWT (`exp = 1000000000`) and forged JWT both reject with HTTP `401`. | **PASS** |
| **Ledger HMAC Secret** | `audit/ledger.py:102` | Hardcoded fallback secret `"sar-audit-ledger-notary-key-2026"` when `LEDGER_HMAC_SECRET` env var is absent. | **MEDIUM** |
| **Model Deserialization (`pickle`)** | `ml/anomaly_detector.py:170-183` (`load_model`) | Calls `pickle.load()` directly without verifying SHA-256 checksum before unpickling or asserting `feature_schema_version == FEATURE_SCHEMA_VERSION` & `feature_names == FEATURE_NAMES`. | **MEDIUM** |

---

## 2. Authorization & Role-Based Access Control (RBAC) Matrix

Tested live via `TestClient` against FastAPI routes (`audit_security_and_recon.py`):

| Endpoint | Enforced Roles (`backend/app.py`) | Expected Least-Privilege Role | Live Probe Result (`analyst` token) | Status |
|---|---|---|---|---|
| `POST /studio/customers`, `accounts`, `transactions`, `investigations` | `analyst`, `manager`, `admin` | `analyst`, `manager`, `admin` | Permitted (`200`) | **PASS** |
| `DELETE /studio/transactions/{txn_id}` | `manager`, `admin` (`L1275`) | `manager`, `admin` | Denied (`403 Forbidden`) | **PASS** |
| `POST /cases/{case_id}/review` (SAR Approve/Reject) | `analyst`, `manager`, `admin` (`L1473`) | `manager`, `admin` (Four-Eyes Control) | **Permitted (`404` on nil UUID)** — triggers `EXPORT_TRIGGERED`! | **GAP (HIGH)** |
| `GET /cases/{case_id}/export/pdf` | Any authenticated user (`L1545`) | `manager`, `admin`, assigned officer | **Permitted (`404` on nil UUID)** | **GAP (MEDIUM)** |
| `POST /demo/reset` | `analyst`, `manager`, `admin` (`L1181`) | `admin` / `manager` | Permitted (`200`) — wipes all `is_demo=TRUE` datasets | **GAP (MEDIUM)** |
| `GET /rules/catalog` | Any authenticated user (`L1635`) | Masks raw thresholds for non-manager/admin | Properly masks numeric thresholds for `analyst`, reveals for `manager` | **PASS** |
| `GET /cases*`, `GET /customers*`, `GET /investigations*` | `get_current_user` | Assigned/scoped analyst or supervisor | **No record-level ACL:** Every analyst can read all customers' KYC & all SAR cases | **DESIGN GAP** |

*Note on `analyst_id` Spoofing:* `submit_review` (`app.py:1490`) correctly ignores caller-supplied `request.analyst_id` and records `current_user["username"]`.

---

## 3. PII Protection, Prompt Safety & PDF Export Audit

1. **Unmasked PII Retained Inside `masked_alert_payload` (`rag_pipeline/pipeline_service.py:137-141`):**
   - `mask_alert()` masks only top-level `customer_name` and `customer_id`, leaving `enrichment["customer_profile"]["full_name"]`, `date_of_birth`, and `enrichment["kyc"]["identity_document_reference"]` verbatim inside `masked_alert` and PostgreSQL `cases.masked_alert_payload`.
2. **Broken PDF PII Reinsertion (`backend/app.py:270-306, 401-403`):**
   - `_extract_narrative_sections` calls `enrich_narrative_with_pii(raw_text, alert_payload)` (`L402`), which itself strips `customer_name` -> `"the account holder"` (`L302`), and then immediately calls `_sanitise_narrative_text()` (`L403`), wiping out any reinserted subject IDs/tags.
3. **LLM Validation Contradictions (`rag_pipeline/pipeline_service.py:1625` vs `sar_safety.py:40`):**
   - `pipeline_service.py` rejects narratives `> 500` words while `sar_safety.py` allows `600` words; `_verify_claim_entailment` checks only 7 hardcoded countries (`{"UAE", "MYANMAR", "CAYMAN", "BAHAMAS", "IRAN", "PANAMA", "SEYCHELLES"}`), missing ISO codes like `"AE"`, `"IR"`, `"KP"`; numeric bound check fails on legal citations such as `"Section 51A"`.

---

## 4. Reliability, Concurrency, SQL & Performance Defects

1. **CRITICAL — Unhandled 500 Database Crash on Non-UUID `case_id` (`backend/database.py:520`):**
   - Verified live: `GET /cases/NONEXISTENT_CASE` raises unhandled `psycopg2.errors.InvalidTextRepresentation` because `cases.case_id` is typed PostgreSQL `UUID` without server-side UUID validation before SQL execution. Affects `/cases/{id}*` and `/investigations/{id}*`.
2. **HIGH — Non-Atomic Investigation & Studio Transactions (`app.py:797-954`, `scenario_studio.py:416-428`):**
   - `_execute_database_first_investigation` performs 4+ separate DB commits (`create_case`, `save_analysis_run`, `update_case`, `append_audit_event`). A crash between `save_analysis_run` and `update_case` leaves an orphan ledgered analysis run attached to an incomplete `INGESTED` case.
   - `scenario_studio` commits via SQLAlchemy (`SessionLocal`) before opening a separate `psycopg2` connection for `audit_ledger`; if ledger write fails, the financial mutation stays committed without a ledger block.
3. **HIGH — Audit Ledger Race & Silent DB Error Fallback (`audit/ledger.py:134-169`):**
   - `_ledger_lock` is a single-process `threading.Lock()`. Under multi-worker uvicorn (`workers > 1`), `SELECT sequence_number ... ORDER BY sequence_number DESC LIMIT 1 FOR UPDATE` under PostgreSQL `READ COMMITTED` can read the same predecessor row concurrently and collide on `sequence_number` PK.
   - `except Exception:` (`L161`) silently swallows SQL errors querying `audit_ledger` and falls back to `_in_memory_ledger` while constructing the next block!
4. **MEDIUM — Performance Bottleneck (`detection/service.py:103-107`):**
   - `run_analysis()` instantiates a brand-new `IsolationForestDetector` on every investigation, unpickling `isoforest_v1.pkl` from disk repeatedly per request instead of reusing a loaded immutable estimator.
5. **MEDIUM — Legacy Dual Code & Stale Frontend Bundle (`backend/app.py:1329`, `index.html`, `frontend/api.js`):**
   - `POST /cases` omits `graph_snapshot`, `flow_matching`, and `data_completeness` persistence.
   - Root `index.html` still loads `app.bundle.js?v=5` (diverging from `frontend/index.html` `?v=6`), and `frontend/api.js:111,128,138` omits `Content-Type: application/json` headers on `createInvestigation`, `runDemoScenario`, and `resetDemoScenarios`.

---

## 5. Observability & Reproducibility Gaps

- **`analysis_runs` Table Schema Drift (`backend/database.py:372-387, 553-583`):** `save_analysis_run()` drops `rules_version`, `rules_hash`, `model_versions`, `flow_matching`, `data_completeness`, and `as_of_time` on DB insert. Verified across all 74 scenarios in `evaluation/custom_studio_validation_results.json` (`A9E1A0`): **`model_versions` is `null` in 74 / 74 records**.
- **Stale Model & Reproducibility Documentation:** `docs/MODEL_CARD.md`, `docs/ARCHITECTURE.md`, and `reports/reproducibility_manifest.json` report obsolete metadata (`16 features`, `100 trees`, weights `0.35/0.35/0.30`, `rules.yaml` hash `1e22f0...` vs current `56e9fc...`).
- **Rate-Limit Dependency Without Deterministic Narrative Fallback Trigger:** Observed live during Phase 8 execution: Groq TPM rate limits (`429 rate_limit_exceeded`) cause `SAR_GENERATION_FAILED` status rather than triggering deterministic grounded fallback `_build_deterministic_fallback_narrative()` (which currently only fires on malformed JSON inside an HTTP `200` response!).
