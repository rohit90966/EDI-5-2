# AML Sentinel — Security, Privacy, Reliability & Audit Ledger Remediation Report

**Scope:** `AUD-SEC-001`, `AUD-SEC-002`, `AUD-REL-001`, `AUD-SAR-001`, `AUD-SAR-002`, `AUD-BUG-004`  
**Regression Verification:** `tests/test_phase8_security_and_rel.py` (covered inside 26-test Phase 8–9/E2E verification run, 0 failed)

---

## 1. Fail-Closed Secret & Credential Governance (`AUD-SEC-001`)
- **Finding:** Outside development mode (`ENV=production` / non-dev environments), ephemeral fallback `JWT_SECRET_KEY`, hardcoded default `LEDGER_HMAC_SECRET`, and hardcoded default user password `"password123"` could permit unauthorized access or forged tokens.
- **Remediation:**
  - Implemented `validate_runtime_security_config()` in [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py): raises `RuntimeError` during FastAPI startup / runtime verification if non-dev mode lacks explicit `JWT_SECRET_KEY`, `LEDGER_HMAC_SECRET`, or uses weak default user credentials.
  - Updated [`audit/ledger.py`](file:///d:/Hackathon/HB/audit/ledger.py): `compute_hmac_checkpoint` enforces explicit `LEDGER_HMAC_SECRET` in production instead of falling back to a default key.

## 2. Role-Based Access Control (RBAC) & Four-Eyes Enforcement (`AUD-SEC-002`)
- **Finding:** `analyst` users could approve final SARs, export SAR PDFs, and reset demo data; managers could self-approve investigations they created (`_created_by`). Also `service.process_alert()` overwrote `masked_alert_payload`, erasing `_created_by` before persistence in `update_case()`.
- **Remediation:**
  - Restricted `POST /cases/{case_id}/review` (`decision == "APPROVE"`), `GET /cases/{case_id}/export/pdf`, and `POST /demo/reset` strictly to `manager` / `admin` roles in [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py).
  - Preserved `_created_by` explicitly on `result["masked_alert"]` prior to `update_case()` in both `_run_db_investigation` and legacy `POST /cases`, and enforced four-eyes separation (`creator != current_user["username"]` returns HTTP `403`).
  - Authenticated actor identity is derived strictly from the validated JWT (`current_user["username"]`), preventing `analyst_id` body spoofing.

## 3. Atomic Concurrency Lock & Ledger Failure Propagation (`AUD-REL-001`)
- **Finding:** Concurrent `append_ledger_block()` writers used only an in-process thread lock and silently fell back to `_in_memory_ledger` when DB writes failed.
- **Remediation:**
  - Added PostgreSQL transaction-scoped advisory lock (`SELECT pg_advisory_xact_lock(78234109)`) prior to sequence-number calculation in [`audit/ledger.py`](file:///d:/Hackathon/HB/audit/ledger.py) to eliminate cross-worker race conditions.
  - Removed silent fallback to `_in_memory_ledger` upon PostgreSQL errors so ledger persistence failures raise loudly rather than fabricating in-memory ledger success.
  - Added `_is_valid_uuid()` validation in [`backend/database.py`](file:///d:/Hackathon/HB/backend/database.py) (`AUD-BUG-004`) so malformed non-UUID `case_id` queries return `404`/`422` cleanly rather than PostgreSQL 500 errors.

## 4. Historical `audit_ledger` Sequence `#306` Forensic Record (Read-Only Preserved)
- **Observation:** An earlier pre-remediation database ledger audit flagged sequence `#306`. Pursuant to non-destructive forensics rules, block `#306` was inspected read-only and **never mutated or overwritten**.
- **Exact Read-Only Diagnostic Record:**
  - `sequence_number`: `306`
  - `event_type`: `CASE_INGESTED`
  - `actor_id`: `analyst`
  - `created_at`: `2026-12-10 23:29:32.057582+05:30`
  - `event_payload` top-level keys: `['alert_id', 'timestamp', 'masked_alert']`
  - `stored block_hash`: `f802bffe565ebbbccb9bce5aa164af1a5f44e1f9f55cdf0379d3aec2da88df66`
  - `recomputed hash`: `0f5a64d6f1188c0845669a743496aeff48468112339f7c88b50049d1390b4dc`
  - **Root Cause Diagnosis:** Historical pre-remediation write created prior to PostgreSQL advisory-lock serialization / canonical serialization enforcement; preserved read-only as evidence of legacy non-atomic ledger append behavior fixed by `AUD-REL-001`.

## 5. PII Redaction & Resilient SAR Generation (`AUD-SAR-001`, `AUD-SAR-002`)
- **`AUD-SAR-001` (Recursive PII Masking & PDF Re-Hydration):** Updated `mask_alert()` in [`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py) with `_redact_nested_pii()` so sensitive fields nested inside `enrichment` (`full_name`, DOB, ID references, account/customer PII) are scrubbed prior to LLM prompt construction, while authorized `GET /cases/{id}/export/pdf` cleanly re-hydrates authorized customer details when rendering for `manager`/`admin` reviewers.
- **`AUD-SAR-002` (Groq Rate-Limit / Outage Resilience & Alignment):** When external LLM inference returns HTTP `429` (`rate_limit_exceeded`) or provider unavailability, `pipeline_service.py` invokes `_build_deterministic_fallback_narrative()` with explicit fallback provenance rather than aborting deterministic findings or raising `SAR_GENERATION_FAILED`. Narrative length bounds in [`sar_safety.py`](file:///d:/Hackathon/HB/sar_safety.py) and `pipeline_service.py` are aligned (`150..600` words).
