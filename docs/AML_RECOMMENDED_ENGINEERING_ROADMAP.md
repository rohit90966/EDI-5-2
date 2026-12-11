# AML Sentinel — Recommended Engineering Roadmap (`docs/AML_RECOMMENDED_ENGINEERING_ROADMAP.md`)

**Audit Date:** 2026-12-11  
**Design Principle:** Fix structural data-integrity, detection correctness, ML training hygiene, and security/reliability issues first; only tune thresholds or retrain models **after** deterministic and temporal contracts are sound.

---

## P0 — Immediate Correctness & Safety Blockers (Fix Before Next Examiner Demo)

1. **Fix `backend/enrichment.py` Authoritative Inflow, Historical Windowing & Graph Horizon Bounds:**
   - Replace `str(t.txn_type).lower() == "credit"` (`L348, L384`) with customer account-ownership resolution (`t.to_account_id in account_set` excluding self-transfers `from_account_id in account_set` unless tracked separately).
   - Separate `baseline_start` (always historical lookback prior to `alert_start`) from `alert_start` when `window_start` is supplied so Custom Studio `7d`/`30d`/`CUSTOM` windows preserve `has_historical_baseline` (`prior_txn_count`, `prior_history_span_days`).
   - Add `Transaction.timestamp <= reference_end` upper bound to the 3-hop `hop_txns` query (`L428-436`) and record explicit warning if `.limit(1500)` truncates any hop.
   - Include `current_balance` and `opened_date` on `extra_acc_ids` (`L459-468`), AND pass `customer_accounts` separately from `network_accounts` (`accounts`) so `SHARED_BENEFICIAL_OWNERSHIP` never inspects stranger 3-hop neighbor accounts.
   - Fix `monthly_deposits` (`L348-355`) to exclude the acute `alert_window_txns` and normalize via `convert_to_inr()`.
2. **Fix Dynamic `time_window_days` & Full-Window Rule Scoping (`backend/app.py:786`, `rag_pipeline/rule_engine.py`, `detection/service.py`):**
   - Stop hardcoding `"time_window_days": 7` in `_execute_database_first_investigation`; compute exact effective window span from `window_start`/`window_end` or `alert_window_transactions` (`max(1, ceil(span_seconds / 86400))`).
   - Pass full `lookback` settled history alongside `alert_window_transactions` to `RulesEngineDetector` so `AML-S05` (90d dormancy), `AML-003` (30d sub-10L clustering), and `AML-H01` (30d connected cash) evaluate their intended lookbacks instead of failing silently on 7-day slices.
   - Measure `min_account_age_days` (`rule_engine.py:382`) against investigation `reference_end`, not `datetime.now(timezone.utc)`.
   - Aggregate `AML-T01` partial payments by `invoice_id` so split partial overpayments cannot evade detection, and fix `AML-K01` to cover `kyc_obj is None` (`MISSING`).
3. **Fix Critical Graph & FIFO Defects (`graph/flow_matcher.py`, `graph/graph_detector.py`):**
   - In `GraphLaunderingDetector.analyze`:
     - Restrict `SHARED_BENEFICIAL_OWNERSHIP` strictly to verified `customer_accounts` / shared `AccountOwnership` entities and normalize or isolate by currency (`convert_to_inr()`).
     - Add recursive/DFS causal backtracking across parallel edges inside `_find_causal_flow_conserving_cycle` so earlier small edges do not mask valid cycle legs; optionally add 2-node round-trip detection (`A -> B -> A`) under strict causal + high-conservation criteria.
     - Normalize amounts via `convert_to_inr()` in `STRUCTURING`, and honor `dormancy_explained` / `documented_explanation` metadata inside `DORMANT_ACCOUNT_ACTIVATION`.
     - Replace `t["account_id"]` grouping (`L958`) with `from_account_id`/`to_account_id` account resolution matching `target_account_ids`.
   - In `graph/flow_matcher.py`: enforce `max_window_hours` (or configurable direct-ref cap) consistently or report long-delay direct links separately (`DIRECT_REFERENCE_DELAYED`), and distinguish `retained_after_window` from `unmatched_outflow` occurring post-window.
4. **Harden API UUID Handling & Policy Escalation Gates (`backend/app.py`, `backend/database.py`, `detection/policy.py`):**
   - Validate UUID format at FastAPI path/helper boundary (`get_case`, `list_analysis_runs`, `get_audit_events`) -> return `404`/`422` instead of `500 InvalidTextRepresentation`.
   - Separate `DetectorStatus.PARTIAL` (benign cold-start with `0` findings & `score < 0.25`) from partial subsystem failure: never force `ANALYST_REVIEW_REQUIRED` purely on `IF == PARTIAL` when Rules and Graph succeeded with `0` findings.
   - Guard `len(rule_findings) >= 2` SAR eligibility (`policy.py:108`) with minimum severity/score criteria (`MEDIUM+` or `composite_score >= 0.30`).

---

## P1 — High-Priority ML Rebuild, Security & Persistence Hardening

1. **Rebuild Isolation Forest Pipeline (`ml/train_isoforest.py`, `ml/features.py`, `ml/anomaly_detector.py`):**
   - Enforce `convert_to_inr()` inside `ml/features.py` across `amount`, rolling totals, and credit/debit volume ratios, and fix `inflow_outflow_ratio` direction relative to `target_account_ids`.
   - Redesign `ml/train_isoforest.py` to generate and isolate features **per customer / per account** across `>= 25,000` trajectories spanning Salaried, Micro-Retail UPI, Commercial B2B, PG/Marketplace, and Cash-Intensive cohorts (`MAD > 0` across all active channels and cross-border features).
   - Score **only** alert-window transactions in `analyze_transactions()` (`max` over alert window, using strictly prior history `t < target_ts` only for baseline context). Remove unilateral `z_score >= 5.0` / `>= 10.0` `CRITICAL` override (`L335, L339`); replace global synthetic median attribution with segment-relative robust baselines (`AML_MODEL_COMPARISON_AND_TRAINING_RECOMMENDATION.md`).
   - Cache loaded `IsolationForestDetector` instance in `MultiDetectorService` instead of unpickling `.pkl` per HTTP request; verify SHA-256 checksum & `FEATURE_SCHEMA_VERSION` before `pickle.load()`.
2. **Enforce Least-Privilege RBAC & Non-Dev Secrets (`backend/app.py`, `audit/ledger.py`):**
   - Restrict `POST /cases/{id}/review`, `GET /cases/{id}/export/pdf`, and `POST /demo/reset` strictly to appropriate roles (`manager`/`admin` for SAR approval/export & demo reset; implement four-eyes check so submitter != approver).
   - Fail closed on startup if `APP_ENV == "production"` and `JWT_SECRET_KEY`, `LEDGER_HMAC_SECRET`, or default passwords (`password123`) are unset.
3. **Eliminate Dual Code Paths, Fix Transactional Atomicity & Schema Observability (`backend/database.py`, `backend/app.py`, `audit/ledger.py`):**
   - Add missing columns (`rules_version`, `rules_hash`, `model_versions`, `flow_matching`, `data_completeness`, `as_of_time`) to `analysis_runs` and persist them in `save_analysis_run()`.
   - Consolidate `POST /cases` to delegate cleanly to the DB-first investigation pipeline or mark deprecated; wrap `create_case` + `save_analysis_run` + `update_case` + `append_ledger_block` inside a unified PostgreSQL transaction boundary.
   - Replace per-process `_ledger_lock` with a PostgreSQL advisory lock (`pg_advisory_xact_lock`) or `SERIALIZABLE` retry loop, and remove the silent `except Exception:` in-memory fallback when `connection is not None`.
4. **Fix Validation Harness & SarRagService Edge Bugs (`scripts/run_custom_studio_validation.py`, `data_generator/benchmark.py`, `rag_pipeline/pipeline_service.py`):**
   - Fix `fifo_conserved` check in `run_custom_studio_validation.py:1052` to inspect `account_summaries`.
   - Update `data_generator/benchmark.py` to invoke `RulesEngineDetector` and `HybridRiskAggregator` (`0.35 / 0.25 / 0.40`).
   - Mask nested PII inside `enrichment` in `mask_alert()`, fix PDF PII reinsertion (`_sanitise_narrative_text` conflict), trigger `_build_deterministic_fallback_narrative()` on Groq `429`/network outage so eligible SAR cases still produce a grounded 5-paragraph draft, and unify single `rules.yaml` source of truth.

---

## P2 — Engineering Cleanups & Continuous Regression Gates

1. **Synchronize Frontend & Docs:** Reconcile root `index.html` (`?v=5`) with `frontend/index.html` (`?v=6`), add `Content-Type: application/json` to remaining `frontend/api.js` POST calls, update stale `docs/MODEL_CARD.md`, `docs/ARCHITECTURE.md`, and `reports/reproducibility_manifest.json`, and remove or wire dead `sar_safety.py::build_safety_system_prompt`.
2. **Add Missing Automated Regression Tests (`tests/`):** Cover every `BUG-*` item from `docs/AML_MASTER_BUG_REGISTER.md` (especially Hop-2 greedy cycle, `window_start` baseline preservation, `window_end` future isolation, multi-account `debit`-typed inflow direction, FIFO `max_window_hours` direct-ref consistency, cold-start non-escalation at zero risk, non-UUID `404`/`422`, and `micro-retail UPI` IF generalization).
