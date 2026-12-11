# AML Sentinel — Full System Architecture Audit (`docs/AML_FULL_SYSTEM_ARCHITECTURE_AUDIT.md`)

**Audit Date:** 2026-12-11  
**Audit Mode:** Read-Only Technical Verification (zero source, schema, config, threshold, or model artifact modifications)  
**Scope:** Full repository (`backend/`, `detection/`, `graph/`, `ml/`, `rag_pipeline/`, `audit/`, `evaluation/`, `data_generator/`, `frontend/`, `rules.yaml`, `sar_safety.py`, `scripts/`)

---

## 1. Repository & Subsystem Inventory

| Layer | Modules / Artifacts | Actual Responsibilities | Key Audit Observation |
|---|---|---|---|
| **API & Orchestration** | `backend/app.py`, `backend/schemas.py`, `backend/scenario_studio.py`, `backend/demo_scenarios.py` | FastAPI v2.0.0 routes, PBKDF2/JWT auth, RBAC, DB-first investigation runner, Scenario Studio CRUD & CSV import, ReportLab PDF export | Dual investigation execution paths (`/studio/investigations` & `/investigations` vs legacy `/cases`); weak RBAC on SAR review/PDF export; non-atomic cross-DB writes |
| **Persistence & Audit** | `backend/database.py`, `audit/ledger.py`, `scripts/seed_data.py`, `scripts/verify_audit_ledger.py` | SQLAlchemy ORM (`Customer`, `KycRecord`, `Account`, `AccountOwnership`, `Transaction`, `AlertRecord`, `CustomScenario`) + raw `psycopg2` DDL/queries (`cases`, `audit_events`, `analysis_runs`, `audit_ledger`) | `analysis_runs` table omits `rules_version`, `rules_hash`, `model_versions`, `flow_matching`, and `as_of_time` columns; `audit_ledger` silently falls back to `_in_memory_ledger` on query exception |
| **Context Enrichment** | `backend/enrichment.py` | Builds customer readiness and 3-hop PostgreSQL investigation context (`build_customer_readiness`, `build_investigation_context`, `enrich_case`) | Multiple high-severity bugs: missing `<= reference_end` upper bound on 3-hop network query, `window_start` wiping `prior_txn_count`, currency/window leakage in `historical_avg`, direction bug on `txn_type == "credit"`, omitted neighbor `current_balance`/`opened_date` |
| **Detection Service & Snapshot** | `detection/service.py`, `detection/snapshot.py`, `detection/contracts.py`, `detection/purpose_normalizer.py`, `detection/fx_rates.py`, `detection/jurisdiction_risk.py` | Canonical SHA-256 snapshot, strips untrusted `alert_type`/`pattern`, executes Rules + Isolation Forest + Graph | Instantiates fresh `IsolationForestDetector` (re-unpickling disk `.pkl`) per call; feeds different transaction subsets to each detector |
| **Layer A: Rules Engine** | `rag_pipeline/rule_engine.py`, `detection/rules_adapter.py`, `rules.yaml` (v4), `data/aml_rules.yaml` (duplicate copy) | Evaluates 19 rules across Statutory Reporting, Single-Txn, Behaviour, Account, Structuring, Rapid Movement, TBML, KYC, and Geographic Risk | `AML-S05` (90d dormancy) dead when invoked via 7d `alert_window_transactions`; `backend/app.py:786` hardcodes `time_window_days: 7`, inflating velocity 11x over multi-month windows; `AML-A02` compares `opened_date` to `datetime.now()` rather than `reference_end`; unvalidated dual `rules.yaml` copy |
| **Layer B: ML Anomaly** | `ml/features.py`, `ml/anomaly_detector.py`, `ml/train_isoforest.py`, `ml/artifacts/isoforest_v1.pkl`, `ml/artifacts/isoforest_v1_meta.json` | 20-feature extractor (`FEATURE_SCHEMA_VERSION = "2026.3"`) + scikit-learn `IsolationForest` (`isoforest-v1.3-artifact`, `n_estimators=150`, `n_samples=88`) | **Critical ML defect:** trained on `n=88` pooled transactions without `customer_id`/`account_id` isolation, zero FX normalization, zero `cash_txn_ratio_30d`/`channel_diversity_30d` variance in training (`MAD=0.0`), causing systemic false outliers (`0.7079`) on benign micro-retail UPI and normal salaried accounts |
| **Layer C: Graph & FIFO** | `graph/graph_builder.py`, `graph/flow_matcher.py`, `graph/graph_detector.py` | NetworkX `MultiDiGraph` construction, 2-pass FIFO capacity-conserving flow matching, 12+ graph typologies | Greedy Hop-2 cycle matcher misses valid parallel-edge cycles; `SHARED_BENEFICIAL_OWNERSHIP` sums cross-currency amounts without FX and contaminates with 3-hop stranger accounts; `STRUCTURING` lacks FX normalization; `DORMANT_ACCOUNT_ACTIVATION` ignores `documented_explanation` |
| **Aggregation & Policy** | `detection/aggregator.py`, `detection/policy.py` | Weighted hybrid fusion (`0.35 / 0.25 / 0.40`) with correlation deductions and `AmlPolicyEngine` decision gates | `PARTIAL` status from benign cold-start (`IF=PARTIAL` at `0.0` risk, `0` findings) forces `ANALYST_REVIEW_REQUIRED`; two `LOW`-severity rules force `SAR_DRAFT_ELIGIBLE` even on `LOW` (`0.0895`) composite risk |
| **SAR RAG & Safety** | `rag_pipeline/pipeline_service.py`, `sar_safety.py` | ChromaDB semantic retrieval (`all-MiniLM-L6-v2`) + Groq Chat Completions + 14 narrative validation checks | Unmasked PII in `enrichment` passed alongside `masked_alert`; `_extract_narrative_sections` strips reinserted PII in PDF export; stale rule-ID sets; `sar_safety.py` dead code with conflicting 600-word limit vs 500-word limit |
| **Benchmark & Evaluation** | `evaluation/evaluator.py`, `data_generator/benchmark.py`, `data_generator/engine.py`, `scripts/run_custom_studio_validation.py` | Synthetic dataset generator (`data/synthetic/`), ablation harness, Custom Studio validation runner | `data_generator/benchmark.py` bypasses `RulesEngineDetector` with hardcoded 1-line check and stale weights (`0.35/0.35/0.30`); `run_custom_studio_validation.py` FIFO check reads non-existent key `matched_pass_through_amount` (always vacuously `True`) and ignores `ANALYST_REVIEW_REQUIRED` on negatives |
| **Analytics & Frontend** | `backend/ds_analytics.py`, `frontend/index.html`, `frontend/app.jsx`, `frontend/app.bundle.js`, root `index.html`, `frontend/api.js` | React 18 SPA + Cytoscape.js interactive network visualizer + Data Science Workbench | Root `index.html` out of sync (`v=5` vs `frontend/index.html` `v=6`); `frontend/api.js` legacy helper omits `Content-Type: application/json` on newer POST routes; `ds_analytics.py` imputes missing income as ₹100,000 and silently uses synthetic fallback if PostgreSQL has 0 non-demo rows |

---

## 2. Actual Code-Derived Architecture Diagram

```mermaid
flowchart TB
    FE["Frontend (frontend/index.html -> app.bundle.js v6, compiled from frontend/app.jsx)"] -->|Bearer JWT| API["FastAPI (backend/app.py)"]
    API -->|"/login"| AUTH["In-Memory _USERS_DB + PBKDF2 + HS256 JWT"]
    API -->|"/studio/*"| STUDIO["backend/scenario_studio.py"]
    API -->|"/investigations, /demo/.../run, /studio/investigations"| ORCH["_execute_database_first_investigation()"]
    API -->|"/cases (Legacy Dual Path)"| LEGACY["create_new_case()"]
    STUDIO --> PG[("PostgreSQL: customers, kyc_records, accounts,\naccount_ownerships, transactions, alerts, custom_scenarios")]
    ORCH --> ENR["backend/enrichment.py::build_investigation_context()"]
    ENR --> PG
    ORCH --> MDS["detection/service.py::MultiDetectorService.run_analysis()"]
    LEGACY --> ENR2["backend/enrichment.py::enrich_case()"]
    ENR2 --> MDS

    MDS --> SNAP["detection/snapshot.py::create_analysis_snapshot()"]
    SNAP --> |"alert_window_transactions"| DET_A["RulesEngineDetector\n(rules_adapter.py -> rag_pipeline/rule_engine.py -> rules.yaml)"]
    SNAP --> |"enrichment.transactions"| DET_B["IsolationForestDetector\n(ml/anomaly_detector.py + ml/features.py + isoforest_v1.pkl)"]
    SNAP --> |"network_transactions (unbounded > window_end!)"| DET_C["GraphLaunderingDetector\n(graph_builder.py + flow_matcher.py + graph_detector.py)"]

    DET_A --> AGG["HybridRiskAggregator (0.35, 0.25, 0.40)"]
    DET_B --> AGG
    DET_C --> AGG
    AGG --> POL["AmlPolicyEngine"]

    POL --> |"SAR_DRAFT_ELIGIBLE"| RAG["SarRagService (ChromaDB + Groq LLM)"]
    POL --> |"Non-SAR Gates"| DET_NAR["Deterministic Rationale"]
    ORCH --> CYTO["_build_cytoscape_graph_payload()"]

    ORCH --> |"Separate DB txns"| PGRUNS[("PostgreSQL: cases, analysis_runs,\naudit_events, audit_ledger")]
    RAG --> PGRUNS
    PGRUNS --> PDF["ReportLab PDF Export (_build_pdf)"]
```

---

## 3. End-to-End Trace of a Single Transaction

Tracing a custom transaction $T_1$ (`from_account_id="ACC_B"`, `to_account_id="ACC_A"`, `amount=400000`, `currency="INR"`, `timestamp=t0`, `status="SETTLED"`) submitted for Customer `A` (owner of `ACC_A`) with Custom Window `[t0 - 7d, t0 + 1h]`:

1. **Ingestion (`POST /studio/transactions` -> `scenario_studio._prepare_transaction_row`)**:
   - Looks up `ACC_B` first (`L350: elif from_db_acc is not None: primary_acc_id = from_db_acc.account_id`), so `account_id = "ACC_B"`, `txn_type = "debit"`, `counterparty = "ACC_A"`.
   - Validates positive `Decimal` quantized to 2dp (`amount`), ISO currency, valid status, strict ISO-8601 UTC timestamp, and uniqueness of `txn_id` & `reference_id`.
   - Commits row in SQLAlchemy (`SessionLocal()`), then opens a **separate** `psycopg2` connection (`get_connection()`) to write `STUDIO_TRANSACTION_CREATED` to `audit_ledger`.
2. **Investigation Launch (`POST /studio/investigations` -> `_execute_database_first_investigation`)**:
   - `resolve_time_window` returns `(eff_days, ws, we)`.
   - `build_investigation_context` fetches `T_1` via `or_(account_id.in_, from_account_id.in_, to_account_id.in_)` (`backend/enrichment.py:305-309`).
   - **Defect #1 (Inflow Direction):** `deposits` and `total_inflow_alert_window` (`backend/enrichment.py:348, 384`) filter `str(t.txn_type).lower() == "credit"`. Because `T_1` has `txn_type="debit"` (written from `ACC_B`'s perspective), Customer `A`'s `alert_window_total_inflow` records **`0.0` instead of `400,000.0`** (empirically reproduced: `expected=400000.0`, `actual=0`).
   - **Defect #2 (Baseline Suppression):** Because `window_start` was supplied, `alert_start = lookback_start` (`L339`), making `lookback_start <= dt < alert_start` mathematically empty -> `prior_txn_count = 0`, `has_historical_baseline = False`.
   - **Defect #3 (Future Network Leakage):** The 3-hop BFS (`L428-438`) queries `Transaction.timestamp >= lookback_start` with **no `<= reference_end` upper bound**, pulling any later `t > t0 + 1h` transactions into `network_transactions`.
   - **Defect #4 (Window Metadata Hardcode):** `backend/app.py:786` hardcodes `"time_window_days": 7` on `alert_payload["transactions"]`.
3. **Detection (`MultiDetectorService.run_analysis` -> `create_analysis_snapshot`)**:
   - Strips `pattern` and `alert_type`.
   - Feeds **three different transaction lists** to the three detectors:
     - `RulesEngineDetector`: `alert_window_transactions` (missing `>7d` dormancy history and days 8-30 structuring patterns).
     - `IsolationForestDetector`: `snapshot.transactions` (no currency conversion; re-unpickles `isoforest_v1.pkl` per call).
     - `GraphLaunderingDetector`: `network_transactions` (containing neighbor accounts without `current_balance`/`opened_date` and any `t > window_end` transactions).
4. **Risk Aggregation & Policy (`HybridRiskAggregator` -> `AmlPolicyEngine`)**:
   - Weighted sum (`0.35 * rule + 0.25 * if + 0.40 * graph`) reweighted by `active_weight_sum` when a detector returns `INSUFFICIENT_DATA`, minus `-0.02` to `-0.03` correlation penalties.
   - `AmlPolicyEngine.evaluate` maps `PARTIAL` status (`IF=INSUFFICIENT_DATA`) directly to `ANALYST_REVIEW_REQUIRED` even at `composite_score = 0.0` and `0` findings.
5. **Persistence & UI/PDF**:
   - `save_analysis_run` writes JSONB blobs to `analysis_runs` **without** persisting `rules_version`, `rules_hash`, `model_versions`, or `flow_matching` into table columns (`backend/database.py:553-583`).
   - `_build_cytoscape_graph_payload` rebuilds the graph separately with `max_transactions=2000`.
   - `_extract_narrative_sections` during PDF export (`backend/app.py:401-403`) calls `enrich_narrative_with_pii` and immediately undoes it with `_sanitise_narrative_text`.

---

## 4. Architectural Defect Summary

1. **Dual Execution & Serialization Paths:** `POST /cases` (`create_new_case`) duplicates `_execute_database_first_investigation`, omits `graph_snapshot`/`flow_matching`/`data_completeness` persistence, and re-invokes `service.process_alert` without guaranteed `analysis_run` parity if DB `save_analysis_run` fails silently (`L1377`).
2. **Heterogeneous Detector Views:** Rules, Isolation Forest, and Graph receive inconsistent transaction horizons (`alert_window_transactions` vs `transactions` vs unbounded `network_transactions`), causing cross-detector contradictions (e.g., `AML-S05` misses 120d dormancy while Graph detects it).
3. **Duplicated Static Configuration & Stale Artifacts:** `rules.yaml` and `data/aml_rules.yaml` duplicate the exact 1,142-line rule YAML; `data_generator/benchmark.py` bypasses `RulesEngineDetector` and uses obsolete weights `(0.35, 0.35, 0.30)`; `docs/MODEL_CARD.md`, `docs/ARCHITECTURE.md`, `reports/reproducibility_manifest.json`, and `sar_safety.py` document obsolete 16-feature/600-word/100-tree specifications; root `index.html` points to stale `v=5` instead of `frontend/index.html`'s `v=6`.
4. **Non-Atomic DB + Ledger Persistence:** Investigation creation issues 4+ independent DB commits (`create_case`, `save_analysis_run`, `update_case`, `append_audit_event`) and Scenario Studio mutations commit via SQLAlchemy before opening a separate `psycopg2` transaction for `audit_ledger`.
