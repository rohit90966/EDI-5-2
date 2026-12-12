# AML Sentinel — Complete System Architecture & Technical Documentation

**Repository:** `d:\Hackathon\HB`  
**Document Type:** Read-Only Architectural & Code-Verified Technical Reference (Presentation-Ready)  
**Verified Against Source Code:** 2026-12-12  

---

## 1. Document Scope & Ground-Truth Verification Policy

This document was produced strictly from direct inspection of the actual source code, configuration files, model metadata JSONs, database models, evaluation artifacts, and test files in `d:\Hackathon\HB`. Where documentation or historical notes (such as [`README.md`](file:///d:/Hackathon/HB/README.md)) differ from runtime code, the **actual runtime implementation** is treated as authoritative and the discrepancy is explicitly noted in **Section 18**.

---

## 2. Executive Overview

### What AML Sentinel Is
**AML Sentinel** is an end-to-end **Anti-Money Laundering (AML) Intelligence, Multi-Detector Investigation, and Suspicious Activity Report (SAR) Decision-Support Platform**. It pairs a FastAPI + PostgreSQL backend with a React 18 / Cytoscape.js investigation studio, combining three independent detection engines, point-in-time customer behavioural profiling, hybrid risk aggregation, statutory-vs-suspicion compliance policy gating, Retrieval-Augmented Generation (RAG) SAR drafting with strict validation, and a tamper-evident hash-chained audit ledger.

### Problem Statement
Traditional rule-only AML transaction monitoring relies on static scalar thresholds (e.g., cash deposits above a fixed INR limit) and surface alert metadata:
1. High false-positive rates when legitimate high-volume businesses, salaried bonuses, property purchases, or seasonal merchants cross static thresholds.
2. Blindness to multi-hop laundering topologies (circular round-tripping, split-and-merge pass-through, fan-in/fan-out) that stay below single-account thresholds.
3. Temporal leakage and baseline contamination when historical customer averages include transactions from the alert window itself or future dates.
4. Black-box ML alerts or ungrounded LLM narratives that invent figures, expose PII, or conflate statutory reporting triggers (CTR/CBWTR) with criminal money laundering.

### Proposed Solution, Project Objectives & Key Contributions
- **Database-First Point-in-Time Context ([`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py)):** Resolves customer ownership (`classify_customer_direction`), normalizes foreign currencies (`convert_to_inr`), enforces strict temporal cutoffs (`timestamp <= reference_end`), and isolates alert windows from pre-alert historical baselines.
- **Three Independent Detection Engines ([`detection/service.py`](file:///d:/Hackathon/HB/detection/service.py)):**
  1. YAML-driven deterministic Rules Engine (`rules.yaml`, version `4`, weight `0.35`).
  2. Segmented Isolation Forest + Cohort Peer Robust Scorer (`isoforest-v2.0-segmented`, schema `2026.4`, weight `0.25`).
  3. Causal NetworkX `MultiDiGraph` + Decimal FIFO Flow Matcher (`networkx-multigraph-v2.0-causal`, weight `0.40`).
- **Contextual Customer Behavioural Intelligence ([`ml/customer_behavior_profiler.py`](file:///d:/Hackathon/HB/ml/customer_behavior_profiler.py)):** Dynamically builds personal baselines (amount MAD, low-frequency burst velocity, ownership-resolved beneficiary HHI, direction-aware country novelty, circular hour statistics, dormancy, and 21d-vs-90d drift) without overwriting weights or suppressing independent evidence.
- **Policy Separation & Evidence Grounding ([`detection/policy.py`](file:///d:/Hackathon/HB/detection/policy.py), [`detection/evidence_pack.py`](file:///d:/Hackathon/HB/detection/evidence_pack.py)):** Separates statutory CTR/CBWTR/KYC obligations (`aml-policy-v2.0`) from `SAR_DRAFT_ELIGIBLE` cases requiring human approval (RBAC + four-eyes separation).
- **Tamper-Evident Audit Ledger ([`audit/ledger.py`](file:///d:/Hackathon/HB/audit/ledger.py)):** SHA-256 hash chaining, binary Merkle roots, HMAC-SHA256 checkpoints, and PostgreSQL advisory locking (`pg_advisory_xact_lock`).

### Target Users & Investigation Workflow
- **Compliance Analysts (`analyst`):** Triage alerts, run investigations, test custom typologies in AML Scenario Studio (`/studio/simulate`, `/studio/investigations`), inspect Cytoscape flow graphs, and submit review remarks/rejections.
- **Compliance Managers & Administrators (`manager`, `admin`):** Perform four-eyes final SAR approval/rejection, export ReportLab SAR PDFs, and reset demo fixtures (`/demo/reset`).

---

## 3. Complete System Architecture

### Major Architectural Layers
1. **Frontend Studio Interface ([`index.html`](file:///d:/Hackathon/HB/index.html), [`frontend/app.jsx`](file:///d:/Hackathon/HB/frontend/app.jsx) compiled to [`app.bundle.js`](file:///d:/Hackathon/HB/app.bundle.js)):** Pure React 18 SPA with Tailwind CSS and Cytoscape.js v3.30.2 providing 9 navigation views (Dashboard, New Investigation, Investigation Studio, AML Scenario Studio, Demonstration Lab, Scenario Evaluation, Rule Intelligence, Data Science Lab, Audit Ledger).
2. **Backend API & Services ([`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py), [`backend/scenario_studio.py`](file:///d:/Hackathon/HB/backend/scenario_studio.py), [`backend/demo_scenarios.py`](file:///d:/Hackathon/HB/backend/demo_scenarios.py), [`backend/schemas.py`](file:///d:/Hackathon/HB/backend/schemas.py)):** FastAPI `2.0.0` exposing authentication, customer readiness, database-first investigation execution, Scenario Studio CRUD/simulation, evaluation, review, PDF export, and ledger verification endpoints.
3. **Database & Persistence ([`backend/database.py`](file:///d:/Hackathon/HB/backend/database.py)):** PostgreSQL accessed via SQLAlchemy ORM (`Customer`, `KycRecord`, `Account`, `AccountOwnership`, `Transaction`, `AlertRecord`, `CustomScenario`) and `psycopg2` JSONB tables (`cases`, `audit_events`, `analysis_runs`, `audit_ledger`).
4. **Point-in-Time Data Enrichment ([`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py)):** `build_customer_readiness()`, `build_investigation_context()`, 3-hop bounded ego-network extraction, ownership resolution, FX conversion, and baseline gating.
5. **Detection Orchestrator & Three Engines ([`detection/service.py`](file:///d:/Hackathon/HB/detection/service.py)):** `MultiDetectorService` orchestrates `RulesEngineDetector` ([`rag_pipeline/rule_engine.py`](file:///d:/Hackathon/HB/rag_pipeline/rule_engine.py)), `IsolationForestDetector` ([`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py) + [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py)), and `GraphLaunderingDetector` ([`graph/graph_detector.py`](file:///d:/Hackathon/HB/graph/graph_detector.py) + [`graph/flow_matcher.py`](file:///d:/Hackathon/HB/graph/flow_matcher.py)).
6. **Customer Behavioural Profiler ([`ml/customer_behavior_profiler.py`](file:///d:/Hackathon/HB/ml/customer_behavior_profiler.py)):** `CustomerBehaviorProfiler` (`cbp-v1.0`) supplies contextual personal baselines, shrinkage, and interaction tags.
7. **Hybrid Risk Aggregation ([`detection/aggregator.py`](file:///d:/Hackathon/HB/detection/aggregator.py)):** `HybridRiskAggregator` (`aggregator-v2.0`) combines normalized detector scores (`0.35 / 0.25 / 0.40`), renormalizes missing/insufficient detectors, and applies bounded cross-detector overlap penalties (`<= 0.08`).
8. **AML Policy Evaluation ([`detection/policy.py`](file:///d:/Hackathon/HB/detection/policy.py)):** `AmlPolicyEngine` (`aml-policy-v2.0`) converts composite score + finding types/severities into `PolicyAction` without letting statutory rules or missing KYC become criminal suspicion.
9. **Canonical Evidence & RAG SAR Pipeline ([`detection/evidence_pack.py`](file:///d:/Hackathon/HB/detection/evidence_pack.py), [`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py), [`sar_safety.py`](file:///d:/Hackathon/HB/sar_safety.py)):** Standardized `evidence_pack` across SAR and non-SAR routes, ChromaDB + `all-MiniLM-L6-v2` retrieval, Groq LLM structured JSON drafting (with deterministic fallback), PII redaction, claim entailment checks, and ReportLab PDF export.
10. **Synthetic Data & Evaluation ([`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py), [`evaluation/evaluator.py`](file:///d:/Hackathon/HB/evaluation/evaluator.py), [`evaluation/baseline_vs_candidate.py`](file:///d:/Hackathon/HB/evaluation/baseline_vs_candidate.py)):** Multi-archetype customer-disjoint synthetic generator, v2 model training ([`ml/train_isoforest_v2.py`](file:///d:/Hackathon/HB/ml/train_isoforest_v2.py)), and promotion-gate evaluation harness.

### Mermaid Architecture Diagram (Actual Implemented Components)

```mermaid
flowchart TD
    UI["React 18 + Cytoscape UI (frontend/app.jsx)"] --> API["FastAPI Backend (backend/app.py)"]
    API --> PG["PostgreSQL + SQLAlchemy + psycopg2 (backend/database.py)"]
    API --> ENR["Database-First Enrichment (backend/enrichment.py)"]
    PG --> ENR
    ENR --> CBP["CustomerBehaviorProfiler (ml/customer_behavior_profiler.py)"]
    ENR --> MDS["MultiDetectorService (detection/service.py)"]
    MDS --> SNAP["AnalysisSnapshot (detection/snapshot.py)"]
    SNAP --> RE["RulesEngineDetector (detection/rules_adapter.py + rules.yaml v4)"]
    SNAP --> IF["IsolationForestDetector (ml/anomaly_detector.py + ml/peer_scorer.py)"]
    SNAP --> GD["GraphLaunderingDetector (graph/graph_detector.py + graph/flow_matcher.py)"]
    RE --> AGG["HybridRiskAggregator (detection/aggregator.py)"]
    IF --> AGG
    GD --> AGG
    AGG --> POL["AmlPolicyEngine (detection/policy.py)"]
    POL --> EP["Canonical Evidence Pack (detection/evidence_pack.py)"]
    CBP --> EP
    POL -->|"is_sar_draft_eligible = True"| RAG["SarRagService (rag_pipeline/pipeline_service.py)"]
    CHROMA["ChromaDB Vector Store (all-MiniLM-L6-v2)"] --> RAG
    GROQ["Groq API / Deterministic Fallback"] --> RAG
    RAG --> PDF["ReportLab SAR PDF Export (_build_pdf)"]
    MDS --> LEDGER["Hash-Chained Audit Ledger (audit/ledger.py)"]
    API --> LEDGER
```

### High-Level PowerPoint Architecture Diagram

```mermaid
flowchart LR
    A["Core Banking / Studio Inputs"] --> B["Point-in-Time Enrichment & Ownership Resolution"]
    B --> C["Engine 1: YAML Rules (0.35)"]
    B --> D["Engine 2: Segmented IF + Peer Scorer (0.25)"]
    B --> E["Engine 3: Causal Graph + Decimal FIFO (0.40)"]
    B --> F["Customer Behavioural Profiler (Context Only)"]
    C --> G["Hybrid Risk Aggregator + AML Policy Engine"]
    D --> G
    E --> G
    F --> H["Canonical Evidence Pack + RAG SAR Draft + PDF"]
    G --> H
    H --> I["Human Review (4-Eyes RBAC) + SHA-256 Audit Ledger"]
```

---

## 4. End-to-End Transaction Analysis Workflow

### Numbered Execution Flow (Tracing Actual Entry Points)
1. **HTTP Entry:** Analyst/Manager calls `POST /investigations` (`api_create_investigation`), `POST /demo/scenarios/{scenario_id}/run` (`api_run_demo_scenario`), or `POST /studio/investigations` (`api_studio_run_investigation`) in [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py) — all converging on `_execute_database_first_investigation()`. (For DB-free simulation, `POST /studio/simulate` invokes `simulate_custom_studio_scenario()` directly with the same `MultiDetectorService`.)
2. **Database Context & Readiness:** `build_investigation_context()` ([`backend/enrichment.py`](file:///d:/Hackathon/HB/backend/enrichment.py)) calls `build_customer_readiness()` to load `Customer`, latest `KycRecord`, `Account` + `AccountOwnership`, and customer `Transaction` rows from PostgreSQL.
3. **Point-in-Time Boundary & Window Split:** Computes `reference_end = window_end or alert_ts or max(valid_dt_pairs_all)`. Strictly filters `dt <= reference_end`. Separates `alert_window_transactions` (`alert_start <= dt <= reference_end`, default 7 days) from `prior_settled_pairs` (`baseline_lookback_start <= dt < alert_start`). Sets `has_historical_baseline = (prior_txn_count >= 5) and (prior_history_span_days >= 21)`.
4. **Ownership & Currency Normalization:** `classify_customer_direction()` resolves `inflow`, `outflow`, `internal_transfer`, or `unknown` from verified `owned_acc_ids`; `convert_to_inr()` converts FX amounts and tracks `unsupported_fx_currencies`.
5. **3-Hop Bounded Ego-Network:** Queries `Transaction` across up to 3 frontier hops strictly within `effective_lookback_start <= Transaction.timestamp <= reference_end` (limit 1,500 per hop, setting `ego_network_truncated=True` if reached). Fetches extra account metadata into `network_accounts` separate from `customer_accounts`.
6. **Dynamic Behavioural Profile:** Runs `CustomerBehaviorProfiler.profile_transaction()` on the target alert-window transaction using strictly prior settled history (`t_dt < target_ts`) and attaches `enrichment["behavioural_profile"]`.
7. **Case Shell & Snapshot Freeze:** `_execute_database_first_investigation()` masks PII via `mask_alert()`, persists initial `cases` row (`create_case`), and invokes `multi_detector.run_analysis()`. `MultiDetectorService.run_analysis()` strips untrusted `pattern` and `alert_type` keys and creates a SHA-256 `AnalysisSnapshot` via `create_analysis_snapshot()`.
8. **Three-Engine Execution:** Executes `RulesEngineDetector.analyze()`, `IsolationForestDetector.analyze_transactions()`, and `GraphLaunderingDetector.analyze()` (plus `match_financial_flows()`). Detector exceptions are caught cleanly and recorded as `DetectorStatus.FAILED` rather than silently converted to zero.
9. **Aggregation, Policy & Run Persistence:** `HybridRiskAggregator.aggregate()` combines scores; `AmlPolicyEngine.evaluate()` determines `PolicyAction` and `is_sar_draft_eligible`. `save_analysis_run(run_dict)` persists telemetry to PostgreSQL `analysis_runs`.
10. **SAR vs. Non-SAR Branch & Evidence Pack:**
    - If `is_sar_draft_eligible` is `True`: calls `SarRagService.process_alert()`, which performs ChromaDB RAG retrieval, constructs the grounded JSON prompt (redacted via `mask_alert`), invokes Groq LLM (or deterministic fallback if enabled/needed), validates claims/numbers/PII, and returns `final_sar` + canonical `evidence_pack`.
    - Otherwise: builds `evidence_pack` via `build_canonical_non_sar_evidence_pack()` and sets status to `INSUFFICIENT_DATA`, `ANALYSIS_FAILED`, `MANUAL_REVIEW_REQUIRED`, or `NO_SAR_REQUIRED`.
11. **Persistence, Audit Ledger & UI Delivery:** Calls `update_case()` and `append_audit_event()` (which appends a cryptographic block to `audit_ledger`), reloads via `get_case()`, attaches `latest_analysis_run` and `audit_events` in `build_case_response()`, and returns JSON to React (`InvestigationStudio`).

### End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    participant UI as "React UI (app.jsx)"
    participant API as "FastAPI (app.py)"
    participant ENR as "Enrichment (enrichment.py)"
    participant CBP as "CustomerBehaviorProfiler"
    participant MDS as "MultiDetectorService"
    participant AGG as "Aggregator + Policy"
    participant RAG as "SarRagService + Groq"
    participant DB as "PostgreSQL + Audit Ledger"

    UI->>API: "POST /investigations"
    API->>ENR: "build_investigation_context(customer_id, alert_id)"
    ENR->>DB: "Load Customer, KYC, Accounts, Transactions, 3-hop Net"
    DB-->>ENR: "Point-in-time bounded records (ts <= reference_end)"
    ENR->>CBP: "profile_transaction(target_txn, history)"
    CBP-->>ENR: "behavioural_profile (cbp-v1.0)"
    ENR-->>API: "enrichment context"
    API->>DB: "create_case()"
    API->>MDS: "run_analysis(sanitized_alert, enrichment)"
    MDS->>MDS: "Rules (0.35) + IF/Peer (0.25) + Graph/FIFO (0.40)"
    MDS->>AGG: "aggregate() -> evaluate()"
    AGG-->>MDS: "AnalysisRunRecord + PolicyDecision"
    API->>DB: "save_analysis_run()"
    alt "is_sar_draft_eligible == True"
        API->>RAG: "process_alert(alert, analysis_run)"
        RAG-->>API: "final_sar + evidence_pack"
    else "Non-SAR / Review / Insufficient"
        API->>API: "build_canonical_non_sar_evidence_pack()"
    end
    API->>DB: "update_case() + append_audit_event() -> audit_ledger"
    API-->>UI: "build_case_response() JSON"
```

---

## 5. Three Independent Detection Engines

### A. YAML Rules Engine ([`rules.yaml`](file:///d:/Hackathon/HB/rules.yaml), [`rag_pipeline/rule_engine.py`](file:///d:/Hackathon/HB/rag_pipeline/rule_engine.py), [`detection/rules_adapter.py`](file:///d:/Hackathon/HB/detection/rules_adapter.py))

- **Configuration & Versioning:** Authoritative source is [`rules.yaml`](file:///d:/Hackathon/HB/rules.yaml) (`version: 4`, `effective_date: "2026-12-10"`, `jurisdiction: "IN"`, `jurisdiction_risk_version: "jurisdiction-risk-v2026.10"`). `compute_rules_hash()` computes a runtime SHA-256 over `rules.yaml` and persists `rules_version` and `rules_hash` in `analysis_runs`.
- **Context Construction (`_build_context()`):** Deduplicates settled transactions (`_dedup_settled_list`), converts foreign currencies to INR via `convert_to_inr()`, dynamically derives alert span (`time_window_days`) and rolling 30-day windows, identifies cash transactions via `is_cash_transaction()`, evaluates per-account turnover and age anchored to `effective_ref_end`, and separates destination jurisdiction tiers using [`detection/jurisdiction_risk.py`](file:///d:/Hackathon/HB/detection/jurisdiction_risk.py).
- **Evidence Matching (`_match_evidence_transactions()`):** Attaches only transaction IDs that actually satisfy the specific rule conditions (never fabricating fallback evidence IDs).
- **Statutory vs. Suspicion Separation (`calculate_risk_score()`):** Rules with `finding_type` in `("STATUTORY_REPORTING_CONDITION", "KYC_REVIEW", "INSUFFICIENT_DATA", "NOT_APPLICABLE")` or `AML-S04F` are **excluded** from `score` calculation so CTR/CBWTR obligations and missing KYC do not inflate criminal suspicion. Suspicion score = `min(1.0, max(conf) + min(0.08, 0.025 * (n - 1)))`.

#### Complete Table of All 19 Implemented Rules in `rules.yaml` (Verified at Runtime)

| Rule ID | Category | Finding Type | Statutory vs. Configurable | Severity | Actual Threshold / Trigger Condition | Required Input Features |
|---|---|---|---|---|---|---|
| `AML-CBWTR` | `STATUTORY_REPORTING` | `STATUTORY_REPORTING_CONDITION` | `STATUTORY` | `LOW` | `max_cross_border_wire_inr > 500,000` | `derived.max_cross_border_wire_inr` |
| `AML-S03` | `CASH` | `STATUTORY_REPORTING_CONDITION` | `STATUTORY` | `LOW` | `max_cash_single_inr > 1,000,000` | `derived.max_cash_single_inr` |
| `AML-H01` | `CASH` | `STATUTORY_REPORTING_CONDITION` | `STATUTORY` | `MEDIUM` | `connected_cash_evidence == true` AND `connected_monthly_cash_total_inr > 1,000,000` | `derived.connected_monthly_cash_total_inr`, `derived.connected_cash_evidence` |
| `AML-S01` | `SINGLE_TXN` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `has_declared_income == true` AND `max_single_income_multiple > 5x` (Indiv) / `15x` (Biz) AND `>= INR 200,000` | `derived.has_declared_income`, `derived.max_single_income_multiple`, `derived.max_single_amount_inr` |
| `AML-S02` | `SINGLE_TXN` | `INVESTIGATION_REQUIRED` | `STATUTORY_THRESHOLD_WITH_PROFILE_CONTEXT` | `HIGH` | `has_declared_income == true` AND `is_foreign_destination == true` AND `max_foreign_wire_inr > 500,000` AND `> 3.0x` monthly income | `derived.has_declared_income`, `derived.max_foreign_wire_inr`, `derived.is_foreign_destination`, `derived.max_single_income_multiple` |
| `AML-S04` | `SANCTIONS` | `SANCTIONS_REVIEW` | `STATUTORY` | `CRITICAL` | `sanctions_match_confirmed == true` (UAPA Sec 51A / UNSC) | `derived.sanctions_match_confirmed` |
| `AML-S04F` | `SANCTIONS` | `SANCTIONS_REVIEW` | `CONFIGURABLE` | `MEDIUM` | `sanctions_fuzzy_hit == true` AND `sanctions_match_confirmed == false` | `derived.sanctions_fuzzy_hit`, `derived.sanctions_match_confirmed` |
| `AML-S05` | `SINGLE_TXN` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `max_dormancy_gap_days >= 90` AND `post_dormancy_max_txn_inr >= 200,000` AND `dormancy_explained == false` | `derived.max_dormancy_gap_days`, `derived.post_dormancy_max_txn_inr`, `derived.dormancy_explained` |
| `AML-001` | `CUSTOMER_BEHAVIOUR` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `txn.transaction_count > 20` (Indiv) / `50` (Biz) AND `total_amount_inr >= 40,000` | `txn.transaction_count`, `derived.total_amount_inr`, `derived.is_individual_segment` |
| `AML-002` | `CUSTOMER_BEHAVIOUR` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `txn_per_day > 5.0` (Indiv) / `15.0` (Biz) AND `total_amount_inr >= 40,000` | `derived.txn_per_day`, `derived.total_amount_inr`, `derived.segment_velocity_limit` |
| `AML-003` | `STRUCTURING` | `MONITORING_ALERT` | `CONFIGURABLE_AROUND_STATUTORY_LIMIT` | `HIGH` | `>= 3` txns in INR `700,001–999,999` within 30 days (`near_10l_timing_clustered == true`) | `derived.near_10l_count`, `derived.near_10l_timing_clustered` |
| `AML-004` | `CUSTOMER_BEHAVIOUR` | `MONITORING_ALERT` | `CONFIGURABLE` | `MEDIUM` | `total_amount_inr > 1,000,000` (Indiv) / `5,000,000` (Biz) | `derived.total_amount_inr`, `derived.segment_large_amount` |
| `AML-005` | `CUSTOMER_BEHAVIOUR` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `total_amount_inr > profile_max_amounts[occupation]` (default `1,000,000`; Biz min `2,500,000`) | `derived.total_amount_inr`, `derived.expected_max` |
| `AML-009` | `CUSTOMER_BEHAVIOUR` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `has_declared_income == true` AND `income_multiple > 5x` (Indiv) / `15x` (Biz) | `derived.has_declared_income`, `derived.income_multiple`, `derived.segment_income_multiple_limit` |
| `AML-010` | `CUSTOMER_BEHAVIOUR` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `has_historical_baseline == true` AND `new_counterparties_count >= 4` (Indiv) / `8` (Biz) AND `total_amount_inr > 200,000` | `derived.has_historical_baseline`, `derived.new_counterparties_count`, `derived.total_amount_inr` |
| `AML-013` | `CUSTOMER_BEHAVIOUR` | `MONITORING_ALERT` | `CONFIGURABLE` | `MEDIUM` | `account_type == "savings"` AND `transaction_count > 15` AND `total_amount_inr > 250,000` | `derived.account_type_lower`, `txn.transaction_count`, `derived.total_amount_inr` |
| `AML-A01` | `ACCOUNT_ACTIVITY` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | `has_positive_account_balance == true` AND per-account turnover ratio `> 10.0x` AND turnover `>= 200,000` | `derived.has_positive_account_balance`, `derived.account_max_turnover_ratio`, `derived.account_max_turnover_inr` |
| `AML-A02` | `ACCOUNT_ACTIVITY` | `MONITORING_ALERT` | `CONFIGURABLE` | `HIGH` | Individual segment + account age `<= 90` days (anchored to `reference_end`) AND account volume `> 500,000` | `derived.new_account_disproportionate`, `derived.is_individual_segment` |
| `AML-008` | `STRUCTURING` | `MONITORING_ALERT` | `CONFIGURABLE` | `MEDIUM` | `>= 6` settled cash txns in INR `35,000–49,999` within 30 days | `derived.near_50k_count` |
| `AML-007` | `RAPID_MOVEMENT` | `MONITORING_ALERT` | `CONFIGURABLE` | `MEDIUM` | `transaction_count >= 2` AND `time_window_days <= 3` AND `is_foreign_destination == true` AND `max_foreign_wire_inr >= 100,000` | `txn.time_window_days`, `derived.is_foreign_destination`, `derived.max_foreign_wire_inr` |
| `AML-T01` | `TBML` | `INVESTIGATION_REQUIRED` | `CONFIGURABLE` | `HIGH` | `tbml_unexplained_variance_pct >= 20.0%` (excluding documented partial/FX variance) | `derived.tbml_unexplained_variance_pct` |
| `AML-K01` | `IDENTITY_OWNERSHIP` | `KYC_REVIEW` | `STATUTORY_CDD_GATE` | `MEDIUM` | `kyc_unverified == true` AND `total_amount_inr >= 200,000` | `derived.kyc_unverified`, `derived.total_amount_inr` |
| `AML-006` | `GEOGRAPHIC_RISK` | `INVESTIGATION_REQUIRED` | `STATUTORY_DATED_LIST` | `HIGH` | Any destination in FATF Call for Action (`IR`, `KP`, `MM`) | `derived.destination_countries` |
| `AML-G03` | `GEOGRAPHIC_RISK` | `MONITORING_ALERT` | `CONFIGURABLE_DATED_LIST` | `MEDIUM` | Destination in Internal Offshore Corridors (`AE`, `KY`, `PA`, `BS`, `SC`, `MU`, `VU`) AND `total_amount_inr >= 200,000` | `derived.destination_countries`, `derived.total_amount_inr` |
| `AML-G02` | `GEOGRAPHIC_RISK` | `MONITORING_ALERT` | `CONFIGURABLE_DATED_LIST` | `MEDIUM` | Destination in FATF Grey List (18 countries, Oct 2026) AND `grey_list_corroborated == true` (`>= 250,000` + corroborating risk signal) | `derived.destination_countries`, `derived.grey_list_corroborated` |

*Correction note:* Counting the entries above shows **`25` enabled rules** in `rules.yaml` (3 statutory reporting rules + 22 monitoring/sanctions/CDD rules), whereas earlier project docs referred to "19 rules".

---

### B. Machine Learning Anomaly Detection ([`ml/features.py`](file:///d:/Hackathon/HB/ml/features.py), [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py), [`ml/peer_scorer.py`](file:///d:/Hackathon/HB/ml/peer_scorer.py))

- **Why Unsupervised Learning Is Used:** Verified real-bank SAR labels do not exist in the workspace (`"autoencoder": "NOT_IMPLEMENTED"`). Unsupervised `IsolationForest` is fitted exclusively on benign customer windows so it learns normal transaction manifolds without memorizing synthetic attack signatures.
- **Active Artifact & Schema:**
  - Active model: [`ml/artifacts/isoforest_v2.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2.pkl) (`model_version = "isoforest-v2.0-segmented"`, `feature_schema_version = "2026.4"`, `21` features, `contamination = 0.015`, `random_state = 202612`, artifact SHA-256 `e5fc6f34e26e57be8a98b7b5d649be71aab0490e03d64f876d0027c237815289`).
  - Verified at load time (`load_model`) against `_meta.json` SHA-256 checksum and exact `FEATURE_NAMES_V2` order.
- **4 Behavioral Peer Cohorts (`resolve_customer_cohort`):** Routes by `occupation`, `customer_type`, `declared_income`, and median 30d ticket/velocity into: `INDIVIDUAL_RETAIL`, `MICRO_UPI_MERCHANT`, `SME_CORPORATE_PG`, or `CROSS_BORDER_TRADE` (plus `GLOBAL` fallback). Never routes using `alert_type` or `pattern`.
- **21 Active Features (`FEATURE_NAMES_V2`, Schema `2026.4`):**
  1. `amount_log_inr`: `log1p(INR amount)`
  2. `amount_to_median_ratio`: `target_inr / (personal_prior_median + 1e-4)` (capped `100.0`)
  3. `amount_mad_zscore`: `(target_inr - med) / (1.4826 * max(mad, 0.20*med, 1000) + 1e-4)` (`[-20, 50]`)
  4. `rolling_count_24h`: settled count in `[t - 24h, t)`
  5. `velocity_ratio_24h_to_30d`: `rolling_count_24h / max(rate_30d_per_day, 1.0)` (if `rolling_count_30d >= 3`)
  6. `rolling_count_7d`: settled count in `[t - 7d, t)`
  7. `amount_7d_to_30d_ratio`: `rolling_amount_7d / rolling_amount_30d`
  8. `rolling_count_30d`: settled count in `[t - 30d, t)`
  9. `rolling_amount_30d_log_inr`: `log1p(rolling_amount_30d)`
  10. `unique_counterparties_30d`: distinct ownership-resolved counterparties in 30d
  11. `new_counterparties_ratio_30d`: fraction of 30d counterparties unseen prior to `t - 30d`
  12. `velocity_txns_per_day`: `rolling_count_7d / 7.0`
  13. `hour_sin`, 14. `hour_cos`: circular hour-of-day encoding
  15. `day_of_week`: weekday integer `0..6`
  16. `inflow_outflow_ratio`: ownership-resolved `credits_30d / debits_30d` (capped `10.0`)
  17. `is_cross_border`: binary `1.0` if origin or destination is non-IN
  18. `cash_txn_ratio_30d`: share of 30d txns via `CASH` channel/type
  19. `channel_diversity_30d`: count of unique 30d channels
  20. `dormancy_gap_days`: days since latest strictly prior transaction
  21. `burst_concentration_ratio`: `(rolling_amount_24h + target_inr) / max(rolling_amount_30d + target_inr, 1.0)`
- **Maturity Gate & Cold-Start Handling (`analyze_transactions`):** Computes exact strictly-prior valid transaction counts (`t_dt < target_dt`, deduplicated & settled). If `< 5` strictly prior transactions or `has_historical_baseline is False`, returns `DetectorStatus.PARTIAL` with conservative cold-start score (`calibrate_ecdf_score * 0.40` clamped to `[0.05, 0.30]`).
- **Score Calculation & Peer Blending:**
  - `if_norm = calibrate_ecdf_score(raw_score, calibration_raw[cohort])` (empirical piecewise quantile calibration fitted strictly on `VAL` benign windows, mapping normal core to `[0.04, 0.25]` and extreme `< 0.5th percentile` tail to `0.68..0.98`).
  - `PeerRobustScorer.score_row()` evaluates `16` non-redundant features against cohort `(median, floored_scale)`, takes top-5 RMS robust Z-score (`rms_z`), and maps via sigmoid `1 / (1 + exp(-(rms_z - 3.4) * 0.95))`.
  - **Final ML score per transaction:** `norm_s = 0.60 * if_norm + 0.40 * peer_score`. Outlier finding `BEHAVIORAL_OUTLIER` fires only when `strictly_prior_counts[idx] >= 5` AND `((pred == -1 and norm_s >= 0.64) or norm_s >= 0.68)`. Attributions come from `peer_drivers` (or `compute_feature_attributions` using `self.feature_names`).

---

### C. Graph-Based Detection Engine ([`graph/graph_builder.py`](file:///d:/Hackathon/HB/graph/graph_builder.py), [`graph/graph_detector.py`](file:///d:/Hackathon/HB/graph/graph_detector.py), [`graph/flow_matcher.py`](file:///d:/Hackathon/HB/graph/flow_matcher.py))

- **Graph Representation:** `nx.MultiDiGraph` (directed multigraph preserving parallel transactions between the same endpoints). Deduplicates by `txn_id`, excludes `PENDING`/`REVERSED`/`FAILED`/`CANCELLED`/`VOID`/`REJECTED` and reversal targets, requires valid timestamps and verified endpoints (never fabricates fake `CP_` nodes or `datetime.now()` timestamps). Deterministic sort before bounded truncation (`max_transactions=2000`, reporting `was_truncated` in `data_completeness`).
- **Decimal FIFO Flow Matcher (`match_financial_flows`):** Uses `Decimal` arithmetic (`0.01` precision), isolates each `(account_id, currency)` pair, matches explicit `reference_id` links first (`DIRECT_REFERENCE_LINKED`) within `max_window_hours = 72.0`, then matches remaining outflows chronologically (`t_in <= t_out`, `delta <= 72h`) as `INFERRED_AMOUNT_TIME_FLOW`, guaranteeing `total_matched <= min(total_inflow, total_outflow)` and explicitly reporting `retained_amount`, `unmatched_inflow_amount`, and `unmatched_outflow_amount`.
- **Implemented Graph Typologies (`graph_detector.py`):**
  1. `RAPID_PASS_THROUGH`: FIFO matched inflow->outflow within `72h` (`>= INR 200,000`, `pass_through_ratio >= 0.55`).
  2. `POTENTIAL_MULE_NETWORK`: Pass-through hub/student/low-income profile forwarding rapid credits.
  3. `CIRCULAR_FUNDS_FLOW`: Bounded causal backtracking (`_find_causal_flow_conserving_cycle`) requiring chronological edge ordering `t(e_0) <= ... <= t(e_{k-1})`, same currency, `<= 168h`, and flow conservation `min/max >= 0.50` (for `k=3..5` cycles plus 2-node high-value ping-pong).
  4. `COLLECTION_DISTRIBUTION_HUB`, `FAN_IN`, `FAN_OUT`: Distinct external counterparties `>= 4` (`fan_window_hours = 168h`, `min_fan_amount = 200,000`), skipping verified commercial/PG accounts unless unverified or extreme concentration.
  5. `MULTI_HOP_LAYERING`: Causal chronological paths of length `>= 3` hops (`max_layering_hops = 6`, `<= 168h`).
  6. `SCATTER_GATHER`: Origin `S` dispersing to `{M_i}` which later consolidate to `D` (`D != S`, `<= 120h`).
  7. `CROSS_BORDER_CHAINS`: Foreign/multi-hop chains scored using `jurisdiction_risk.py` tiers rather than penalizing all foreign wires equally.
  8. `STRUCTURING`, `DORMANT_ACCOUNT_ACTIVATION`, `UNUSUAL_COUNTERPARTY_NETWORK`: Account-level graph corroboration (`90d` dormancy without documented explanation; `>= 4` new counterparties in `14d` with `>= 70%` new ratio and `>= INR 200,000`).
  9. `SHARED_BENEFICIAL_OWNERSHIP`: Scoped strictly to customer-owned/joint accounts (`>= 3` accounts, `>= 3` inter-account transfers, `>= INR 200,000` INR-eq via `convert_to_inr()`).
- **Graph Score:** `min(1.0, max(finding.score) + min(0.05, 0.015 * (distinct_finding_codes - 1)))`, weighted at `0.40`.

---

## 6. Customer Behavioural Profiler ([`ml/customer_behavior_profiler.py`](file:///d:/Hackathon/HB/ml/customer_behavior_profiler.py))

- **Role:** Supporting point-in-time contextual intelligence (`PROFILER_VERSION = "cbp-v1.0"`). It is **not** a fourth weighted engine in `HybridRiskAggregator`; aggregation weights remain `0.35 / 0.25 / 0.40`, and behavioural familiarity can **never** suppress sanctions, statutory thresholds, rules, or graph findings.
- **Baselines & Dimensions:**
  1. `amount_deviation`: Personal INR median, MAD with floor `max(1.4826*mad, 0.20*med, 1000.0)`, p95, p99, IQR, and ratio.
  2. `frequency_deviation`: Personal daily rate (`n / max(span_days, 1)`), 24h & 7d burst ratios (avoiding `max(rate, 1.0)` masking on low-frequency customers), plus inter-transaction interval median/MAD in hours.
  3. `beneficiary_novelty` & `beneficiary_concentration`: Ownership-resolved external counterparties (excluding internal self-transfers), first-time flag, prior frequency, top beneficiary share, and Herfindahl-Hirschman Index (`HHI = sum((c/N)^2)`).
  4. `country_novelty`: Direction-resolved (`destination_country` for outflows, `origin_country` for inflows); established foreign corridors score `LOW`, new foreign corridors score `HIGH`.
  5. `channel_novelty`, `temporal_deviation`, `dormancy_change`: Channel familiarity, circular hour-of-day mean & resultant vector length `R` (flagging off-hour deviations only when `R >= 0.40` and angular diff `>= 6h`), and gap since latest prior transaction (`DORMANT_GAP_DAYS = 45.0`).
  6. `drift_signal`: Compares recent `21d` (`>= 3` txns) vs. prior `21–90d` (`>= 5` txns) using median shift ratio, rate shift ratio, Total Variation Distance (`TVD = 0.5 * sum(|p - q|)`) on beneficiaries/countries/channels, and HHI shift. A single outlier never triggers drift.
  7. **Empirical-Bayes Shrinkage (`history_quality`):** `personal_weight = n / (n + 10.0)` blends log-INR median and daily frequency rate with cohort `PeerRobustScorer` priors when `1 <= n < 15`, tagging `PERSONAL`, `SHRUNK`, `COHORT_ONLY`, or `INSUFFICIENT_DATA`.

---

## 7. Hybrid Risk Aggregation ([`detection/aggregator.py`](file:///d:/Hackathon/HB/detection/aggregator.py))

- **Configured Weights (`DEFAULT_WEIGHTS`, `AGGREGATOR_VERSION = "aggregator-v2.0"`):**
  - `rules_engine`: **`0.35`**
  - `isolation_forest`: **`0.25`**
  - `graph_detector`: **`0.40`**
- **Aggregation Formula:**
  1. Active detectors (status `COMPLETE` or `PARTIAL`) contribute `clamp(normalized_score, 0, 1) * weight` to `effective_score` and `weight` to `active_weight_sum`.
  2. Inactive detectors (`FAILED`, `INSUFFICIENT_DATA`, or unexecuted) are excluded from `active_weight_sum`, added to `reweighted_detectors`, and emit explicit `data_quality_warnings`.
  3. Correlated cross-detector **overlap penalties** (capped at `0.08`):
     - `-0.03`: Rules structuring (`AML-001`/`003`/`008`) + Graph `STRUCTURING`
     - `-0.03`: Rules rapid/geo (`AML-007`/`006`/`G02`/`G03`) + Graph `RAPID_PASS_THROUGH` or `CROSS_BORDER_CHAINS`
     - `-0.03`: Rule `AML-S05` + Graph `DORMANT_ACCOUNT_ACTIVATION`
     - `-0.02`: Rule `AML-010` + Graph `UNUSUAL_COUNTERPARTY_NETWORK`/`FAN_IN`/`FAN_OUT`
     - `-0.02`: ML `BEHAVIORAL_OUTLIER` + volume/velocity rules + any Graph finding
  4. `final_composite = clamp(round((effective_score / active_weight_sum) - overlap_penalty, 4), 0.0, 1.0)` (or `0.0` if `active_weight_sum == 0`).
- **Status & Tier Rules:** Never classifies `FAILED` or `active_weight_sum == 0` as `LOW` (`risk_tier = "UNKNOWN"` if `active_weight_sum == 0` or `has_failure and final_composite < 0.50`; `CRITICAL >= 0.75`, `HIGH >= 0.50`, `MEDIUM >= 0.25`, `LOW < 0.25`).
- **Worked Example:** Suppose Rules=`0.90` (`COMPLETE`, with `AML-001`, `AML-007`), Isolation Forest=`0.30` (`PARTIAL` cold-start), Graph=`0.85` (`COMPLETE`, with `RAPID_PASS_THROUGH`):
  - `effective_score = 0.90*0.35 + 0.30*0.25 + 0.85*0.40 = 0.315 + 0.075 + 0.340 = 0.730`
  - `active_weight_sum = 1.00`
  - `overlap_penalty = 0.03` (for `AML-007` + `RAPID_PASS_THROUGH`)
  - `final_composite = round((0.730 / 1.00) - 0.03, 4) = 0.7000` (`HIGH` tier, `PARTIAL` overall status due to cold-start IF).

---

## 8. AML Policy Engine ([`detection/policy.py`](file:///d:/Hackathon/HB/detection/policy.py))

`AmlPolicyEngine` (`POLICY_VERSION = "aml-policy-v2.0"`, `sar_draft_threshold = 0.50`, `review_threshold = 0.25`) evaluates deterministic gates in strict priority order:
1. `status == FAILED` -> `PolicyAction.ANALYSIS_FAILED` (`TECHNICAL_FAILURE`, `requires_analyst_review=True`, `is_sar_draft_eligible=False`).
2. `status == INSUFFICIENT_DATA` -> `PolicyAction.INSUFFICIENT_DATA` (`MANUAL_REVIEW_REQUIRED`, `is_sar_draft_eligible=False`).
3. Any detector `FAILED` (`failed_detectors` non-empty) -> `PolicyAction.MANUAL_REVIEW_REQUIRED` (blocks automated SAR).
4. **SAR Draft Eligibility (`SAR_DRAFT_ELIGIBLE`):** Filters out non-suspicion types (`STATUTORY_REPORTING_CONDITION`, `KYC_REVIEW`, `INSUFFICIENT_DATA`, `NOT_APPLICABLE`, `AML-S04F`). Triggers `SAR_DRAFT_ELIGIBLE` (`is_sar_draft_eligible=True`) **only if**:
   - `has_critical`: any suspicion `CRITICAL` finding from `rules_engine`/`graph_detector` (or from IF when `composite_score >= 0.35`), **OR**
   - `composite_score >= 0.50`, **OR**
   - `>= 2` `HIGH`/`CRITICAL` rule suspicion findings, **OR**
   - `>= 2` `HIGH`/`CRITICAL` graph findings.
   (`escalation_level = "ENHANCED"` if `has_critical or score >= 0.75` else `"STANDARD"`).
5. **Analyst Review (`ANALYST_REVIEW_REQUIRED`):** Triggers if `composite_score >= 0.25`, any finding exists (including CTR/CBWTR/KYC/fuzzy sanctions), non-IF detector is `PARTIAL`, or data quality exclusions occurred with `PARTIAL`/`INSUFFICIENT_DATA`. (Benign cold-start IF `PARTIAL` with zero findings and clean data is **not** forced into manual review.)
6. **Clean Closure:** Otherwise `NO_ADDITIONAL_REVIEW_TRIGGERED`.

---

## 9. Evidence Generation & Explainability ([`detection/evidence_pack.py`](file:///d:/Hackathon/HB/detection/evidence_pack.py))

All SAR (`SarRagService._build_evidence_pack`) and non-SAR (`build_canonical_non_sar_evidence_pack`) endpoints emit a **unified canonical evidence-pack schema**:
- `findings`: Raw serialized `DetectionFinding` dicts across Rules, IF, and Graph (empty `[]` if none).
- `suspicion_indicators`: Normalized per-finding explainability entries (`finding_code`, `typology`, `detector_id`, `confidence`, `observation`, `evidence_txns`, `graph_path`, `why_flagged`, `regulation`).
- `rule_summary`: Structured rule/detector breakdown table used by UI and ReportLab PDF export.
- `flow_matching`: Exact `Decimal` FIFO matched links, pass-through ratios, and unmatched/retained amounts per `(account_id, currency)`.
- `data_completeness`: Node/edge counts, excluded/duplicate/invalid-ts counts, truncation flags, and snapshot quality.
- `limitations`: Deduplicated list combining readiness `missing_items`, graph limitations, and `data_quality_warnings`.
- `provenance`: `run_id`, `snapshot_hash`, `as_of_time`, `rules_version`, `rules_hash`, `model_versions`, `feature_schema_version`, `policy_version`, `aggregator_version`, `generated_at`.
- `behavioural_profile`: Complete `CustomerBehaviorProfiler` output when transactions exist (empty/omitted only if absent).
- Backward-compatible keys preserved: `verified_facts`, `inferred_fund_flows`, `missing_information`, `multi_detector_summary`, `evidence_buckets`.

---

## 10. RAG & Generative AI Integration ([`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py), [`sar_safety.py`](file:///d:/Hackathon/HB/sar_safety.py))

- **Purpose:** Used strictly for **SAR narrative drafting explanation** *after* deterministic detection and policy gating decide `is_sar_draft_eligible == True`—never used for risk scoring or detection.
- **Retrieval:** Embeds a query built strictly from independently discovered findings (`build_rag_query`) using `SentenceTransformer("all-MiniLM-L6-v2")` against ChromaDB collection `"sar_knowledge"` (`CHROMA_DB_PATH`, top candidates truncated to `1,800` chars).
- **Prompt & Privacy Construction (`_build_prompt_bundle`):** Masks all alert/nested PII (`mask_alert` via `_redact_nested_pii`), injects verified facts, multi-detector summaries, `flow_matching` summaries, readiness limitations, and valid `TXN_...` evidence buckets. Demands strict 5-paragraph JSON (`paragraphs` + sentence-level `sentences` with `evidence` IDs).
- **Configured LLM Provider:** Currently targets **Groq API** (`https://api.groq.com/openai/v1/chat/completions`, default `GROQ_MODEL="openai/gpt-oss-120b"`, fallback list `openai/gpt-oss-20b,qwen/qwen3.8-27b`, requiring `GROQ_API_KEY`).
- **Validation & Hallucination Controls (`_validate_narrative`):** Checks 14 automated gates: 5 paragraphs, `150–600` words, zero PII leak (`detect_pii_leak`), zero bracket placeholders, matched discovered typology, no bullet lists, FIU filing statement, **all numbers bounded** to verified input numbers, `>= 60%` sentences anchored with `TXN_` IDs, real non-empty evidence IDs, **claim-evidence entailment** (`_verify_claim_entailment`), no vague quantifiers (`multiple`, `several`, `various`, `many`, `some`), and reasoning words (`indicating`, `suggesting`, `consistent with`, `demonstrating`). Hard-blocks storage if PII leaks.
- **LLM Fallback:** When `SAR_DETERMINISTIC_FALLBACK_ON_LLM_ERROR` is enabled (default `"true"`) and Groq errors/rate-limits occur, `_build_deterministic_fallback_narrative()` generates a grounded 5-paragraph narrative from verified backend findings and records `generation_mode = "DETERMINISTIC_FALLBACK"` and `LLM_FALLBACK_USED`.

---

## 11. Database & Backend Architecture ([`backend/database.py`](file:///d:/Hackathon/HB/backend/database.py), [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py))

### Main Entities & Database ER Diagram (Verified from ORM + DDL)

```mermaid
erDiagram
    customers ||--o{ accounts : "owns"
    customers ||--o{ kyc_records : "verifies"
    customers ||--o{ account_ownerships : "holds"
    accounts ||--o{ account_ownerships : "mapped_via"
    accounts ||--o{ transactions : "records"
    customers ||--o{ alerts : "triggers"
    customers ||--o{ custom_scenarios : "models"
    cases ||--o{ analysis_runs : "executes"
    cases ||--o{ audit_events : "logs"
    cases ||--o{ audit_ledger : "chains"

    customers {
        string customer_id PK
        string name
        string full_name
        string occupation
        float declared_income
        string customer_type
        string risk_rating
        boolean is_demo
    }
    kyc_records {
        string kyc_id PK
        string customer_id FK
        string verification_status
        string identity_document_reference
        string address_verification_status
    }
    accounts {
        string account_id PK
        string customer_id FK
        string account_type
        string currency
        string country
        float current_balance
        datetime opened_date
        boolean is_joint
    }
    account_ownerships {
        string ownership_id PK
        string account_id FK
        string customer_id FK
        string ownership_role
        float ownership_percentage
    }
    transactions {
        string txn_id PK
        string account_id FK
        string from_account_id
        string to_account_id
        float amount
        string currency
        string txn_type
        string transaction_type
        string channel
        string status
        datetime timestamp
    }
    cases {
        uuid case_id PK
        string alert_id
        string customer_id
        string status
        float risk_score
        string risk_level
        jsonb evidence_pack
        jsonb final_sar
        jsonb analyst_review
    }
    analysis_runs {
        string run_id PK
        uuid case_id FK
        string snapshot_hash
        float composite_score
        string risk_tier
        string policy_action
        string rules_version
        jsonb model_versions
        jsonb detector_results
        jsonb findings
    }
    audit_ledger {
        bigint sequence_number PK
        uuid event_uuid
        uuid case_id FK
        string actor_id
        string action_type
        string payload_hash
        string prev_hash
        string block_hash
    }
```

### API Endpoint Groups (`backend/app.py`)
- **Health & Auth:** `GET /health`, `POST /login` (PBKDF2-HMAC-SHA256 120k iterations + HS256 JWT; `validate_runtime_security_config()` fails closed in `production`/`staging` if `JWT_SECRET_KEY`, `LEDGER_HMAC_SECRET`, or default passwords are unset/weak).
- **Database Inspection:** `GET /customers`, `GET /customers/{customer_id}`, `.../kyc`, `.../accounts`, `.../transactions`, `.../readiness`, `GET /alerts`.
- **Investigations & Cases:** `POST /investigations`, `GET /investigations/{id}`, `GET /investigations/{id}/graph`, `GET /cases`, `POST /cases`, `GET /cases/{id}`, `GET /cases/{id}/audit`, `POST /cases/{id}/review` (4-eyes RBAC: `analyst` cannot `APPROVE`, creator cannot self-approve), `POST /cases/{id}/replay`, `GET /cases/{id}/export/pdf` (`manager`/`admin` only).
- **Telemetry & Audit Ledger:** `GET /cases/{id}/analysis-runs`, `.../latest`, `GET /analysis-runs/{id}`, `.../findings`, `GET /cases/{id}/ledger`, `GET /audit/ledger/verify`.
- **Scenario Studio & Demo Lab:** `GET /demo/scenarios`, `POST /demo/scenarios/{id}/run`, `POST /demo/evaluate`, `POST /demo/reset`, CRUD routes `/studio/customers`, `/studio/accounts`, `/studio/account-ownerships`, `/studio/transactions` (plus bulk/CSV), `/studio/scenarios`, `POST /studio/investigations`, plus `GET /studio/templates` (12 templates) and `POST /studio/simulate` (stateless DB-free simulation).
- **Analytics & Catalog:** `GET /analytics/data-science`, `GET /rules/catalog`.
- **Background Processing:** Not implemented (all HTTP routes run synchronously).

---

## 12. Frontend & Investigation Workflow ([`frontend/app.jsx`](file:///d:/Hackathon/HB/frontend/app.jsx))

- **Technology:** Single-file React 18 JSX (`frontend/app.jsx`) compiled to `app.bundle.js` with Tailwind CSS CDN and Cytoscape.js v3.30.2.
- **Navigation Views (`App`):**
  1. `DashboardView`: Filters/lists investigation cases, status/risk badges, SAR/demo indicators.
  2. `NewInvestigationView`: Customer search, open alerts picker, lookback window selector -> `POST /investigations`.
  3. `InvestigationStudio`: Five internal tabs mapping directly to backend payloads:
     - **Overview & Risk Breakdown:** `latest_analysis_run.detector_results` (`0.35` Rules, `0.25` Isolation Forest, `0.40` Graph), `policy_decision`, `completeness.limitations`, historical deposit comparison.
     - **Customer, KYC & Flow Matching:** KYC status + `flow_matching.account_summaries` FIFO metrics.
     - **Interactive Transaction Graph:** `CytoscapeTransactionGraph` (`GET /investigations/{id}/graph`).
     - **Detector Findings & Timeline:** Ranked findings, evidence `TXN_` tags, chronological table.
     - **SAR Narrative, Review & Audit Trail:** Displays `final_sar.narrative`, determinism replay (`POST /cases/{id}/replay`), four-eyes review actions, PDF export, and `audit_events`.
  4. `ScenarioStudioView`: Create synthetic customers/accounts/ownerships/transactions/CSV imports and trigger `/studio/investigations` (backed by DB; stateless `/studio/simulate` templates exist on the backend API).
  5. `DemoLabView` & `EvaluationDashboardView`: Provisions/runs the 27+ adversarial demo scenarios (`POS_01`..`POS_14`, `NEG_15`..).
  6. `RuleIntelligenceView`, `DataScienceLab`, `AuditLedgerExplorer`: Inspect `/rules/catalog`, `/analytics/data-science`, and `/audit/ledger/verify` Merkle/HMAC checkpoints.

---

## 13. Synthetic Data Generation & Evaluation

### Cohort v2 Generator ([`data_generator/cohort_v2.py`](file:///d:/Hackathon/HB/data_generator/cohort_v2.py))
- **Composition ([`evaluation/dataset_v2_manifest.json`](file:///d:/Hackathon/HB/evaluation/dataset_v2_manifest.json), seed `202612`):** **850 customers**, **38,821 isolated transaction windows** across **23 archetypes**:
  - **14 Legitimate & Hard-Negative Archetypes:** `SALARIED_RETAIL`, `FREELANCER_CONSULTANT`, `MICRO_UPI_RETAIL`, `AFFLUENT_SALARIED`, `SEASONAL_SME_RETAIL`, `CASH_INTENSIVE_WHOLESALE`, `PAYMENT_GATEWAY_MERCHANT`, `CORPORATE_PAYROLL_TREASURY`, `IMPORT_EXPORT_TRADER`, `COLD_START_BENIGN`, `LEGIT_PROPERTY_OR_MEDICAL`, `LEGIT_FAMILIAR_REMITTANCE_SURGE`, `LEGIT_DORMANT_RETURN`, `LEGIT_NEW_SUPPLIER_BUSINESS`.
  - **9 Suspicious Archetypes:** `SUSPICIOUS_STRUCTURING_SMURFING`, `SUSPICIOUS_LAYERING_PASS_THROUGH`, `SUSPICIOUS_VELOCITY_BURST`, `SUSPICIOUS_CIRCULAR_FLOW`, `SUSPICIOUS_FAN_IN`, `SUSPICIOUS_FAN_OUT`, `SUSPICIOUS_BENEFICIARY_GEO_ANOMALY`, `SUSPICIOUS_DORMANT_ACTIVATION`, `SUSPICIOUS_FAMILIAR_BENEFICIARY_LAYERING`.
- **Leakage & Split Guarantees:** Customer-disjoint `60/20/20` split (`TRAIN`: 526 customers / 23,731 windows with `20,798` strictly benign used for training; `VAL`: 162 customers / 7,577 windows with `+7d` shift for ECDF calibration; `TEST`: 162 customers / 7,513 windows with `+14d` shift held out).

### Verified Benchmark Results ([`evaluation/baseline_vs_candidate_results.json`](file:///d:/Hackathon/HB/evaluation/baseline_vs_candidate_results.json), Synthetic Only)
*All figures below are synthetic test-split metrics (`[42, 101, 202]`), not real-world production AML performance.*

| Metric (3-Seed Mean ± Std) | Active Baseline (`isoforest_v2.pkl`) | Candidate (`isoforest_v2_candidate.pkl` + `CustomerBehaviorProfiler`) |
|---|---|---|
| Precision / Recall / F1 | `0.5538` / `1.0000` / `0.7129` | `0.5538` / `1.0000` / `0.7129` |
| Overall FPR | `0.2302` | `0.2302` |
| Composite PR-AUC / ROC-AUC | `0.9207 ± 0.0028` / `0.9683 ± 0.0018` | `0.9209 ± 0.0026` / `0.9683 ± 0.0018` |
| ML-Only PR-AUC / ROC-AUC | `0.9951 ± 0.0043` / `0.9986 ± 0.0012` | `0.9897 ± 0.0071` / `0.9971 ± 0.0019` |
| Hard-Negative FPR | `0.5833` | `0.5833` |
| Alerts / 1,000 Customers | `401.23` | `401.23` |
| Behavioural Evidence Completeness | `0.0000` | `1.0000` |

- **Promotion Gate Decision (`RETAIN_BASELINE`):** Passed `zero_leakage`, `schema_compatible`, `no_f1_or_recall_regression`, `multi_seed_stability`, and `meaningful_improvement` (`9/9` behavioural dimension checks passed), **failed `hard_negative_fpr_bounded` (`0.5833 > 0.15`)** due to rule/graph escalations on `SEASONAL_SME_RETAIL`, `PAYMENT_GATEWAY_MERCHANT`, `LEGIT_PROPERTY_OR_MEDICAL`, and `LEGIT_FAMILIAR_REMITTANCE_SURGE`. Therefore [`isoforest_v2.pkl`](file:///d:/Hackathon/HB/ml/artifacts/isoforest_v2.pkl) remains active.

---

## 14. Security, Reliability & Data Integrity

### Implemented Protections
- **Fail-Closed Production Auth:** PBKDF2-HMAC-SHA256 (`120,000` iterations), HS256 JWT, RBAC (`analyst`, `manager`, `admin`), four-eyes check blocking creator self-approval, fail-closed `validate_runtime_security_config()` in non-dev environments.
- **UUID Validation:** `_is_valid_uuid` protects PostgreSQL UUID queries from malformed IDs.
- **Temporal & Schema Safety:** Strict ISO parsing (`parse_timestamp_strict` returns `None` rather than `datetime.now()`), unconditional `<= reference_end` on 3-hop queries, SHA-256 + `feature_names` check before `pickle.loads()`, `0` future transactions in baselines.
- **Cryptographic Audit Integrity:** `pg_advisory_xact_lock(78234109)` + `FOR UPDATE` row locking in PostgreSQL + SHA-256 hash chain + Merkle root + HMAC checkpoint.
- **Verified Automated Suite:** `270 passed` (`0` failed) across `27` test files in `tests/`.

### Remaining Security & Reliability Risks
- `isoforest_v2.pkl` still uses Python `pickle` deserialization (mitigated by SHA-256 verification against `_meta.json`, though `onnx`/`skops` would avoid pickle execution risk).
- Development mode (`APP_ENV=development`) allows `password123` convenience users and ephemeral JWT fallback if `JWT_SECRET_KEY` is omitted.
- Hard-negative FPR (`0.5833`) remains elevated on commercial/emergency synthetic controls under existing rule thresholds.
- Single-node HMAC Merkle checkpoint protects against silent DB tampering only if `LEDGER_HMAC_SECRET` is stored outside the DB host.

---

## 15. Technology Stack (Verified in Repository)

| Technology / Library | Purpose | Where Used | Why Appropriate |
|---|---|---|---|
| Python 3.12 / FastAPI `>=0.110` | Async-capable REST API & OpenAPI docs | [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py), [`backend/schemas.py`](file:///d:/Hackathon/HB/backend/schemas.py) | Strict Pydantic validation and fast API routing |
| PostgreSQL + SQLAlchemy `>=2.0` + `psycopg2` | Relational KYC/txn persistence & JSONB cases | [`backend/database.py`](file:///d:/Hackathon/HB/backend/database.py) | ACID transactions, JSONB flexibility, advisory locks |
| PyYAML `>=6.0.1` | Versioned declarative AML rule definitions | [`rules.yaml`](file:///d:/Hackathon/HB/rules.yaml), [`rag_pipeline/rule_engine.py`](file:///d:/Hackathon/HB/rag_pipeline/rule_engine.py) | Auditable regulatory rule governance |
| scikit-learn (`IsolationForest`) + NumPy + SciPy | Unsupervised cohort anomaly detection & metrics | [`ml/anomaly_detector.py`](file:///d:/Hackathon/HB/ml/anomaly_detector.py), [`ml/train_isoforest_v2.py`](file:///d:/Hackathon/HB/ml/train_isoforest_v2.py) | Label-free outlier detection + fast tabular inference |
| NetworkX (`MultiDiGraph`) | Directed transaction graph & cycle/layering search | [`graph/graph_builder.py`](file:///d:/Hackathon/HB/graph/graph_builder.py), [`graph/graph_detector.py`](file:///d:/Hackathon/HB/graph/graph_detector.py) | Native parallel-edge financial flow modeling |
| ChromaDB + `sentence-transformers` (`all-MiniLM-L6-v2`) | Local vector RAG retrieval for SAR guidelines | [`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py) | Grounded policy/typology context retrieval |
| Groq HTTP API (`requests`) | Structured JSON SAR narrative generation | [`rag_pipeline/pipeline_service.py`](file:///d:/Hackathon/HB/rag_pipeline/pipeline_service.py) | Fast LLM inference with deterministic fallback |
| ReportLab `>=4.1` | Regulator-style PDF export with PII reinsertion | [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py) | Clean printable SAR report generation |
| `python-jose` + `passlib` + `hashlib`/`hmac` | JWT auth, PBKDF2 hashing, SHA-256 ledger | [`backend/app.py`](file:///d:/Hackathon/HB/backend/app.py), [`audit/ledger.py`](file:///d:/Hackathon/HB/audit/ledger.py) | Industry-standard API auth and tamper evidence |
| React 18 + Tailwind CSS + Cytoscape.js | Interactive Analyst & Scenario Studio UI | [`frontend/app.jsx`](file:///d:/Hackathon/HB/frontend/app.jsx), [`index.html`](file:///d:/Hackathon/HB/index.html) | Interactive graph visualization & tabbed case triage |
| Pytest `>=8.2` + `httpx` | Unit, property, API, and adversarial testing | [`tests/`](file:///d:/Hackathon/HB/tests) (27 test files) | End-to-end invariant and regression verification |

---

## 16. PowerPoint-Ready Architecture Summary (16 Slides)

1. **Slide 1 — Problem Statement:** *Why Rule-Only AML Fails*: High false positives on legitimate bursts, blind spots across multi-hop/structured flows, and temporal leakage. Visual: 3-column comparison table.
2. **Slide 2 — Proposed Solution:** *AML Sentinel*: Hybrid 3-engine detection + Customer Behavioural Profiling + policy-gated RAG SAR drafting + cryptographic audit chain.
3. **Slide 3 — High-Level Architecture:** Diagram from Section 3 (Data -> Enrichment -> 3 Engines + Profiler -> Aggregator/Policy -> Evidence/SAR/Audit).
4. **Slide 4 — End-to-End Data Flow:** Point-in-time `reference_end`, ownership direction, FX normalization, 3-hop network boundedness (`ts <= reference_end`), frozen `AnalysisSnapshot`.
5. **Slide 5 — YAML Rules Engine (`0.35`):** `rules.yaml` v4 (`25` rules), separating statutory obligations (`CTR`/`CBWTR`/`AML-K01`) from suspicion rules (`AML-001`..`AML-T01`).
6. **Slide 6 — Isolation Forest & Peer Scorer (`0.25`):** `isoforest-v2.0-segmented` (21 features, schema `2026.4`, 4 peer cohorts), ECDF calibration on `VAL`, `0.60 * IF + 0.40 * Peer`, `>=5` strictly prior maturity gate.
7. **Slide 7 — Graph Detection & Decimal FIFO (`0.40`):** NetworkX `MultiDiGraph` + exact `Decimal` FIFO matcher (`72h`), causal cycles, fan-in/fan-out, multi-hop layering, scatter-gather.
8. **Slide 8 — Customer Behavioural Profiler (`cbp-v1.0`):** Personal median/MAD, low-frequency burst velocity, ownership HHI, direction-aware country novelty, circular hour stats, 21d-vs-90d drift, empirical-Bayes shrinkage.
9. **Slide 9 — Hybrid Risk Aggregator:** Weighted sum + inactive detector renormalization + bounded cross-detector overlap penalty (`<= 0.08`) + worked numerical example.
10. **Slide 10 — AML Policy Engine (`aml-policy-v2.0`):** Priority gates separating `ANALYSIS_FAILED`/`INSUFFICIENT_DATA`, statutory compliance review, and `SAR_DRAFT_ELIGIBLE` (`score >= 0.50` or `CRITICAL` or `>=2 HIGH`).
11. **Slide 11 — Evidence & Explainability:** Canonical `evidence_pack` schema linking every rule/ML/graph finding to `TXN_` IDs, FIFO flows, limitations, and provenance hashes.
12. **Slide 12 — RAG & GenAI SAR Safety:** ChromaDB retrieval + redacted prompts -> Groq JSON (or deterministic fallback) -> 14 validation gates (PII block, entailment, bounded numbers) -> ReportLab PDF.
13. **Slide 13 — Frontend & Analyst Workflow:** React 18 Studio tabs, Cytoscape interactive graph, 4-eyes RBAC approval, stateless Custom Studio simulation (`/studio/simulate`, 12 templates).
14. **Slide 14 — Synthetic Data & Evaluation:** `cohort_v2` (850 customers, 38,821 windows, 23 archetypes, customer-disjoint + out-of-time splits, zero target leakage).
15. **Slide 15 — Results & Limitations:** `1.0000` recall across 9 suspicious archetypes, `9/9` behavioural accuracy, `270/270` pytest pass; honest disclosure of `0.5833` hard-negative FPR and `RETAIN_BASELINE` gate decision.
16. **Slide 16 — Future Scope:** Migrating SAR provider to Gemini free-tier abstraction, calibrating hard-negative commercial tolerances, onboarding real bank labeled feedback, replacing pickle with ONNX/skops.

---

## 17. Final Architecture & Workflow Diagrams

### Detailed Detection & Policy Pipeline

```mermaid
flowchart TD
    IN["Enriched Investigation Context (txns, accounts, kyc, network_txns)"] --> SNAP["Create SHA-256 AnalysisSnapshot"]
    SNAP --> R["RulesEngineDetector (rules.yaml v4)"]
    SNAP --> M["IsolationForestDetector (isoforest-v2 + PeerRobustScorer)"]
    SNAP --> G["GraphLaunderingDetector (MultiDiGraph + Decimal FIFO)"]
    R -->|"score * 0.35"| AGG["HybridRiskAggregator (overlap penalty <= 0.08)"]
    M -->|"score * 0.25"| AGG
    G -->|"score * 0.40"| AGG
    AGG --> POL["AmlPolicyEngine (aml-policy-v2.0)"]
    POL -->|"FAILED"| F["ANALYSIS_FAILED / MANUAL_REVIEW"]
    POL -->|"INSUFFICIENT_DATA"| I["INSUFFICIENT_DATA Review"]
    POL -->|"Statutory / Score >= 0.25"| REV["ANALYST_REVIEW_REQUIRED"]
    POL -->|"Score >= 0.50 or Critical or >=2 High"| SAR["SAR_DRAFT_ELIGIBLE -> SarRagService"]
    POL -->|"Clean"| NO["NO_ADDITIONAL_REVIEW_TRIGGERED"]
```

### Graph-Based Transaction Network & Causal FIFO Flow

```mermaid
flowchart LR
    S1["Sender 1 (T1: 10:00, INR 400k)"] -->|"FIFO Lot 1"| H["Hub Account (ACC_M)"]
    S2["Sender 2 (T2: 11:30, INR 300k)"] -->|"FIFO Lot 2"| H
    H -->|"Outflow T3 (14:00, INR 500k, <= 72h)"| O1["Offshore Shell B (AE)"]
    H -->|"Outflow T4 (15:00, INR 180k, <= 72h)"| O2["Shell C"]
    O2 -->|"Causal Cycle T5 (18:00, INR 175k)"| S1
```

### Model Training & Evaluation Pipeline

```mermaid
flowchart TD
    GEN["cohort_v2.py (Seed, 23 Archetypes, 850 Customers)"] --> SPLIT["Customer-Disjoint Partition"]
    SPLIT --> TR["TRAIN (526 Cust, +0d) — Benign Only"]
    SPLIT --> VA["VAL (162 Cust, +7d) — Benign Only"]
    SPLIT --> TE["TEST (162 Cust, +14d) — Held Out"]
    TR --> FIT["Fit 4 Cohort IF Models + Global + PeerRobustScorer"]
    VA --> CAL["Fit Per-Cohort ECDF Quantile Calibrators"]
    FIT --> CAND["Save isoforest_v2_candidate.pkl + SHA-256"]
    CAL --> CAND
    CAND --> EVAL["baseline_vs_candidate.py (3 Seeds)"]
    TE --> EVAL
    EVAL --> GATE{"All Promotion Gates Pass?"}
    GATE -->|"Yes"| PROM["Promote Candidate"]
    GATE -->|"No (Hard-Neg FPR = 0.5833 > 0.15)"| RET["RETAIN_BASELINE (Keep isoforest_v2.pkl)"]
```

### Analyst Investigation Workflow

```mermaid
flowchart TD
    L["Login (JWT RBAC)"] --> D["Dashboard / New Investigation / Scenario Studio"]
    D --> RUN["Run Investigation (DB-First or /studio/simulate)"]
    RUN --> TAB1["Inspect Overview (0.35 Rules / 0.25 IF / 0.40 Graph) + Behavioural Profile"]
    TAB1 --> TAB2["Inspect KYC, Ownership & FIFO Flow Matching"]
    TAB2 --> TAB3["Explore Cytoscape 3-Hop Transaction Graph"]
    TAB3 --> TAB4["Review Findings & Evidence TXN IDs"]
    TAB4 --> TAB5{"SAR Draft Eligible?"}
    TAB5 -->|"Yes"| DRAFT["Inspect RAG SAR Narrative + Replay Determinism"]
    TAB5 -->|"No"| REV2["Document Analyst Disposition"]
    DRAFT --> APPR{"Manager / Admin 4-Eyes Check"}
    APPR -->|"Creator != Reviewer"| EXP["Approve + SHA-256 Ledger Block + Export PDF"]
    APPR -->|"Rejected"| ESC["Reject / Escalate Status"]
```

---

## 18. Final Audit & Documentation Quality Summary

- **Repository Directories Inspected:** `backend/`, `detection/`, `ml/`, `graph/`, `rag_pipeline/`, `audit/`, `data_generator/`, `evaluation/`, `frontend/`, `tests/`.
- **Core Source Files Verified:** `backend/app.py`, `backend/database.py`, `backend/enrichment.py`, `backend/scenario_studio.py`, `backend/demo_scenarios.py`, `backend/ds_analytics.py`, `backend/schemas.py`, `detection/service.py`, `detection/aggregator.py`, `detection/policy.py`, `detection/contracts.py`, `detection/evidence_pack.py`, `detection/rules_adapter.py`, `detection/fx_rates.py`, `detection/jurisdiction_risk.py`, `ml/features.py`, `ml/anomaly_detector.py`, `ml/peer_scorer.py`, `ml/customer_behavior_profiler.py`, `ml/train_isoforest_v2.py`, `ml/artifacts/isoforest_v2_meta.json`, `graph/graph_builder.py`, `graph/graph_detector.py`, `graph/flow_matcher.py`, `rag_pipeline/rule_engine.py`, `rag_pipeline/pipeline_service.py`, `sar_safety.py`, `audit/ledger.py`, `data_generator/cohort_v2.py`, `evaluation/evaluator.py`, `evaluation/baseline_vs_candidate.py`, `evaluation/baseline_vs_candidate_results.json`, `evaluation/dataset_v2_manifest.json`, `rules.yaml`, `frontend/app.jsx`, `index.html`, `requirements.txt`.
- **Verified Implemented:** Three-engine `MultiDetectorService`, `CustomerBehaviorProfiler`, `HybridRiskAggregator`, `AmlPolicyEngine`, canonical `evidence_pack`, PostgreSQL schema + advisory-locked hash/Merkle/HMAC ledger, RAG SAR pipeline + Groq client + deterministic fallback + ReportLab PDF export, React 18 + Cytoscape UI, 23-archetype `cohort_v2` generator, and 270 passing tests.
- **Partially Implemented / Not Implemented:**
  - `Autoencoder`: explicitly `"NOT_IMPLEMENTED"` in `detection/service.py`.
  - Gemini free-tier LLM provider migration: **not implemented** (runtime SAR generation still uses Groq API).
  - Investigation Studio frontend exposure of `POST /studio/simulate`, `GET /studio/templates`, and the new `behavioural_profile` UI card: endpoints exist in `backend/app.py` and `backend/scenario_studio.py`, while `frontend/app.jsx` currently drives DB-backed `/studio/investigations`.
- **Documentation vs. Code Discrepancies Observed:**
  1. `README.md` describes a "Vanilla HTML/CSS/JS analyst portal" and "46-test suite", whereas runtime uses **React 18 + Tailwind + Cytoscape.js** (`frontend/app.jsx` -> `app.bundle.js`) and **270 tests** across 27 test files.
  2. Several historical references cite "19 rules"; `rules.yaml` (version `4`) currently defines **`25` enabled rules**.
  3. `evaluation/evaluator.py` retains the legacy `BenchmarkHarness` (20-feature v1) alongside `run_cohort_v2_benchmark` (21-feature v2 `2026.4`), whereas production uses v2 `2026.4`.
- **Known Technical Limitations:**
  - Zero real-world bank labeled transaction outcomes (all ML training and evaluations rely on synthetic generation).
  - Hard-negative FPR (`0.5833`) on seasonal/PG/medical/remittance controls kept `isoforest_v2_candidate.pkl` from promotion.
  - Known occasional cold-start `0.30` upper-clip behavior in `ml/anomaly_detector.py` (`cold_norm = min(max(..., 0.05), 0.30)`) when `has_historical_baseline=False` or `< 5` strictly prior transactions.
