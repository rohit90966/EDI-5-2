# Deep-Dive Codebase Documentation

This directory provides a code-level technical reference for the **Hybrid AML Investigation, Fraud Detection & SAR Decisioning Framework**. Every file path, symbol name, formula, database table, and threshold documented here is derived directly from the repository source code.

## End-to-End Request Lifecycle

```mermaid
flowchart TD
    A["Client / Frontend (frontend/app.jsx)"] -->|"POST /login"| B["JWT Auth (backend/app.py)"]
    A -->|"POST /cases (AlertPayload)"| C["Enrichment (backend/enrichment.py)"]
    C -->|"12m history + 2-hop ego network"| D["MultiDetectorService (detection/service.py)"]
    D --> E["AnalysisSnapshot (detection/snapshot.py)"]
    E --> F1["RulesEngineDetector (rules.yaml)"]
    E --> F2["IsolationForestDetector (ml/anomaly_detector.py)"]
    E --> F3["GraphLaunderingDetector (graph/graph_detector.py)"]
    F1 & F2 & F3 --> G["HybridRiskAggregator (0.35 / 0.25 / 0.40)"]
    G --> H["AmlPolicyEngine (detection/policy.py)"]
    H -->|"is_sar_draft_eligible = True"| I["SarRagService (rag_pipeline/pipeline_service.py)"]
    H -->|"is_sar_draft_eligible = False"| J["NO_SAR_REQUIRED"]
    I --> K["ChromaDB Retrieval + Groq LLM + 14 Validation Checks"]
    K & J --> L["PostgreSQL + SHA-256 Hash-Chained Audit Ledger"]
    L --> M["Analyst Review / Replay / Sanitized PDF Export"]
```

## Documentation Index

| Document | Scope | Primary Source Files |
| :--- | :--- | :--- |
| [01_backend_database_and_audit.md](file:///d:/Hackathon/HB/docs/deep_dive/01_backend_database_and_audit.md) | FastAPI routes, JWT auth, PostgreSQL schema, 2-hop enrichment, ReportLab PDF export, Data Science workbench, SHA-256/Merkle/HMAC audit ledger | `backend/app.py`, `backend/database.py`, `backend/enrichment.py`, `backend/schemas.py`, `backend/ds_analytics.py`, `audit/ledger.py` |
| [02_detection_ml_and_graph.md](file:///d:/Hackathon/HB/docs/deep_dive/02_detection_ml_and_graph.md) | Multi-detector orchestration, frozen snapshots, YAML rule adapter, 16-feature Isolation Forest with MAD attribution, NetworkX MultiDiGraph cycle/pass-through/hub detection, risk aggregation, compliance policy | `detection/*.py`, `ml/*.py`, `graph/graph_detector.py`, `rules.yaml` |
| [03_rag_pipeline_and_safety.md](file:///d:/Hackathon/HB/docs/deep_dive/03_rag_pipeline_and_safety.md) | PII masking, ChromaDB ingestion & diversity retrieval, Groq LLM client with 400/404/429 fallback, 14-point narrative validation & entailment, `sar_safety.py` | `rag_pipeline/pipeline_service.py`, `rag_pipeline/rule_engine.py`, `rag_pipeline/ingestion_pipeline.py`, `sar_safety.py` |
| [04_frontend_and_user_workflows.md](file:///d:/Hackathon/HB/docs/deep_dive/04_frontend_and_user_workflows.md) | React SPA (`app.jsx`), API client (`api.js`), preset alert launcher, Case Studio, SVG topology, Audit Ledger Explorer, Data Science Lab | `frontend/app.jsx`, `frontend/api.js`, `frontend/*.html` |
| [05_data_generator_evaluation_and_scripts.md](file:///d:/Hackathon/HB/docs/deep_dive/05_data_generator_evaluation_and_scripts.md) | Synthetic banking data & AML typology generator, leakage-checked benchmark harness & ablations, CLI scripts, and pytest suite | `data_generator/*.py`, `evaluation/*.py`, `scripts/*.py`, `tests/*.py` |
