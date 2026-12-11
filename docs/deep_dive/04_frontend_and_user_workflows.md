# Frontend Analyst Portal & User Workflows

## 1. Architecture Overview

The shipped UI in `frontend/` is a React Single-Page Application (SPA) loaded via static HTML entrypoints (`index.html`, `dashboard.html`, `new_case.html`, `review.html`, `audit.html`) and bundled into `app.bundle.js` from `frontend/app.jsx` (with `frontend/style.css` for styling). A companion ES-module client `frontend/api.js` also exposes typed fetch helpers.

- **API Base Resolution (`frontend/app.jsx`):**
  ```js
  const API_BASE = (window.location.protocol === 'file:' || !window.location.port)
    ? 'http://localhost:8000'
    : `${window.location.protocol}//${window.location.hostname}:8000`;
  ```
- **Session State:** JWT bearer token, `username`, and `role` are stored in `sessionStorage` (`jwt_token`, `username`, `role`). Any `401` response in `api.js` clears `sessionStorage` and redirects to `index.html`.

---

## 2. Views & Components (`frontend/app.jsx`)

### `LoginView`
- Authenticates against `POST /login` using `username` and `password` (e.g., `analyst` / `password123`).
- Stores the returned `access_token` in `sessionStorage` and transitions to `DashboardView`.

### `DashboardView`
- Fetches cases from `GET /cases` and renders the analyst queue sorted by risk score and recency.
- Displays summary KPIs, status badges (`PENDING_ANALYST_REVIEW`, `APPROVED`, `REJECTED`, `NO_SAR_REQUIRED`, `FAILED`), risk tiers (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and quick navigation to `NewCaseLauncher`, `CaseStudio`, `AuditLedgerExplorer`, and `DataScienceLab`.

### `NewCaseLauncher`
- Provides **4 one-click preset scenarios** (`SAMPLE_PRESETS`) as well as custom JSON/form editing:
  1. `preset_1`: **UAE High-Velocity Pass-Through** (`ALERT_7821`, `CUST_1001`, ₹12.5L, `Layering`)
  2. `preset_2`: **Sub-Threshold Structuring (Smurfing)** (`ALERT_8942`, `CUST_1002`, 8 txns of ₹9.5L–₹9.9L, `Structuring`)
  3. `preset_3`: **Circular Flow Round-Tripping** (`ALERT_9410`, `CUST_1001`, ₹54.0L, `Circular Funds Flow`)
  4. `preset_4`: **Legitimate Salaried Baseline** (`ALERT_1029`, `CUST_1002`, ₹85K, `Standard Monitoring` benign control)
- Submits to `POST /cases`, waits for multi-detector + RAG SAR generation, and opens the newly created case in `CaseStudio`.

### `CaseStudio` & `CleanNetworkGraph`
The human-in-the-loop investigation workspace for a selected case (`GET /cases/{case_id}` and `GET /cases/{case_id}/analysis-runs`):
- **Multi-Detector Breakdown:** Shows `composite_score`, `risk_tier`, `policy_action`, and per-detector contributions (`rules_engine`, `isolation_forest`, `graph_detector`) with triggered findings and caveats.
- **`CleanNetworkGraph`:** Renders an SVG transaction fund topology diagram highlighting either a circular loop (`CIRCULAR_FUNDS_FLOW`) or rapid pass-through flow.
- **Narrative & Sentence Traceability:** Displays the 5-paragraph SAR narrative alongside sentence-level evidence anchors (`TXN_...`) and 14-point validation check results.
- **Analyst Review (`POST /cases/{case_id}/review`):** Allows editing the narrative, entering a mandatory review comment (`min_length=10`), and clicking **Approve** or **Reject**.
- **Deterministic Replay (`POST /cases/{case_id}/replay`):** Re-executes the stored `prompt_payload` and compares `replayed_narrative` against `original_narrative`.
- **Sanitized PDF Export (`GET /cases/{case_id}/export/pdf`):** Downloads `SAR_{case_id}.pdf` with dynamic review status footer and PII isolation.

### `AuditLedgerExplorer`
- Queries `GET /audit/ledger/verify` and `GET /cases/{case_id}/ledger`.
- Displays cryptographic verification status (`is_valid`, `verified_count`, `merkle_root`, `hmac_checkpoint`, `mismatch_category`) and the sequential SHA-256 block chain (`sequence_number`, `prev_hash`, `block_hash`, `payload_hash`).

### `DataScienceLab`
- Fetches `GET /analytics/data-science` (with `DEFAULT_DS_DATA` fallback).
- Visualizes Units I–VI from `backend/ds_analytics.py`: Z-test hypothesis results, attribute taxonomy, histogram & per-customer boxplots, IQR/Z-score outliers, 2D PCA scatter & loadings, Pearson correlation matrix, Random Forest confusion matrix & 5-fold CV, and Multiple Linear Regression coefficients & residuals.

---

## 3. Standalone API Client (`frontend/api.js`)

Exports `apiFetch` and typed wrappers for all backend endpoints:
`getCases`, `getCase`, `createCase`, `reviewCase`, `replayCase`, `getAudit`, `exportPDF`, `getAnalysisRuns`, and `verifyLedger`.
