# Final Independent Verification Report — AML Intelligence Platform

**Verification Date:** 2026-12-10  
**Repository:** `d:\Hackathon\HB`  
**Methodology:** Direct code inspection, independent execution of the 157-test `pytest` suite, independent 12-typology positive + benign-lookalike probes, PostgreSQL integrity & reset isolation checks, adversarial security/JWT/RBAC probes, live FastAPI + browser UI walkthrough (`http://localhost:8080`), and independent recalculation of the 27-scenario Demo Lab confusion matrix.

---

## 1. Verification of All 25 Defects (`BUG-001` – `BUG-025`)

| Bug ID | Original Defect | Modified Files & Functions | Test Executed | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **BUG-001** | Detection leakage via `alert_type` & `pattern` | `rules.yaml` (`version: 2`, removed `AML-008`–`AML-012`), `data/aml_rules.yaml`, `detection/service.py` (`run_analysis`), `rag_pipeline/rule_engine.py` | `tests/test_investigation_platform_e2e.py::test_zero_detection_leakage_from_alert_type_and_pattern` | Benign ₹18k activity with `alert_type="Layering"` & `pattern="high velocity pass-through..."` produced 0 typology findings, score `< 0.40`. | **VERIFIED** |
| **BUG-002** | Caller-provided data duplicates/overrides DB | `backend/schemas.py` (`InvestigationCreateRequest`), `backend/enrichment.py` (`build_investigation_context`), `backend/app.py` (`POST /investigations`) | `tests/test_investigation_platform_e2e.py::test_database_first_endpoints_and_missing_data_edge_cases` + Live UI `#new` | `/investigations` takes only `customer_id`, `alert_id`, `lookback_days` and fetches Customer, KYC, Accounts, Txns from PostgreSQL. | **VERIFIED** |
| **BUG-003** | Missing KYC model & fabricated profiles | `backend/database.py` (`KycRecord`, `AccountOwnership`, `AlertRecord`), `backend/enrichment.py` (`build_customer_readiness`) | `test_database_first_endpoints_and_missing_data_edge_cases` | Unknown `customer_id` returns `404`; missing KYC returns `kyc_verification_status="MISSING"` without fabrication. | **VERIFIED** |
| **BUG-004** | Missing sender/receiver, currency, status, reversals | `backend/database.py` (`Transaction` columns & migrations), `scripts/seed_data.py` | `tests/test_graph_and_flow_suite.py::test_typology_reversal_and_pending_exclusion` | Normalized `from_account_id`, `to_account_id`, `currency`, `status`, `reversal_reference_id` persisted and enforced. | **VERIFIED** |
| **BUG-005** | Wrong direction & non-settled txns in graph | `graph/graph_builder.py` (`build_validated_transaction_graph`) | `test_typology_reversal_and_pending_exclusion` + `test_pillar2_graph_rejects_non_causal_cycle_and_detects_split_pass_through` | Pending/reversed/failed/refund transactions excluded from settled graph edges (`INSUFFICIENT_DATA`). | **VERIFIED** |
| **BUG-006** | Fake `CP_xxxx` / `ACC_LOCAL` nodes | `graph/graph_builder.py` (`_clean_entity`, `build_validated_transaction_graph`) | `tests/test_graph_and_flow_suite.py::test_graph_builder_rejects_missing_counterparties_without_fake_nodes` | Zero `CP_` nodes created; `missing_identity_count=2` surfaced in `data_completeness`. | **VERIFIED** |
| **BUG-007** | Missing/invalid timestamps replaced with `now()` | `graph/graph_builder.py` (`parse_timestamp_strict`), `detection/snapshot.py`, `ml/features.py`, `backend/enrichment.py` | `test_parse_timestamp_strict_never_fabricates_now` + `test_typology_invalid_timestamps_never_trigger_findings_when_all_corrupt` | Invalid/null timestamps return `None` and result in `INSUFFICIENT_DATA` with 0 findings. | **VERIFIED** |
| **BUG-008** | Wrong 12-month baseline & multi-currency sum | `backend/enrichment.py` (`observed_months_count`, per-currency isolation), `rag_pipeline/rule_engine.py` | `test_demo_lab_evaluation_and_production_isolation` (`NEG_27_MULTI_CURRENCY_NO_FX`) | Active observed months used for baseline; multi-currency flows isolated per currency. | **VERIFIED** |
| **BUG-009** | Duplicate transaction processing | `graph/graph_builder.py`, `detection/snapshot.py`, `ml/features.py` (`build_validated_feature_matrix`) | `test_graph_builder_deduplicates_duplicate_txn_ids` + `test_typology_duplicate_transaction_suppression` | Duplicate `txn_id` records suppressed (`duplicate_count >= 1`), edge count = 1. | **VERIFIED** |
| **BUG-010** | Missing standalone `FAN_IN` / `FAN_OUT` | `graph/graph_detector.py` (`GraphLaunderingDetector.analyze`) | Independent 12-typology probe (`FAN_IN`, `FAN_OUT`, `COLLECTION_DISTRIBUTION_HUB`) | Standalone `FAN_IN`, `FAN_OUT`, and `COLLECTION_DISTRIBUTION_HUB` all fire accurately on unique counterparties. | **VERIFIED** |
| **BUG-011** | Cycle exceptions swallowed & unsorted truncation | `graph/graph_builder.py` (sort before cap), `graph/graph_detector.py` (bounded subgraph + `is_partial`) | `test_graph_timeout_budget_exhaustion` + `test_detector_timeout_produces_partial_never_silent_zero` | Timeouts/caps return `DetectorStatus.PARTIAL` with explicit caveats. | **VERIFIED** |
| **BUG-012** | Rapid pass-through double-counting | `graph/flow_matcher.py` (`match_financial_flows`) | `tests/test_graph_and_flow_suite.py::test_flow_matcher_no_double_counting_and_direct_ref_priority` | `total_matched_amount` strictly bounded by `total_inflow` (150k matched, 70k unmatched outflow); `DIRECT_REFERENCE_LINKED` prioritized. | **VERIFIED** |
| **BUG-013** | False evidence transaction mappings | `detection/rules_adapter.py` (`_match_evidence_transactions`), `rag_pipeline/pipeline_service.py`, `frontend/app.jsx` | `test_evidence_to_transaction_traceability` + Browser UI inspection | No fallback `available_txn_ids[:3]` or arbitrary `TXN_` stamping; note `AML-004` (aggregate > 10L from < 10L txns) leaves evidence empty rather than fabricating IDs. | **VERIFIED** |
| **BUG-014** | Missing data / failure treated as `LOW` risk | `detection/aggregator.py` (`risk_tier = "UNKNOWN"`), `detection/policy.py` | `test_aggregator_does_not_convert_failure_to_zero` + `test_detector_exception_never_produces_low_risk_or_auto_sar` | Failed/insufficient cases return `UNKNOWN` tier and `MANUAL_REVIEW_REQUIRED` / `INSUFFICIENT_DATA`, never `LOW`. | **VERIFIED** |
| **BUG-015** | Swallowed exceptions in backend/ledger/analytics | `detection/service.py`, `audit/ledger.py`, `backend/app.py`, `backend/ds_analytics.py` | `test_database_failure_raises_error_instead_of_fake_result` + `test_sar_generation_failure_preserves_deterministic_findings` | DB errors propagate; ledger errors are raised; SAR errors mark `SAR_GENERATION_FAILED` while preserving findings; `ds_analytics` logs errors and sets `data_source`. | **VERIFIED** |
| **BUG-016** | Partial failure still `SAR_DRAFT_ELIGIBLE` | `detection/policy.py` (`AmlPolicyEngine.evaluate`) | `test_detector_exception_never_produces_low_risk_or_auto_sar` | `failed_detectors` forces `MANUAL_REVIEW_REQUIRED` with `is_sar_draft_eligible=False`. | **VERIFIED** |
| **BUG-017** | Hardcoded/unsupported claims in SAR prompts & stale cache | `rag_pipeline/pipeline_service.py` (`_get_cache_key` on `snapshot_hash`, `_build_evidence_pack`); `sar_safety.py` uncalled | `test_sar_safety.py` (22 passed) + `Select-String build_safety_system_prompt` | `pipeline_service.py` is grounded & `snapshot_hash`-keyed; however legacy `sar_safety.py::build_safety_system_prompt` still contains hardcoded template phrases (though unused by `pipeline_service.py`). | **PARTIALLY FIXED** |
| **BUG-018** | Auth, passwords, JWT `exp`, RBAC & `analyst_id` spoofing | `backend/app.py` (PBKDF2, JWT `exp`, `require_roles`, server `actor_id`) | Independent security probe (`expired_jwt=401`, `invalid_jwt=401`, `recorded_actor_id="analyst"`, `analyst_demo_reset=200`, `analyst_sar_approve=200`) | JWT `exp`, invalid-token 401, and `analyst_id` anti-spoofing work. **However**, `analyst` is still permitted on `POST /cases/{id}/review`, `GET /cases/{id}/export/pdf`, and `POST /demo/reset` (`200` instead of `403`), and default `"password123"` credentials are not blocked outside dev mode. | **PARTIALLY FIXED** |
| **BUG-019** | Inconsistent weights & non-monotonic rule mean | `detection/aggregator.py` (`0.35/0.25/0.40`), `rag_pipeline/rule_engine.py` (`calculate_risk_score`), `frontend/app.jsx` | `test_rule_aml001_structuring_boundary` + code inspection of `data_generator/benchmark.py` | Aggregator, rule engine, and UI use `0.35/0.25/0.40` and monotonic scoring; **however** `data_generator/benchmark.py:124` still uses `0.35, 0.35, 0.30`. | **PARTIALLY FIXED** |
| **BUG-020** | Benchmarks & tests bypass real rule engine | `evaluation/evaluator.py` (`BenchmarkHarness`), `tests/test_graph_and_flow_suite.py`, `tests/test_investigation_platform_e2e.py` | `test_pillar6_benchmark_harness_uses_continuous_detector_scores` + inspection of `data_generator/benchmark.py:110-117` | `evaluation/evaluator.py` now calls `RulesEngineDetector`; **however** `data_generator/benchmark.py:110-117` still contains the hardcoded 2-line `amt >= 1000000 or country in [...]` check. | **PARTIALLY FIXED** |
| **BUG-021** | Frontend/backend DTO mismatches | `frontend/app.jsx`, `detection/contracts.py`, `backend/app.py` | Browser UI verification (`INV_FBBF0395`) | All 21 findings, risk percentages, and `PENDING_ANALYST_REVIEW` / `MANUAL_REVIEW_REQUIRED` counts render accurately. | **VERIFIED** |
| **BUG-022** | Missing database indexes | `backend/database.py` (`idx_transactions_account_ts`, `idx_transactions_counterparty`, `idx_accounts_customer_id`, `idx_cases_is_demo`) | Schema check via `init_db()` & live PostgreSQL queries | Composite and foreign-key indexes exist in PostgreSQL. | **VERIFIED** |
| **BUG-023** | Naive timestamps & domestic `IN` flagged by `AML-007` | `detection/jurisdiction_risk.py`, `rules.yaml` (`AML-007` checks `derived.is_foreign_destination == true`), `rag_pipeline/rule_engine.py` (UTC) | `test_rule_aml006_jurisdiction_matching` + independent `CROSS_BORDER_CHAINS` probe | Domestic `IN` transfers do not fire `AML-007` or `CROSS_BORDER_CHAINS`. | **VERIFIED** |
| **BUG-024** | Static SVG dummy graph in UI | `frontend/app.jsx` (`CytoscapeTransactionGraph`), `backend/app.py` (`_build_cytoscape_graph_payload`) | Browser UI walkthrough (`13` nodes, `94` edges, zero dummy labels) + `Select-String` on `frontend/app.jsx` | Interactive Cytoscape.js graph renders real DB nodes/edges; node/edge clicks inspect live DB records. | **VERIFIED** |
| **BUG-025** | Silent analytics fallback & naive SAR cache | `backend/ds_analytics.py` (`data_source`, `data_source_warning`), `rag_pipeline/pipeline_service.py` (`snapshot_hash` key) | Code inspection & `pytest` | `ds_analytics` logs DB failures and exposes `data_source`; SAR cache keys on `snapshot_hash`. | **VERIFIED** |

---

## 2. Independent 12-Typology Detection Engine Validation

Executed an independent probe script (`independent_verify.py`) testing **12 fresh positive cases**, **12 realistic benign lookalike controls**, **FIFO flow conservation**, and **missing-data safety**:

| Typology | Positive Detected | Evidence TXNs Verified | Benign Lookalike Clean | FIFO Conserved (`matched <= inflow`) | Missing Data Safe (`INSUFFICIENT_DATA`, 0 findings) |
| :--- | :---: | :--- | :---: | :---: | :---: |
| `FAN_IN` | Yes | `P_FI_0..P_FI_4` | Yes (`CORPORATE` marketplace) | Yes | Yes |
| `FAN_OUT` | Yes | `P_FO_0..P_FO_4` | Yes (single recipient) | Yes | Yes |
| `COLLECTION_DISTRIBUTION_HUB` | Yes | `P_HI_0..3`, `P_HO_0..3` | Yes (`CORPORATE` low-amt) | Yes | Yes |
| `MULTI_HOP_LAYERING` | Yes | `P_MH1..P_MH4` | Yes (non-chronological) | Yes | Yes |
| `CIRCULAR_FUNDS_FLOW` | Yes | `P_C1..P_C3` | Yes (reversed chronology) | Yes | Yes |
| `RAPID_PASS_THROUGH` | Yes | `P_PT1..P_PT2` | Yes (15-day gap > 72h) | Yes | Yes |
| `SCATTER_GATHER` | Yes | `P_SG1..P_SG6` | Yes (non-causal gather) | Yes | Yes |
| `POTENTIAL_MULE_NETWORK` | Yes | `P_MN1..P_MN4` | Yes (salary + rent) | Yes | Yes |
| `CROSS_BORDER_CHAINS` | Yes | `P_XB1..P_XB3` | Yes (domestic `IN -> IN`) | Yes | Yes |
| `STRUCTURING` | Yes | `P_ST_0..P_ST_6` | Yes (INR 1,500 UPI spends) | Yes | Yes |
| `DORMANT_ACCOUNT_ACTIVATION` | Yes | `P_D1..P_D3` | Yes (steady salary) | Yes | Yes |
| `UNUSUAL_COUNTERPARTY_NETWORK` | Yes | `P_UCN_0..P_UCN_4` | Yes (repeat counterparties) | Yes | Yes |

Full `pytest` suite (`.\.venv\Scripts\python.exe -m pytest -v`) independently executed: **157 passed, 0 failed, 0 skipped** (`95.71s`).

---

## 3. Database Integrity & Isolation Verification

Verified directly against live PostgreSQL (`sar_audit`) before and after running all 27 Demo Lab scenarios and `POST /demo/reset`:
- **Missing KYC, No Accounts, No Transactions, Multiple Accounts, Joint Ownership (`AccountOwnership`), Duplicate `txn_id`, Missing Timestamps, Pending/Reversed, Mixed Currencies, DB Connection Failure:** All verified via `tests/test_investigation_platform_e2e.py` and `tests/test_graph_and_flow_suite.py` (all passing).
- **Demo Reset Isolation Check (`db_before == db_after`):**
  - `customers`: **4** before / **4** after
  - `kyc_records`: **4** before / **4** after
  - `accounts`: **4** before / **4** after
  - `account_ownerships`: **4** before / **4** after
  - `transactions`: **94** before / **94** after
  - `alerts`: **3** before / **3** after
  - `cases`: **33** before / **33** after
  - `POST /demo/reset` removed only `is_demo=TRUE` records (`48` demo customers, `48` demo KYC, `48` demo accounts, `49` demo ownerships, `196` demo transactions, `27` demo alerts).

---

## 4. Security Verification

| Security Check | Observed Result | Assessment |
| :--- | :--- | :--- |
| Expired JWT (`exp = now - 60s`) | HTTP `401` | **PASS** |
| Invalid / forged JWT | HTTP `401` | **PASS** |
| Unauthenticated `/investigations` & `/export/pdf` | HTTP `401` | **PASS** |
| Spoofed `analyst_id` in `/cases/{id}/review` | Recorded `analyst_id: "analyst"` (from JWT) | **PASS** |
| Analyst calling `POST /demo/reset` (admin action) | HTTP `200` (allowed by `require_roles("analyst", "manager", "admin")`) | **GAP (`PARTIALLY FIXED`)** |
| Analyst calling `POST /cases/{id}/review` (SAR approval) | HTTP `200` (allowed by `require_roles("analyst", "manager", "admin")`) | **GAP (`PARTIALLY FIXED`)** |
| Analyst calling `GET /cases/{id}/export/pdf` | HTTP `200` (only checks `get_current_user`) | **GAP (`PARTIALLY FIXED`)** |
| Default demo credentials (`password123`) outside dev mode | HTTP `200` (no `APP_ENV == "production"` guard) | **GAP (`PARTIALLY FIXED`)** |

---

## 5. Live Frontend & Backend Consistency Walkthrough (`http://localhost:8080`)

Executed end-to-end in a live browser on `CUST_1001` (Arjun Malhotra), producing investigation `INV_FBBF0395`:
1. **Login & Dashboard:** Logged in as `analyst` / `password123`; loaded 33 investigations.
2. **Customer Search & Readiness (`#new`):** Selected `CUST_1001`; displayed KYC `VERIFIED` (`PAN-XXXX-4821`), 1 account, 64/64 settled transactions, 0 missing counterparty data, Graph Analysis Ready.
3. **Start Investigation & Studio (`#studio`):** `POST /investigations` returned `200`; Risk **CRITICAL (88.0%)** (`Rules 1.00 / 35%`, `Isolation Forest 0.65 / 25%`, `Graph 0.99 / 40%`), Policy `SAR_DRAFT_ELIGIBLE`.
4. **Cytoscape.js Graph:** Rendered **13 nodes and 94 settled edges** from PostgreSQL (`ACC_9001`–`ACC_9004` and real counterparties). Clicked node `ACC_9004` (inflow ₹196,670.6, outflow ₹48,818.67) and edge `TXN_00087` (`Metro Supplies -> ACC_9001`, ₹10,035.97, `SETTLED`). Zero hardcoded mock strings found in `frontend/app.jsx`.
5. **Timeline, Findings & FIFO:** 64 chronological transactions, 21 detector findings, and FIFO flow table (`ACC_9001`: 91.1% pass-through, ₹151,264.95 retained).
6. **SAR Narrative, Review & Audit Trail:** External Groq API returned `429 rate_limit_exceeded`; UI handled failure cleanly (`SAR_GENERATION_FAILED`) while preserving all 21 deterministic findings. Submitted review (`APPROVE` — `"Browser verification check"`) -> status updated to `APPROVED` and audit trail recorded `SAR_GENERATION_FAILED`, `ANALYST_REVIEW_SUBMITTED`, `EXPORT_TRIGGERED`. Global Audit Ledger verified `143` blocks cleanly.

---

## 6. Independent Demo Lab Metric Recalculation

Re-ran all **27 scenarios** via `POST /demo/evaluate` and independently recalculated from `scenarios`:
- **Confusion Matrix:** `TP = 14`, `FP = 1`, `TN = 12`, `FN = 0`
- **Precision:** `0.9333` (`93.33%`)
- **Recall:** `1.0` (`100.0%`)
- **F1-Score:** `0.9655`
- **Specificity:** `0.9231` (`92.31%`)
- **False Positive Rate:** `0.0769` (`7.69%`)
- **Accuracy:** `0.963` (`96.30%`)

**Investigation of `NEG_17_BUSINESS_VENDOR_PAY` (FP):**  
Triggered `AML-010` (`rules_engine`, score `0.81`: 4 newly observed counterparties totaling INR 308,500) and `BEHAVIORAL_OUTLIER` (`isolation_forest`, `TXN_NEG_17_BUSINESS_VENDOR_PAY_0001` INR 650,000 vs INR 5,000 median -> `amount_mad_zscore = 217.5233`), yielding composite score `0.431` (`MEDIUM`, `policy_action = SAR_DRAFT_ELIGIBLE`). This is a genuine cold-start limitation caused by concentrated new supplier payouts and a 130x single-invoice variance against small historical payouts, and was left unmasked.
