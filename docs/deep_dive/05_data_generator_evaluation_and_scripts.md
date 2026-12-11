# Synthetic Data Generator, Evaluation Harness, Scripts & Tests

## 1. Synthetic Banking & AML Generator (`data_generator/`)

Built to benchmark the multi-detector pipeline without data leakage or trivial synthetic separation.

### Architecture (`data_generator/engine.py`, `config.py`, `models.py`, `profiles.py`, `scenarios.py`, `adapter.py`, `benchmark.py`)
`SyntheticDataEngine.generate()` executes a 5-stage pipeline using a deterministic `random.Random(config.seed)`:
1. **Customer Pool (`profiles.py`):** Generates `num_normal_customers` KYC profiles (`CustomerProfile`) with occupations, `monthly_income`, and risk ratings.
2. **Accounts:** Creates 1–2 accounts (`AccountRecord`) per customer (`current` for traders/business owners, `savings` otherwise).
3. **Normal Background Lifecycle (`ScenarioGenerator.generate_normal_account_lifecycle`):** Simulates 90 days of monthly salary credits (`purpose_code="SALARY"`) and routine merchant expenditures (grocery, utility, dining, misc) labeled `BENIGN` (`is_suspicious_by_construction=False`).
4. **Hard Negative / Benign Controls:** Injects realistic high-volume or high-velocity *legitimate* bursts that challenge naive rules:
   - `generate_legitimate_bonus_control()`: Annual performance bonus (3x–5x monthly income) followed by mutual fund investment (`HDFC_MUTUAL_FUND_AMFI`).
   - `generate_retail_merchant_control()`: 15 inward UPI retail settlements over 12 hours (`POS_SETTLEMENT`).
   - `generate_medical_emergency_control()`: Sudden large medical disbursement.
5. **Suspicious AML Scenarios (`is_suspicious_by_construction=True`):**
   - **Structuring:** Repeated sub-threshold transactions just below reporting limits.
   - **Rapid Pass-Through:** Inbound credits rapidly wired outbound with high flow conservation.
   - **Circular Flow:** Multi-account round-trip loops across 3 accounts.
   - **Fan-In / Fan-Out Hub:** Convergent inbound sources dispersed to multiple outbound counterparties.
   - **Velocity Bursts:** Abnormal short-window transaction spikes.

Outputs `customers.csv`, `accounts.csv`, `transactions.csv`, `scenario_ground_truth.csv`, `investigation_cases.jsonl`, and `generation_manifest.json`.

---

## 2. Evaluation & Benchmarking Harness (`evaluation/evaluator.py`)

### Leakage Verification (`perform_leakage_check`)
Before any detector runs, verifies that:
- No transaction dictionary contains label keys (`is_suspicious`, `typology`, `label`, `target`).
- `extract_transaction_features()` output contains no label keys.
Raises `RuntimeError` if any leakage is detected.

### Metrics & Ablations (`BenchmarkHarness.run_benchmark`)
Computes `precision`, `recall`, `f1_score`, `pr_auc` (`average_precision_score`), `roc_auc`, `alert_rate`, and confusion matrix (`TP`, `FP`, `TN`, `FN`) across:
1. **Individual Detectors:**
   - `rules_only` (threshold `0.50`)
   - `anomaly_only` (`IsolationForestDetector`, threshold `0.50`)
   - `graph_only` (`GraphLaunderingDetector`, threshold `0.50`)
2. **Ablations:**
   - `rules_plus_anomaly` (`0.55 * R + 0.45 * A`, threshold `0.45`)
   - `rules_plus_graph` (`0.50 * R + 0.50 * G`, threshold `0.45`)
   - `hybrid_full` (`0.35 * R + 0.25 * A + 0.40 * G`, threshold `0.40`)
3. **Per-Typology Recall Breakdown:** Compares `recall_hybrid`, `recall_rules`, `recall_graph`, and `recall_anomaly` for each non-benign typology.

---

## 3. Operational & Research Scripts (`scripts/`)

| Script | Purpose |
| :--- | :--- |
| [ensure_local_postgres.py](file:///d:/Hackathon/HB/scripts/ensure_local_postgres.py) | Connects to `POSTGRES_ADMIN_DB` and creates the target database (`sar_audit`) if it does not exist. |
| [seed_data.py](file:///d:/Hackathon/HB/scripts/seed_data.py) | Idempotently seeds 4 customers (`CUST_1001`–`CUST_1004`), 4 accounts (`ACC_9001`–`ACC_9004`), and 94 transactions (including `CUST_1001`'s 28-pair rapid pass-through burst to UAE). |
| [verify_audit_ledger.py](file:///d:/Hackathon/HB/scripts/verify_audit_ledger.py) | CLI verifier for `audit_ledger`; `--demo` runs a 4-block tamper demonstration proving `PAYLOAD_TAMPER` detection at sequence 2. |
| [calculate_llm_tokens.py](file:///d:/Hackathon/HB/scripts/calculate_llm_tokens.py) | Estimates prompt/RAG token counts across the full prompt bundle. |
| [generate_and_benchmark.py](file:///d:/Hackathon/HB/scripts/generate_and_benchmark.py) | Runs `SyntheticDataEngine` + `BenchmarkHarness` end-to-end. |
| [run_evaluation.py](file:///d:/Hackathon/HB/scripts/run_evaluation.py) | Executes benchmark evaluation and writes JSON/Markdown reports. |
| [multi_seed_evaluation.py](file:///d:/Hackathon/HB/scripts/multi_seed_evaluation.py) | Runs multi-seed robustness evaluation across random seeds. |
| [compute_research_tables.py](file:///d:/Hackathon/HB/scripts/compute_research_tables.py) | Generates Markdown and LaTeX tables in `research/tables/`. |
| [generate_research_figures.py](file:///d:/Hackathon/HB/scripts/generate_research_figures.py) | Generates architecture and performance figures in `research/figures/`. |

---

## 4. Test Suite (`tests/`)

The `pytest` regression suite (`82` tests) covers every layer:
- `test_backend.py`: Auth (`POST /login`, `401` guards), `POST /cases`, review validation, PDF export content-type, replay.
- `test_detection_framework.py` & `test_deep_architecture.py`: `RulesEngineDetector`, `IsolationForestDetector` (anti-self-masking, MAD attribution), `GraphLaunderingDetector` (causal cycles, windowed pass-through, hubs), `HybridRiskAggregator` partial/failed handling, `AmlPolicyEngine`.
- `test_audit_verification.py`: `append_ledger_block`, `verify_ledger`, tamper detection (`SEQUENCE_GAP`, `PAYLOAD_TAMPER`, `LINK_TAMPER`, `HASH_TAMPER`), Merkle root & HMAC checkpoint.
- `test_sar_safety.py`: Unicode PII leak detection, 70% evidence coverage enforcement, `generate_with_retry` backoff & `SarSafetyViolation`.
- `test_synthetic_generator.py`, `test_benchmark_integration.py`, `test_robustness_metrics.py`: Synthetic scenario generation, leakage checks, and benchmark ablations.
