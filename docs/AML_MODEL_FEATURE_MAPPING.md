# AML Model & Feature Mapping (`docs/AML_MODEL_FEATURE_MAPPING.md`)

**Feature Schema Version:** `2026.3`  
**Isolation Forest Artifact:** `ml/artifacts/isoforest_v1.pkl`  
**Graph Engine Version:** `networkx-multigraph-v2.1-causal`  

---

## Multi-Detector Integration Matrix

| Red Flag Category | Rule Engine (`rules.yaml` v3) | Isolation Forest Features (`ml/features.py`) | Graph Detector (`graph/graph_detector.py`) |
| :--- | :--- | :--- | :--- |
| **1. Single-Transaction** | `AML-S01`, `AML-S02`, `AML-S05`, `AML-004` | `amount`, `amount_to_median_ratio`, `amount_mad_zscore`, `is_cross_border` | Reports `NOT_APPLICABLE` / `INSUFFICIENT_DATA` for 1-txn graphs (never false LOW risk) |
| **2. Customer Behaviour** | `AML-001`, `AML-002`, `AML-005`, `AML-009`, `AML-010`, `AML-013` | `rolling_count_24h/7d/30d`, `rolling_amount_24h/7d/30d`, `velocity_txns_per_day`, `hour_sin/cos`, `day_of_week`, `channel_diversity_30d` | `UNUSUAL_COUNTERPARTY_NETWORK` |
| **3. Account Activity** | `AML-A01`, `AML-A02` | `inflow_outflow_ratio`, `turnover_to_balance_ratio`, `dormancy_gap_days` | `DORMANT_ACCOUNT_ACTIVATION`, multi-account flows |
| **4. Cash & 5. Structuring** | `AML-S03`, `AML-H01`, `AML-003`, `AML-008` | `cash_txn_ratio_30d`, `rolling_count_7d`, `amount` | `STRUCTURING` (sub-50K & sub-10L bands) |
| **6. Rapid Movement / Funnel** | `AML-007` | `inflow_outflow_ratio`, `rolling_amount_24h`, `velocity_txns_per_day` | `FAN_IN`, `FAN_OUT`, `COLLECTION_DISTRIBUTION_HUB`, `RAPID_PASS_THROUGH`, `POTENTIAL_MULE_NETWORK`, `MULTI_HOP_LAYERING`, `CIRCULAR_FUNDS_FLOW`, `SCATTER_GATHER` |
| **7. Trade-Based ML** | `AML-T01` (trade metadata gated) | `amount_to_median_ratio`, `is_cross_border` | Cross-border multi-hop counterparty routing |
| **8. Identity & Ownership** | `AML-S04` (confirmed sanctions), `AML-K01` (CDD gap) | Excluded from anomaly criminality; cold-start reduces confidence | `SHARED_BENEFICIAL_OWNERSHIP` (via `AccountOwnership`) |
| **9. Cross-Border / Geo** | `AML-006`, `AML-G02` | `is_cross_border`, `unique_counterparties_30d` | `CROSS_BORDER_CHAINS` (versioned jurisdiction tiers) |

---

## Strict Isolation Forest Feature Order (`FEATURE_NAMES`, 20 features)
1. `amount`
2. `amount_to_median_ratio`
3. `amount_mad_zscore`
4. `rolling_count_24h`
5. `rolling_amount_24h`
6. `rolling_count_7d`
7. `rolling_amount_7d`
8. `rolling_count_30d`
9. `rolling_amount_30d`
10. `unique_counterparties_30d`
11. `new_counterparties_ratio_30d`
12. `velocity_txns_per_day`
13. `hour_sin`
14. `hour_cos`
15. `day_of_week`
16. `inflow_outflow_ratio`
17. `is_cross_border`
18. `cash_txn_ratio_30d`
19. `channel_diversity_30d`
20. `dormancy_gap_days`

**Leakage Prevention Guarantee:** No rule flags, rule scores, `alert_type`, `pattern`, or investigation labels are ever passed into `ml/features.py` or `IsolationForestDetector`.
