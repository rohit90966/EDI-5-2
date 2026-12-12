# Synthetic Dataset Design (`data_generator/cohort_v2.py`)

**Schema Version:** `2026.4` (`21` features)  
**Manifest:** [`evaluation/dataset_v2_manifest.json`](file:///d:/Hackathon/HB/evaluation/dataset_v2_manifest.json)  

## 1. Design Principles
- **Customer-Disjoint Splits:** Deterministic customer-level partitioning (`60% TRAIN`, `20% VAL`, `20% TEST`) with runtime assertions guaranteeing zero `customer_id` overlap across splits.
- **Out-of-Time Generalization:** `VAL` windows are shifted `+7` days and `TEST` windows `+14` days relative to `TRAIN`.
- **Isolated Per-Customer Feature Extraction:** `build_validated_feature_matrix()` runs independently per customer (`owned_account_ids={c.account_id}`), preventing cross-customer timeline leakage.
- **Unsupervised Benign Fitting:** Only benign `TRAIN` customers are used to fit `IsolationForest` and `PeerRobustScorer`; `VAL` benign windows calibrate ECDF scores; `TEST` is held out strictly for final evaluation.

## 2. Population & Scenario Coverage (23 Archetypes)
### Legitimate & Hard-Negative Populations (14 Archetypes)
- `SALARIED_RETAIL`, `FREELANCER_CONSULTANT`, `MICRO_UPI_RETAIL`, `AFFLUENT_SALARIED`
- `SEASONAL_SME_RETAIL`, `CASH_INTENSIVE_WHOLESALE`, `PAYMENT_GATEWAY_MERCHANT`, `CORPORATE_PAYROLL_TREASURY`, `IMPORT_EXPORT_TRADER`
- `COLD_START_BENIGN`
- Matched hard-negative controls: `LEGIT_PROPERTY_OR_MEDICAL`, `LEGIT_FAMILIAR_REMITTANCE_SURGE`, `LEGIT_DORMANT_RETURN`, `LEGIT_NEW_SUPPLIER_BUSINESS`

### Suspicious Typologies (9 Archetypes)
- `SUSPICIOUS_STRUCTURING_SMURFING`
- `SUSPICIOUS_LAYERING_PASS_THROUGH`
- `SUSPICIOUS_VELOCITY_BURST`
- `SUSPICIOUS_CIRCULAR_FLOW` (includes multi-account `network_transactions`)
- `SUSPICIOUS_FAN_IN`
- `SUSPICIOUS_FAN_OUT`
- `SUSPICIOUS_BENEFICIARY_GEO_ANOMALY`
- `SUSPICIOUS_DORMANT_ACTIVATION`
- `SUSPICIOUS_FAMILIAR_BENEFICIARY_LAYERING` (familiar beneficiary participating in rapid layering)

*Note: All metrics derived from this generator reflect synthetic evaluation performance, not real-world banking production performance.*
