# Centralized AML Rule & Red Flag Catalog (`docs/AML_RULE_CATALOG.md`)

**Catalog Version:** `2026.2`  
**Machine-Readable Config:** `rules.yaml` (and synchronized `data/aml_rules.yaml`)  
**Effective Date:** `2026-12-10` | **Review Date:** `2027-06-10`  

---

## Design Principles
1. **Single Source of Truth:** All rule thresholds, effective dates, regulatory citations, peer-group multipliers (`INDIVIDUAL` vs `BUSINESS`), and legitimate explanations reside in `rules.yaml` (never scattered across Python code).
2. **Statutory vs. Configurable Separation:**
   - *Statutory Indian Thresholds (PML Rules 2005 Rule 3):* CTR `₹10,00,000` (`Rule 3(1)(A)` & `(B)`), CBWTR `₹5,00,000` (`Rule 3(1)(E)`), STR (`Rule 3(1)(D)` — no monetary threshold).
   - *Configurable Internal Monitoring Controls:* Velocity, structuring bands, income multiples, turnover ratios, dormancy gaps, and counterparty surges.
3. **Context-Aware False-Positive Suppression:**
   - A single international wire to a low-risk jurisdiction (e.g., `₹20,000` to `US`) does **not** trigger geographic or velocity alerts.
   - Business/corporate accounts use higher peer-group thresholds than salaried/student accounts.
   - Missing KYC/income/trade fields never fabricate guilt; they mark the relevant check `UNAVAILABLE` / `LOW_CONFIDENCE`.

---

## Rule Categories Implemented Across `rules.yaml`

1. **Category 1 — Single-Transaction Red Flags (`SINGLE_TXN`):**
   - `AML-S01`: Single Transaction Materially Exceeds Income Standing
   - `AML-S02`: Single Cross-Border Wire Above ₹5L CBWTR Limit With Profile Mismatch
   - `AML-S05`: Sudden Substantial Transaction After Prolonged Dormancy
   - `AML-004`: Large-Value Activity (`> ₹10,00,000` monitoring threshold)
2. **Category 2 — Customer Profile & Behavioural (`CUSTOMER_BEHAVIOUR`):**
   - `AML-001`: High Settled Transaction Count Concentration
   - `AML-002`: High Velocity Transactions (`txn/day`)
   - `AML-005`: Profile Inconsistency (`total_amount > segment_expected_max`)
   - `AML-009`: Income-to-Volume Deviation (`income_multiple > segment_limit`)
   - `AML-010`: New Counterparty Surge
   - `AML-013`: Personal Savings Account Commercial Volume Mismatch
3. **Category 3 — Account-Level (`ACCOUNT_ACTIVITY`):**
   - `AML-A01`: High Account Turnover Relative to Balance
   - `AML-A02`: Newly Opened Account Disproportionate Activity (`<= 90d` age)
4. **Category 4 & 5 — Cash & Structuring (`CASH`, `STRUCTURING`):**
   - `AML-S03`: Single Cash Transaction Above ₹10L Statutory CTR Limit
   - `AML-H01`: Integrally Connected Monthly Cash Deposits > ₹10L (PMLR Rule 3(1)(B))
   - `AML-003`: Sub-10L Near-Threshold Structuring Band
   - `AML-008`: Sub-50K Cash / Deposit Structuring Cluster (with cash/deposit corroboration)
5. **Category 6 — Rapid Movement & Funnel (`RAPID_MOVEMENT`):**
   - `AML-007`: Rapid Cross-Border Fund Movement (only with foreign destination + corroborating high-value/velocity)
   - Plus all 12+ Graph Typologies (`FAN_IN`, `FAN_OUT`, `COLLECTION_DISTRIBUTION_HUB`, `RAPID_PASS_THROUGH`, `POTENTIAL_MULE_NETWORK`, `MULTI_HOP_LAYERING`, `CIRCULAR_FUNDS_FLOW`, `SCATTER_GATHER`, `CROSS_BORDER_CHAINS`, `STRUCTURING`, `DORMANT_ACCOUNT_ACTIVATION`, `UNUSUAL_COUNTERPARTY_NETWORK`, `SHARED_BENEFICIAL_OWNERSHIP`).
6. **Category 7 — Trade-Based Money Laundering (`TBML`):**
   - `AML-T01`: Trade Invoice vs. Payment Variance (`>= 20%`, evaluated ONLY when `metadata_json.invoice_amount` is present)
7. **Category 8 — Identity, Ownership & Sanctions (`IDENTITY_OWNERSHIP`, `SANCTIONS`):**
   - `AML-S04`: Confirmed Sanctions / Prohibited Counterparty Match (`sanctions_match_confirmed == true`)
   - `AML-K01`: Unverified / Rejected KYC During High-Value Activity (adds CDD review flag, never fabricates crime)
8. **Category 9 — Geographic Risk (`GEOGRAPHIC_RISK`):**
   - `AML-006`: FATF High-Risk Call-for-Action ("Black List") / Offshore Corridor Transfer
   - `AML-G02`: FATF Increased Monitoring ("Grey List") Corroborated Transfer (requires high value or velocity, never fires on routine small transfers)
