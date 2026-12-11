# AML Regulatory & Banking Rule Mapping (`docs/AML_REGULATORY_RULE_MAPPING.md`)

**Document Version:** `2026.10`  
**Audit & Effective Date:** `2026-12-10` (FATF Lists effective `2026-10-30`)  
**Primary Jurisdiction:** India (`IN`)  
**Supplementary Intelligence:** FATF Recommendations & Plenary Statements (30 Oct 2026), FATF–Egmont TBML Risk Indicators  

---

## 1. Authoritative Source Retrieval & Transparency Statement

### A. Indian Primary Sources Verified
1. **Prevention of Money-Laundering Act, 2002 (PMLA 2002)** & **Prevention of Money-Laundering (Maintenance of Records) Rules, 2005 (PML Rules 2005, Rule 3 & Rule 8):**
   - **Rule 3(1)(A) — Cash Transaction Report (CTR):** All cash transactions of value `> ₹10,00,000` (₹10 lakh) or foreign currency equivalent. *(Statutory Reporting Mandate — Rule 8 deadline: 15th day of succeeding month. Mapped to `AML-S03` as `STATUTORY_REPORTING_CONDITION`.)*
   - **Rule 3(1)(B) — Integrally Connected Cash Transactions:** Series of cash transactions individually `< ₹10,00,000` that are **integrally connected** to each other and aggregate `> ₹10,00,000` within a calendar month. *(Statutory Reporting Mandate — Mapped to `AML-H01` as `STATUTORY_REPORTING_CONDITION`, requiring same-account/connected-purpose evidence.)*
   - **Rule 3(1)(D) — Suspicious Transaction Report (STR):** Any transaction (cash or non-cash, including attempted transactions) giving reasonable ground of suspicion of proceeds of crime, **regardless of monetary value**. *(Statutory Reporting Mandate — Rule 8 deadline: within 7 working days of arriving at conclusion.)*
   - **Rule 3(1)(E) — Cross-Border Wire Transfer Report (CBWTR):** Cross-border wire transfers `> ₹5,00,000` (₹5 lakh) or foreign currency equivalent where either origin or destination is in India. *(Statutory Reporting Mandate — Rule 8 deadline: 15th day of succeeding month. Mapped to `AML-CBWTR` as `STATUTORY_REPORTING_CONDITION`.)*
2. **Unlawful Activities (Prevention) Act, 1967 (UAPA) — Section 51A** & **RBI (Commercial Banks – Know Your Customer) Directions, 2025:**
   - Central Government freezing and screening obligations for UNSC/designated individuals and entities derive from **UAPA, 1967 Section 51A** (implemented via RBI KYC Directions 2025), **not** "PMLA Section 51A". Mapped to `AML-S04` (`SANCTIONS_REVIEW`, confirmed match only) and `AML-S04F` (`SANCTIONS_REVIEW`, unconfirmed fuzzy name hit).
3. **Income-tax Rules, 1962 — Rule 114B:**
   - Requires quoting PAN (or Form 60) for cash deposits `> ₹50,000` in a single day. This is a **tax/PAN compliance rule**, NOT a statutory AML structuring violation. Internal sub-₹50,000 split-deposit monitoring (`AML-008`) is classified strictly as `TYPOLOGY` / `MONITORING_ALERT`.
4. **RBI (Commercial Banks – Know Your Customer) Directions, 2025:**
   - Mandates CAP, Risk Management, CIP/OVDs, Ongoing Due Diligence, and STR filing without tipping off. Missing/unverified KYC (`AML-K01`) is classified as `KYC_REVIEW` (a CDD remediation gate), never as automatic proof of criminality.
5. **FIU-IND Annual Report 2020–21 & Consolidated Bank RFI Guidance (28 September 2020):**
   - **Retrieval Limitation (Explicitly Recorded):** FIU-IND Annual Report 2020–21 notes 174 RFIs (94 system-driven + 80 offline scenarios), whose full confidential bank specifications and institution thresholds are restricted to Reporting Entities via FINGate/IBA. This platform **does not fabricate** confidential FIU-IND indicators or bank-specific thresholds; all non-statutory thresholds below are explicitly labeled `INTERNAL_DEFAULT_REQUIRES_CALIBRATION`.

### B. Official FATF Lists Effective on 10 December 2026 (30 October 2026 Plenary)
1. **FATF High-Risk Jurisdictions Subject to a Call for Action ("Black List"):**
   - Source: `https://www.fatf-gafi.org/en/publications/High-risk-and-other-monitored-jurisdictions/Call-for-action-october-2026.html` (Published/Effective `2026-10-30`).
   - Jurisdictions (3): **`IR`** (Iran), **`KP`** (Democratic People's Republic of Korea), **`MM`** (Myanmar).
   - *Correction Applied:* Offshore centres (`AE`/UAE, `KY`/Cayman Islands, `PA`/Panama, `BS`/Bahamas, `SC`/Seychelles, `MU`/Mauritius, `VU`/Vanuatu) are **never** classified as FATF Call for Action jurisdictions; they are isolated under `AML-G03` (`INTERNAL_OFFSHORE_CORRIDOR`).
2. **FATF Jurisdictions Under Increased Monitoring ("Grey List"):**
   - Source: `https://www.fatf-gafi.org/en/publications/High-risk-and-other-monitored-jurisdictions/Increased-monitoring-october-2026.html` (Published/Effective `2026-10-30`).
   - Jurisdictions (18): **`AO`** (Angola), **`BO`** (Bolivia), **`BA`** (Bosnia and Herzegovina), **`CM`** (Cameroon), **`HT`** (Haiti), **`IQ`** (Iraq), **`KE`** (Kenya), **`KW`** (Kuwait), **`LA`** (Lao PDR), **`LB`** (Lebanon), **`NP`** (Nepal), **`PG`** (Papua New Guinea), **`SS`** (South Sudan), **`SY`** (Syria), **`VE`** (Venezuela), **`VN`** (Vietnam), **`VG`** (Virgin Islands, UK), **`YE`** (Yemen).
   - *Correction Applied:* Removed Bulgaria, Côte d'Ivoire, DRC, Monaco, Croatia, Mali, Namibia, Nigeria (no longer on the Oct 30, 2026 list). Grey-list transfers alone never flag without corroboration (`AML-G02`).
3. **FATF Recommendation 16:**
   - Covers wire-transfer originator/beneficiary transparency ("Travel Rule"), **not** a generic 3-day rapid-movement threshold. `AML-007` has been re-attributed to `INTERNAL_POLICY`.

---

## 2. Finding Type Architecture (`detection/contracts.py`)

Every detection finding is typed with `FindingType`:
- `STATUTORY_REPORTING_CONDITION`: CTR (`AML-S03`, `AML-H01`) & CBWTR (`AML-CBWTR`). **Excluded** from AML suspicion `risk_score` and automatic `SAR_DRAFT_ELIGIBLE` gating.
- `KYC_REVIEW`: Missing/unverified KYC CDD gates (`AML-K01`). **Excluded** from AML suspicion `risk_score`.
- `SANCTIONS_REVIEW`: Confirmed UAPA §51A match (`AML-S04`, CRITICAL) vs unconfirmed fuzzy name hit (`AML-S04F`, MEDIUM screening clearance only).
- `MONITORING_ALERT` / `INVESTIGATION_REQUIRED`: Suspicious behaviour, structuring, per-account turnover, TBML, and geographic risk alerts.
- `INSUFFICIENT_DATA` / `NOT_APPLICABLE`: Explicit uncertainty when transactions, income, balances, or trade metadata are absent.

---

## 3. Corrected Rule Catalog Summary (`rules.yaml` v4)

| Rule ID | Name | `finding_type` | Classification | Legal / Policy Source | Key Corrections Applied |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AML-CBWTR** | Cross-Border Wire > INR 5L | `STATUTORY_REPORTING_CONDITION` | `STATUTORY` | PML Rules 2005 Rule 3(1)(E) & Rule 8 | Added separate statutory CBWTR rule with INR FX normalization (`FX_REFERENCE_TO_INR`); excluded from AML suspicion score. |
| **AML-S03** | Single Cash > INR 10L | `STATUTORY_REPORTING_CONDITION` | `STATUTORY` | PML Rules 2005 Rule 3(1)(A) & Rule 8 | Reclassified as statutory CTR reporting condition; excluded from AML suspicion score. |
| **AML-H01** | Integrally Connected Monthly Cash > INR 10L | `STATUTORY_REPORTING_CONDITION` | `STATUTORY` | PML Rules 2005 Rule 3(1)(B) & Rule 8 | Requires `connected_cash_evidence == true` (same account within 30d, not flagged unconnected); excluded from AML suspicion score. |
| **AML-S01** | Single Txn Exceeds Income Standing | `MONITORING_ALERT` | `INTERNAL_POLICY` | RBI KYC Directions 2025 | Requires `has_declared_income == true` and INR FX conversion; skips when income missing. |
| **AML-S02** | CBWTR > INR 5L With Profile Mismatch | `INVESTIGATION_REQUIRED` | `TYPOLOGY` | PML Rules 2005 Rule 3(1)(E) & (D) | Requires `has_declared_income == true`, `max_foreign_wire_inr > 500000`, and `> 3x` income. |
| **AML-S04** | Verified Sanctions Match | `SANCTIONS_REVIEW` | `STATUTORY` | UAPA, 1967 Section 51A; RBI KYC 2025 | Fixed citation from "PMLA Section 51A" to UAPA 1967 Section 51A; confirmed matches only. |
| **AML-S04F** | Unverified Fuzzy Sanctions Hit | `SANCTIONS_REVIEW` | `INTERNAL_POLICY` | RBI KYC Directions 2025 | Added separate workflow for fuzzy name hits; never triggers `AML-S04` or `SAR_DRAFT_ELIGIBLE`. |
| **AML-S05** | Dormant Reactivation | `MONITORING_ALERT` | `TYPOLOGY` | FIU-IND Public RFIs; RBI KYC 2025 | Suppressed when `dormancy_explained == true` (documented FD/pension/asset-sale explanation). |
| **AML-001** | High Transaction Count | `MONITORING_ALERT` | `INTERNAL_POLICY` | Internal Monitoring Control | Segment-adjusted limit (`> 20` Individual, `> 50` Business) so legitimate high-volume businesses are not flagged on count alone. |
| **AML-002** | High Daily Velocity | `MONITORING_ALERT` | `INTERNAL_POLICY` | Internal Velocity Control | Segment-adjusted (`> 5` Individual, `> 15` Business txn/day) + INR volume floor. |
| **AML-003** | Sub-10L Structuring Cluster | `MONITORING_ALERT` | `TYPOLOGY` | Internal Structuring Typology | Replaced naive `avg_amount` check with individual txn distribution (`near_10l_count >= 3` in INR 7L–9.99L) + 30d timing clustering. |
| **AML-004** | Large Value Activity | `MONITORING_ALERT` | `INTERNAL_POLICY` | Internal High-Value Control | INR-normalized and segment-adjusted (INR 10L Individual, INR 50L Business). |
| **AML-005** | Profile Inconsistency | `MONITORING_ALERT` | `INTERNAL_POLICY` | RBI KYC Directions 2025 | INR-normalized comparison against segment/occupation baseline. |
| **AML-009** | Income-to-Volume Deviation | `MONITORING_ALERT` | `INTERNAL_POLICY` | RBI KYC Directions 2025 | Skips cleanly when declared income is missing (`has_declared_income == false`). |
| **AML-010** | New Counterparty Surge | `MONITORING_ALERT` | `TYPOLOGY` | FIU-IND Behavioral Guidance | INR-normalized volume gate (`> INR 2L`) + segment counterparty limits (`4` / `8`). |
| **AML-013** | Personal Account Commercial Volume | `MONITORING_ALERT` | `INTERNAL_POLICY` | RBI KYC Directions 2025 | INR-normalized savings account monitoring (`> 15` txns & `> INR 2.5L`). |
| **AML-A01** | Per-Account Turnover vs Balance | `MONITORING_ALERT` | `TYPOLOGY` | FIU-IND Public RFIs | Evaluated **per account** with zero-balance & missing-balance guards (`has_positive_account_balance`). |
| **AML-A02** | New Individual Account Spike | `MONITORING_ALERT` | `INTERNAL_POLICY` | RBI KYC Directions 2025 | Evaluated **per account** (`new_account_disproportionate`) rather than mixing balances/volumes across accounts. |
| **AML-008** | Sub-50K Deposit Cluster | `MONITORING_ALERT` | `TYPOLOGY` | Internal Structuring Typology | Explicitly separated from Income-tax Rule 114B PAN compliance; non-statutory typology. |
| **AML-007** | Rapid Cross-Border Movement | `MONITORING_ALERT` | `INTERNAL_POLICY` | Internal Velocity Policy | Removed false FATF Rec 16 attribution; requires `>= 2` txns, `<= 3` days, `>= INR 1L`. |
| **AML-T01** | Trade Invoice vs Payment Mismatch | `INVESTIGATION_REQUIRED` | `TYPOLOGY` | FATF–Egmont TBML (2020) | Exempts documented `partial_payment` / `milestone_payment` / `payment_terms` and applies 5% cross-currency FX tolerance. |
| **AML-K01** | Unverified KYC High-Value Gate | `KYC_REVIEW` | `REGULATORY_GUIDANCE` | RBI KYC Directions 2025 | Reclassified as `KYC_REVIEW` (CDD issue); excluded from AML suspicion score. |
| **AML-006** | FATF Call for Action Transfer | `INVESTIGATION_REQUIRED` | `REGULATORY_GUIDANCE` | FATF Statement (30 Oct 2026) | Strictly `IR`, `KP`, `MM` only; offshore hubs removed. |
| **AML-G03** | Internal Offshore Corridor Transfer | `MONITORING_ALERT` | `INTERNAL_POLICY` | Internal Offshore Corridor Policy | Separate non-FATF monitoring for `AE`/`UAE`, `KY`/`CAYMAN`, `PA`, `BS`, `SC`, `MU`, `VU` (`>= INR 2L`). |
| **AML-G02** | FATF Grey List Corroborated Transfer | `MONITORING_ALERT` | `REGULATORY_GUIDANCE` | FATF Statement (30 Oct 2026) | Updated to 18 Oct 2026 jurisdictions; requires corroboration (`grey_list_corroborated == true`). |

---

## 4. Remaining Configurable Assumptions (Non-Statutory)
All thresholds marked `INTERNAL_DEFAULT_REQUIRES_CALIBRATION` (`structuring_txn_count`, `velocity_per_day`, `large_amount`, `rapid_movement_days`, `income_multiple_limit`, `business_income_multiple_limit`, `turnover_balance_ratio`, `dormancy_days`, `new_account_days`, `tbml_invoice_variance_pct`, `near_50k_count >= 6`, `near_10l_count >= 3`, and `FX_REFERENCE_TO_INR` snapshot rates) are **configurable bank/demo policy defaults**, not statutory mandates, and must be calibrated against institution-specific transaction populations prior to production deployment.
