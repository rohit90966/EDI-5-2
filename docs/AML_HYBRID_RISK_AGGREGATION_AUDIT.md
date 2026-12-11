# AML Sentinel — Hybrid Risk Aggregation & Policy Engine Audit (`docs/AML_HYBRID_RISK_AGGREGATION_AUDIT.md`)

**Audit Date:** 2026-12-11  
**Modules Audited:** `detection/aggregator.py` (L1–148), `detection/policy.py` (L1–161), `detection/service.py` (L1–218), `rag_pipeline/rule_engine.py::calculate_risk_score` (L650–676)

---

## 1. Aggregation Formula & Behaviour Verification (`HybridRiskAggregator`)

Configured weights in `DEFAULT_WEIGHTS`:
- `rules_engine`: **`0.35`**
- `isolation_forest`: **`0.25`**
- `graph_detector`: **`0.40`**

Formula (`detection/aggregator.py:80-114`):
$$\text{raw\_composite} = \frac{\sum_{d \in \text{active}} w_d \cdot \text{clamp}(\text{score}_d, 0, 1)}{\sum_{d \in \text{active}} w_d} - \text{overlap\_penalty}$$
where:
- Active detectors exclude `FAILED` and `INSUFFICIENT_DATA` (`PARTIAL` remains active!).
- `overlap_penalty` deducts:
  - `-0.03` if (`AML-001` | `AML-003` | `AML-008`) & `STRUCTURING`
  - `-0.03` if (`AML-007` | `AML-006`) & (`RAPID_PASS_THROUGH` | `CROSS_BORDER_CHAINS`)
  - `-0.03` if `AML-S05` & `DORMANT_ACCOUNT_ACTIVATION`
  - `-0.02` if `AML-010` & `UNUSUAL_COUNTERPARTY_NETWORK`

---

## 2. Confirmed Aggregation & Policy Defects

| Bug ID | Location | Verified Defect Behaviour | Empirical Impact / Evidence |
|---|---|---|---|
| **BUG-AGG-01** | `detection/policy.py:129` | `if score >= self.review_threshold or len(findings) > 0 or status == DetectorStatus.PARTIAL:` forces **`ANALYST_REVIEW_REQUIRED`** whenever *any* detector is `PARTIAL` or *any* non-suspicion statutory/KYC finding exists! | Because cold-start `IsolationForestDetector` returns `DetectorStatus.PARTIAL` (`score = 0.05..0.30`), `HybridRiskAggregator` sets `overall_status = PARTIAL` (`has_partial == True`). Thus **every benign cold-start customer with `composite_score = 0.025`, `risk_tier = "LOW"`, and `0` findings is forced to `ANALYST_REVIEW_REQUIRED`**! Confirmed live (`COLD_START_PARTIAL_FORCES_REVIEW`). |
| **BUG-AGG-02** | `detection/policy.py:108` | `if has_critical or score >= 0.50 or len(rule_findings) >= 2 or len(graph_high) >= 2:` escalates ANY 2 `rule_findings` directly to **`SAR_DRAFT_ELIGIBLE`**, **regardless of severity or composite score**! | Two minor `Severity.LOW` rules producing `composite_score = 0.0895` (`risk_tier = "LOW"`) immediately return **`PolicyAction.SAR_DRAFT_ELIGIBLE`** and trigger LLM SAR generation! Confirmed live (`TWO_LOW_RULES_FORCE_SAR_DRAFT`). |
| **BUG-AGG-03** | `detection/aggregator.py:80-85, 111` | **Missing Weight Redistribution Guard:** When `isolation_forest` is `INSUFFICIENT_DATA` (`0.25`), `active_weight_sum = 0.75`. Dividing by `0.75` amplifies `rules_engine` (`0.35 -> 0.467`) and `graph_detector` (`0.40 -> 0.533`), AND `overlap_penalty` is subtracted *after* renormalization. Conversely, when `isolation_forest` is `PARTIAL` (`len(X)<5`), it stays inside `active_weight_sum` with synthetic floor `0.10`, diluting high-confidence graph/rule findings (e.g., `0.40*0.95` vs `0.25*0.10`). | Single graph finding (`0.85`) without IF moves from `0.34` (with IF=0) to `0.453` (with IF=`INSUFFICIENT_DATA`, `11.3` pts swing solely from missing baseline!). |
| **BUG-AGG-04** | `detection/aggregator.py:96-109` | **Double-Counting Correlated Signals Outside 4 Narrow Pairs:** Many strongly correlated Rules + Graph signals have **no overlap guard** — e.g.: `AML-001`/`AML-002` + `FAN_IN`/`FAN_OUT`; `AML-013` + `STRUCTURING`; `AML-004`/`AML-009` + `RAPID_PASS_THROUGH`; `AML-G03` + `CROSS_BORDER_CHAINS`. | Note also: `Rules` (`0.95`) + `Graph` (`0.90`) + weak `IF` (`0.10`) yields `(0.3325 + 0.025 + 0.36) = 0.7175`, where a tiny `-0.03` penalty is negligible compared to firing two rules on the same pass-through transfer! |
| **BUG-AGG-05** | `detection/aggregator.py:127-128` | **Asymmetric Failure Escalation:** `risk_tier = "UNKNOWN" if (has_failure and final_composite < 0.50)`. If two detectors give `0.85` while the third `FAILED`, `risk_tier = "CRITICAL"` even though the run had a subsystem failure (`PolicyEngine` catches `failed_detectors` properly at `L73`, creating a mismatch between `risk_tier="CRITICAL"` and `policy_action="MANUAL_REVIEW_REQUIRED"`). | Inconsistent UI badge (`CRITICAL` vs `MANUAL_REVIEW_REQUIRED` / `PARTIAL`). |
| **BUG-AGG-06** | `rag_pipeline/rule_engine.py:665-667` vs `rules.yaml` | `calculate_risk_score` computes `max(conf) + min(0.08, 0.025*(k-1))` ignoring individual rule `severity` weights (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), whereas `rules_adapter.py:285-289` derives finding `Severity` purely from `confidence` (`>=0.90 CRITICAL`, `>=0.75 HIGH`, `>=0.50 MED`), **discarding** the `severity` field configured in `rules.yaml` for all non-statutory rules! | For example, `AML-007` has `severity: MEDIUM` in `rules.yaml:913` and `confidence: 0.78`, so `rules_adapter.py` overrides it to `Severity.HIGH`! |
| **BUG-AGG-07** | `data_generator/benchmark.py:124` | Benchmark script uses weights `(0.35, 0.35, 0.30)` and custom continuous formula instead of `HybridRiskAggregator` (`0.35, 0.25, 0.40`). | Reported benchmark metrics do not match production aggregation logic. |
| **BUG-AGG-08** | `detection/policy.py` & `scripts/run_custom_studio_validation.py:1036` | `AmlPolicyEngine` returns `ANALYST_REVIEW_REQUIRED` for borderline/partial low-risk scenarios, which `run_custom_studio_validation.py` classifies as **not suspicious** (`False`), masking the fact that the live system is putting benign customers into the analyst review queue! | Misleading `0% FPR` benchmark framing when real operational review-queue burden is non-zero. |
