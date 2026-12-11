# AML Sentinel — FIFO Financial Flow & Graph Detection Audit (`docs/AML_FIFO_AND_GRAPH_AUDIT.md`)

**Audit Date:** 2026-12-11  
**Modules Audited:** `graph/flow_matcher.py` (L1–284), `graph/graph_builder.py` (L1–355), `graph/graph_detector.py` (L1–1205), `backend/app.py::_build_cytoscape_graph_payload` (L655–732)

---

## 1. FIFO Financial Flow Matching Mathematical Audit (`graph/flow_matcher.py`)

### Verified Strengths
- **Account & Currency Isolation:** Properly groups lots per `(node, currency)` tuple (`L56-77`), preventing cross-currency pass-through fabrication (verified empirically: `10,000 USD` inflow vs `800,000 INR` outflow yields `0.0` matched).
- **Chronological Priority & No Future Funding:** Both inflows and outflows are sorted deterministically `(ts, txn_id)`, and Pass 2 strictly enforces `in_lot["ts"] <= out_lot["ts"]` (`L163`) and `delay_h <= max_window_hours`. Future inflows cannot fund earlier outflows (verified empirically: `matched = 0.0`, `unmatched_in = 300k`, `unmatched_out = 300k`).
- **Capacity Bounds:** No lot can allocate more than `remaining`; conservation `total_matched <= min(total_inflow, total_outflow)` held across all tested partial multi-in/multi-out oracles (`400k + 500k` vs `600k + 250k` -> `matched = 850k`, `unmatched_in = 50k`, zero double allocation).
- **Reversal & Non-Settled Exclusion:** Handled upstream in `build_validated_transaction_graph`, including `reversal_reference_id` back-links (`L125-133, L182`).

### Confirmed FIFO Defects & Weaknesses
1. **BUG-FIFO-01 — Pass 1 (`DIRECT_REFERENCE_LINKED`) Bypasses `max_window_hours` (`flow_matcher.py:114-149`):**
   - Pass 1 checks only `in_ts <= out_ts` without verifying `(out_ts - in_ts) <= max_window_hours`.
   - **Verified Oracle:** `IN_1` (500k INR, Day 0, `REF_99`) + `OUT_1` (500k INR, Day 10, `REF_99`) under `max_window_hours = 72.0` produced `matched_amt = 500,000.0` at **`delay_hours = 240.0`**, inflating `RAPID_PASS_THROUGH` for legitimate multi-day invoice settlements sharing a reference ID.
2. **BUG-FIFO-02 — `retained_amount` Overstatement When Outflows Fall Outside `max_window_hours` (`flow_matcher.py:226`):**
   - Computes `retained_amt = round(max(0.0, total_in - total_matched), 2)`, ignoring `unmatched_outflows` that already exited the account after `max_window_hours`!
   - **Verified Oracle:** Account receives `500k` Day 0 and wires `500k` Day 10 (`240h > 72h`). Actual ending net balance = `0.0`, yet `flow_matcher.py` reports **`retained_amount = 500,000.0`** alongside `unmatched_outflow_amount = 500,000.0`.
3. **BUG-FIFO-03 — Validation Runner Vacuous Conservation Assertion (`scripts/run_custom_studio_validation.py:1051-1055`):**
   - `match_financial_flows()` returns top-level keys `{methodology, max_window_hours, account_summaries, matched_links}`, NOT `total_inflow` or `matched_pass_through_amount`. The validation harness reads non-existent top-level keys (`0.0 <= 0.01`), causing `fifo_conserved` to pass vacuously on every run.
4. **BUG-FIFO-04 — Floating-Point Drift vs Decimal:** Uses binary `float` arithmetic (`1e-6` tolerance) instead of `Decimal`.
5. **Observation — Self-Loop Exclusion:** `G.in_edges` / `G.out_edges` filter `d.get("source") != node` and `d.get("target") != node` (`L61, 69`), cleanly excluding self-loops from pass-through totals, though zero explicit warning is logged inside `flow_matching`.

---

## 2. Graph Construction Audit (`graph/graph_builder.py`)

### Verified Strengths
- Strictly uses NetworkX `MultiDiGraph`, preserving parallel edges keyed by `txn_id` (`L281`).
- Strict timestamp parsing (`parse_timestamp_strict`), never fabricates `datetime.now()`.
- Excludes missing-identity records without generating synthetic `CP_xxxx` / `ACC_LOCAL` nodes.
- Deterministically sorts chronologically before `max_transactions` truncation (`L256-261`) and reports completeness metadata cleanly.

### Confirmed Graph Builder Defects
1. **BUG-GB-01 — Country Normalization Format Mismatch (`graph_builder.py:58-63` vs `detection/jurisdiction_risk.py:96`):**
   - `graph_builder._normalize_country` maps `"UNITED ARAB EMIRATES"`/`"DUBAI"` to **`"UAE"`**, whereas `jurisdiction_risk.INTERNAL_OFFSHORE_CORRIDORS_ISO` uses **`"AE"`** (`rules.yaml` handles both `- UAE` and `- AE`, but downstream country equality checks in `pipeline_service.py:956` check `country.upper() == "UAE"` only and miss `"AE"`!).
2. **BUG-GB-02 — Silent Defaulting of Missing Origin/Destination Countries to `"IN"` (`graph_builder.py:224-225`):**
   - `origin_country` / `destination_country` default to `"IN"` if missing when `country` is empty, fabricating domestic jurisdiction tags instead of `"UNSPECIFIED"`.
3. **BUG-GB-03 — Reversal Linkage Across Truncation Boundary (`L125-133, 259-261`):**
   - Truncation `parsed_valid[-max_transactions:]` happens *after* settled filtering, which works inside batch, EXCEPT DB queries `.limit(1500)` ascending per hop in `enrichment.py:440` can truncate out a newer `REVERSAL` row (`t_rev` beyond 1,500th record), leaving the reversed original transaction active as settled!

---

## 3. Graph Typology Detector Audit (`graph/graph_detector.py`)

| Typology | Thresholds & Logic | Verified Behavior | Defect / Edge-Case Gap |
|---|---|---|---|
| **RAPID_PASS_THROUGH** | `matched >= 200k`, `pt_ratio >= 0.70`, `max_window_hours = 72h` | Detects 1-to-1, 1-to-many, many-to-1, multi-hop conduit flows | **No commercial/purpose context filter:** Commercial payment gateways/treasuries with 70%+ legitimate pass-through fire `CRITICAL`/`HIGH` (`0.89–0.95`). Also inspects external `ACC_*` neighbor accounts (`L292`). |
| **POTENTIAL_MULE_NETWORK** | PT triggered + `unique_cps >= 3` + `med_delay <= 24h` + `pt_ratio >= 0.75` | Fires on rapid multi-counterparty transit | Inherits lack of commercial/verified-purpose differentiation from `RAPID_PASS_THROUGH`. |
| **CIRCULAR_FUNDS_FLOW** | SCC `>= 3`, `3 <= k <= 5`, causal timestamps, same currency, `duration <= 168h`, `min/max >= 0.50` | Rejects reversed chronology (`NEG_21`) & mixed currency | **BUG-GD-01 (Greedy Edge Selection Missed Cycle):** At hops `1..k-1`, `L75-82` uses `next(...)` without backtracking! Reproducing Hop 2 (`B -> C`) with an earlier 5k tx + later 295k tx causes `CIRCULAR_FUNDS_FLOW` to be **completely missed** (`missed_circular: true`). **Gap:** `k < 3` skips 2-node ping-pong (`A -> B -> A`). |
| **COLLECTION_DISTRIBUTION_HUB** | `unique_senders >= 3` & `unique_receivers >= 3` within `168h`, `med_out >= med_in`, `matched >= 150k`, `pt >= 0.50` | Suppresses standalone `FAN_IN`/`FAN_OUT` (`not is_hub`) | **False-positive risk:** Triggered on `med_out >= med_in` only, ignoring commercial `PG_SETTLEMENT` / `MERCHANT_SETTLEMENT` profiles. |
| **FAN_IN** | `senders >= 4`, `vol >= 200k`, `avg >= 15k` or (`<=48h & pt>=0.4`), context guard | Avoids low-ticket UPI & verified low-PT marketplaces | Only suppressed if `pt < 0.30`; legitimate same-day marketplace clearing (`pt >= 0.30`) still fires `FAN_IN`. |
| **FAN_OUT** | `receivers >= 4`, `vol >= 200k`, corroborated by CV/PT/risk/speed, payroll/vendor guard | Suppresses low-CV payroll when `is_commercial_profile` & `pt < 0.30` | Payroll where employer also received batch treasury funding same day (`pt >= 0.30`) bypasses guard and fires `FAN_OUT`. |
| **MULTI_HOP_LAYERING** | Chronological DFS `3 <= hops <= 6`, `0.45 <= hop_ratio <= 1.10`, `min >= 50k`, `<=168h` | Deduplicates sub-paths, requires flow conservation >= 0.45 | **BUG-GD-02 (DFS Global Budget Bias):** `max_candidate_paths = 50` cuts off search chronologically globally *before* sorting by length, so noisy 3-hop paths early in window hide deeper 5-hop chains later. Doesn't filter own-account treasury sweeps. |
| **SCATTER_GATHER** | `S -> {M_i} -> D` (`>=2` intermediaries, `D != S`, `<=120h`, `0.50..1.15`, `s >= 150k`, `g >= 100k`) | Checks causality & same currency | Pairwise checks `0.50 <= g/s <= 1.15` can mismatch when 3 inflows consolidate into 1 large outflow (`sum(s) = g`, ratio per link = `3.0` > `1.15`, missing scatter-gather!). |
| **CROSS_BORDER_CHAINS** | Path with `>= 2` foreign countries OR `>= 1` `HIGH`-risk country OR `>=200k` FIFO pass-through to `HIGH` risk | Avoids single low-risk foreign transfer false positive | Uses `candidate_chains` capped at 50 AND `break` after first path (`L899`), missing other chains. |
| **STRUCTURING** | Account-level `CASH_50K_BAND` (cash, 35k-50k, `>=6` in 7d, `>=250k`) & `CTR_10L_BAND` (700k-1M, `>=4` in 7d, `>=1M`) | Fixed to check `is_cash_transaction` for 50k band | **BUG-GD-03:** **Zero FX normalization** (`float(t["amount"])`)! 6 x `$40,000 USD` (`~₹2 Cr`) triggers 50k structuring band while 6 x `500 EUR` (`₹45.5k`) misses it; groups by `t["account_id"]` instead of `target_account_ids` match (`L958`). |
| **DORMANT_ACCOUNT_ACTIVATION** | `gap >= 90d`, `post_burst >= 2` in 7d, `>= 200k` & `>= 5x pre_avg` | Measures actual inter-transaction gap | **BUG-GD-04:** **Ignores `documented_explanation` / `dormancy_explained`!** Verified FD Maturity (`B_NEG_EXPLAINED_DORM_FD`) fires `DORMANT_ACCOUNT_ACTIVATION` (score `0.84`) in Graph even when suppressed in Rules. |
| **UNUSUAL_COUNTERPARTY_NETWORK** | `len >= 6`, 14d cutoff, `prior >= 3`, `new >= 4`, `ratio >= 0.70`, `vol >= 200k` | Compares recent 14d against strictly prior txns | Weak prior sufficiency (`len(prior_txns) >= 3` with no time-span guard — diverges from `enrichment.py` baseline `>= 5 txns & >= 21d`). |
| **SHARED_BENEFICIAL_OWNERSHIP** | `len(accounts) >= 3`, `not is_commercial`, `>= 3` inter-account txns, `vol >= 200k` | Targets multi-account individual layering | **BUG-GD-05 (CRITICAL):** `enrichment["accounts"]` contains **3-hop stranger neighbor accounts**! And `inter_vol` sums raw `amount` **without currency isolation or FX** (`100k INR + 60k JPY + 50k INR = 210k -> TRIGGERED`, verified live!). |
