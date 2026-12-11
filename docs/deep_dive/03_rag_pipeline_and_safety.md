# RAG Pipeline, LLM Generation & Safety Validation

## 1. Rule Engine & RAG Query Builder (`rag_pipeline/rule_engine.py`)

`rag_pipeline/rule_engine.py` evaluates `rules.yaml` against an alert dictionary:
- `_build_context()` derives `txn_per_day`, `avg_amount`, `lower_band` (`0.7 * reporting_threshold`), `upper_band`, `expected_max` (from `profile_max_amounts`), `destination`, and `pattern_lower`.
- `_evaluate_condition()` supports `gt`, `ge`, `lt`, `le`, `eq`, `ne`, `between_exclusive`, `in_list`, `contains_substring`, and `non_empty`.
- `_calculate_confidence()` supports `fixed` and `scaled_cap` (`min(numerator / denominator * multiplier, cap)`).
- `calculate_risk_score()` averages triggered rule confidences (`>= 0.80` `HIGH`, `>= 0.60` `MEDIUM`, else `LOW`).
- `build_rag_query()` constructs a semantic retrieval query from triggered rule names, observations, `alert_type`, `customer_profile`, `destination_country`, and `pattern`.

---

## 2. Knowledge Base Ingestion (`rag_pipeline/ingestion_pipeline.py`)

`ingest()` indexes all `.txt` files in `data/` into a persistent ChromaDB collection (`sar_knowledge`):
- **Embedding Model:** `SentenceTransformer("all-MiniLM-L6-v2")`.
- **Chunking (`smart_chunk`):** Splits on `\n---\n` delimiters (sub-chunking segments `> 600` words by paragraph) or paragraph-chunks with a 40-word minimum.
- **Deduplication & Metadata:** Uses 16-char SHA-256 `content_hash` to deduplicate chunks, classifies `doc_type` (`example`, `template`, `typology`, `guideline`, `general`), and tags `has_jurisdiction`, `has_typology`, `has_regulation`, `is_example`, and `is_template`.

---

## 3. SAR Generation Service (`rag_pipeline/pipeline_service.py`)

`SarRagService` orchestrates PII masking, retrieval, prompt construction, Groq LLM generation, post-processing, sentence-level traceability, and 14-point validation.

### PII Masking (`mask_alert`)
Before any data reaches ChromaDB or the LLM:
- `mask_name()` replaces each token after its first character with `*` (e.g., `"Arjun Malhotra"` -> `"A**** M*******"`).
- `mask_identifier()` preserves only the first 2 and last 2 characters of `customer_id`.

### Multi-Faceted Retrieval (`_retrieve_context`)
Queries ChromaDB for `candidate_k = max(n_results * 2, 6)` candidates and selects `n_results = 3` diverse chunks, prioritizing distinct `type` metadata values (`typology`, `guideline`, `template`/`example`). Truncates each chunk to `RAG_CHUNK_MAX_CHARS = 1800`.

### Evidence Pack & Evidence Buckets (`_build_evidence_pack`, `_build_evidence_buckets`)
Merges deterministic YAML `rule_blocks` with `_extract_non_rule_evidence_blocks(analysis_run)` (Graph and Isolation Forest findings) and builds real transaction ID buckets from enrichment/findings:
- `high_velocity_txns`
- `uae_transfers`
- `structuring_txns`
- `graph_motif_txns`
- `behavioral_outlier_txns`

### Prompt Construction & Groq Execution (`_build_prompt_bundle`, `_chat_with_fallback`)
- **Strict JSON Contract:** `system_prompt` instructs the model to return JSON with `paragraphs` (5 strings) and `sentences` (`[{"sentence": ..., "evidence": ["TXN_..."], "type": "transaction_data"}]`), enforcing `[FACT] + [COMPARISON] + [REASONING]`, counterparty counts, no vague terms, and an FIU-IND filing statement.
- **Resilient Groq Client (`_post_groq_chat` & `_chat_with_fallback`):**
  - Sends `POST` to `GROQ_API_URL` with `response_format: {"type": "json_object"}`.
  - If Groq returns `400 json_validate_failed` (common on reasoning models like `openai/gpt-oss-120b`), `_post_groq_chat` automatically retries without `response_format` so `_extract_structured_generation` can parse the `{...}` JSON block.
  - Iterates through `[model_name] + GROQ_FALLBACK_MODELS` (defaulting to `openai/gpt-oss-20b,qwen/qwen3.8-27b`), advancing to the next model on `429` (rate limit) or `404` (model not found).
- **Self-Correction Loop (`_generate_narrative`):** Runs up to 2 attempts; if attempt 1 fails validation, feeds up to 5 `validation_errors` into the second attempt prompt.

### Post-Processing & Traceability
- `_extract_structured_generation()`: Parses the JSON `{...}` block, falls back to `_select_semantically_matched_txn()` if an `evidence` array is empty, groups sentences into 5 paragraphs, and runs `_post_process_narrative()`.
- `_post_process_narrative()`: Strips preambles, bracketed placeholders, `(FACT)/(COMPARISON)/(REASONING)` labels, and any residual `customer_name`/`customer_id`, ensures an FIU-IND filing statement, and appends `(TXN_...)` anchors to any unanchored sentence.
- `_build_sentence_traceability()` & `_build_structured_sentence_output()`: Links each sentence to fired rules/motifs (`rule`, `graph_motif`, `behavioral_anomaly`), alert payload fields (`transaction`), or retrieved ChromaDB chunks (`document`).

### 14-Point Narrative Validation (`_validate_narrative`)
Every generated narrative is checked against 14 deterministic rules:
1. `five_paragraphs` (`len(paragraphs) == 5`)
2. `word_count_range` (`150 <= words <= 500`)
3. `no_pii_exposed` (calls `sar_safety.detect_pii_leak()` + `customer_id` check; triggers a **HARD BLOCK** `RuntimeError` if failed)
4. `no_placeholders` (no `[...]` tokens)
5. `correct_typology_used` (`alert_type` present in narrative)
6. `no_bullet_formatting`
7. `contains_filing_statement` (`filing`/`filed` + `sar` + `fiu`)
8. `numbers_are_evidence_bounded` (every number in narrative must appear in `allowed_numbers` derived from alert, enrichment, transaction amounts, and multi-detector findings)
9. `every_sentence_has_evidence` (every sentence contains `TXN_...`)
10. `structured_sentence_evidence_non_empty`
11. `structured_sentence_evidence_is_real` (every `TXN_...` ID exists in `all_txn_ids`)
12. `claim_evidence_entailment` (`_verify_claim_entailment()` checks that single-transaction country claims do not contradict the cited transaction's `country` field)
13. `no_vague_words` (rejects `multiple`, `several`, `various`, `many`, `some`)
14. `contains_reasoning_words` (requires `indicating`, `suggesting`, `consistent with`, or `demonstrating`)

---

## 4. Safety Layer (`sar_safety.py`)

Provides standalone safety primitives and FastAPI integration:
- `detect_pii_leak(narrative, customer_name)`: Normalizes Unicode (`NFKD` -> ASCII), generates full name, individual tokens (`len > 1`), and first-initial + last-name variants (`p sharma`, `p. sharma`), and performs word-boundary regex matching.
- `validate_evidence_coverage(narrative)`: Enforces `>= 70%` (`MIN_ANCHORED_SENTENCE_RATIO = 0.70`) of sentences carry `[E#]` or `(E#)` tags.
- `generate_with_retry()`: Wraps generation with up to `MAX_RETRIES = 3` attempts and exponential backoff (`0.5s`, `1.0s`, `2.0s`), soft-accepting partial evidence coverage on the final attempt if `anchored_count > 0`, or raising `SarSafetyViolation` (mapped to HTTP `422` by `run_safety_pipeline()`).
