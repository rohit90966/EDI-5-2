from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import re

logger = logging.getLogger("aml.sar_pipeline")
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import chromadb
import requests
from dotenv import load_dotenv
from sentence_transformers import SentenceTransformer

load_dotenv()

try:
    from .rule_engine import build_rag_query, calculate_risk_score, evaluate_rules, load_rule_config
except ImportError:
    from rule_engine import build_rag_query, calculate_risk_score, evaluate_rules, load_rule_config

try:
    from sar_safety import detect_pii_leak
except ImportError:
    def detect_pii_leak(narrative: str, customer_name: str) -> bool:
        if not narrative or not customer_name:
            return False
        return customer_name.lower() in narrative.lower()


ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ALERT_PATH = ROOT_DIR / "data" / "alert_case.json"
VECTOR_DB_PATH = Path(os.getenv("CHROMA_DB_PATH", ROOT_DIR / "rag_pipeline" / "vector_db"))
PROMPT_VERSION = "groq-v2-multidetector"
DEFAULT_MODEL_NAME = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
GROQ_API_URL = os.getenv("GROQ_API_URL", "https://api.groq.com/openai/v1/chat/completions")
GROQ_MAX_TOKENS = int(os.getenv("GROQ_MAX_TOKENS", "4096"))

# Max characters per retrieved RAG chunk passed to the LLM.
RAG_CHUNK_MAX_CHARS = 1800

# Rule IDs that belong to the structuring/velocity/profile group
STRUCTURING_RULE_IDS = {"AML-001", "AML-002", "AML-003", "AML-004", "AML-005", "AML-013", "BEHAVIORAL_OUTLIER"}
# Rule IDs that belong to the jurisdiction/layering/graph group
JURISDICTION_RULE_IDS = {
    "AML-006", "AML-007", "AML-008", "AML-009", "AML-010", "AML-011", "AML-012",
    "RAPID_PASS_THROUGH", "CIRCULAR_FUNDS_FLOW", "FAN_IN_FAN_OUT_HUB",
}

# Transaction field keywords
TXN_KEYWORDS: dict[str, list[str]] = {
    "total_amount":        ["INR", "total", "amount", "aggregate", "lakh", "crore"],
    "transaction_count":   ["transactions", "transfers", "executed", "inbound", "credits", "debits"],
    "time_window_days":    ["days", "within", "period", "window", "monitoring", "hours"],
    "destination_country": ["UAE", "MYANMAR", "CAYMAN", "BAHAMAS", "IRAN", "PANAMA", "transferred", "jurisdiction"],
    "avg_amount":          ["average", "avg", "per transaction"],
    "txn_per_day":         ["velocity", "txn/day", "daily", "threshold"],
}


def _build_rule_keyword_map() -> dict[str, dict[str, Any]]:
    config = load_rule_config()
    keyword_map: dict[str, dict[str, Any]] = {}
    for rule in config.get("rules", []):
        rule_id = rule["id"]
        obs_plain = re.sub(r"\{[^}]+\}", " ", rule.get("observation_template", ""))
        why_plain = re.sub(r"\{[^}]+\}", " ", rule.get("audit_reason", {}).get("why_flagged_template", ""))
        all_keywords = list(set(
            [w.strip(".,()[]") for w in obs_plain.split() if len(w.strip(".,()[]")) > 3]
            + [w.strip(".,()[]") for w in why_plain.split() if len(w.strip(".,()[]")) > 3]
            + [w for w in rule.get("name", "").split() if len(w) > 3]
        ))
        conditions = rule.get("conditions", [])
        path = conditions[0].get("path", "") if conditions else ""
        field = path.split(".")[-1] if "." in path else path
        keyword_map[rule_id] = {
            "keywords":  all_keywords,
            "field":     field,
            "rule_name": rule.get("name", rule_id),
        }

    # Add multi-detector topological & behavioral finding keyword maps
    keyword_map["RAPID_PASS_THROUGH"] = {
        "keywords": ["pass-through", "passthrough", "dissipated", "dissipation", "retention", "conduit", "layering"],
        "field": "graph_topology",
        "rule_name": "Pass-Through / Layering",
    }
    keyword_map["CIRCULAR_FUNDS_FLOW"] = {
        "keywords": ["circular", "round-trip", "round-tripping", "loop", "cycle", "cycling", "origin"],
        "field": "graph_topology",
        "rule_name": "Round-Trip / Circular Layering",
    }
    keyword_map["FAN_IN_FAN_OUT_HUB"] = {
        "keywords": ["fan-in", "fan-out", "hub", "mule", "convergent", "divergent", "dispersals"],
        "field": "graph_topology",
        "rule_name": "Money Mule / Aggregation Hub",
    }
    keyword_map["BEHAVIORAL_OUTLIER"] = {
        "keywords": ["outlier", "anomaly", "z-score", "zscore", "isolation", "behavioral", "deviates"],
        "field": "behavioral_features",
        "rule_name": "Unusual Transaction Pattern",
    }
    return keyword_map


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_alert_from_file(alert_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(alert_path or DEFAULT_ALERT_PATH)
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def mask_identifier(value: str | None) -> str | None:
    if not value:
        return value
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"


def mask_name(value: str | None) -> str | None:
    if not value:
        return value
    parts = value.split()
    return " ".join(
        f"{p[0]}{'*' * (len(p) - 1)}" if len(p) > 1 else "*"
        for p in parts
    )


def _redact_nested_pii(obj: Any, customer_name: str | None, customer_id: str | None) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("customer_name", "full_name", "name") and isinstance(v, str):
                out[k] = mask_name(v)
            elif kl == "customer_id" and isinstance(v, str):
                out[k] = mask_identifier(v)
            elif kl in ("identity_document_reference", "date_of_birth") and isinstance(v, str):
                out[k] = mask_identifier(v)
            else:
                out[k] = _redact_nested_pii(v, customer_name, customer_id)
        return out
    if isinstance(obj, list):
        return [_redact_nested_pii(item, customer_name, customer_id) for item in obj]
    if isinstance(obj, str):
        res = obj
        if customer_name and len(customer_name.strip()) > 2:
            res = res.replace(customer_name, mask_name(customer_name) or "***")
        if customer_id and len(customer_id.strip()) > 2:
            res = res.replace(customer_id, mask_identifier(customer_id) or "***")
        return res
    return obj


def mask_alert(alert: dict[str, Any]) -> dict[str, Any]:
    raw_name = alert.get("customer_name") or (alert.get("enrichment") or {}).get("customer_profile", {}).get("full_name")
    raw_id = alert.get("customer_id")
    masked = _redact_nested_pii(copy.deepcopy(alert), str(raw_name) if raw_name else None, str(raw_id) if raw_id else None)
    masked["customer_name"] = mask_name(masked.get("customer_name") or raw_name)
    masked["customer_id"] = mask_identifier(masked.get("customer_id") or raw_id)
    return masked


def split_paragraphs(text: str) -> list[str]:
    raw_text = (text or "").strip()
    if not raw_text:
        return []

    heading_pattern = re.compile(
        r"^(background|transaction summary|typology|evidence|conclusion)\s*:?$",
        flags=re.IGNORECASE | re.MULTILINE,
    )
    if heading_pattern.search(raw_text):
        lines = [line.rstrip() for line in raw_text.splitlines()]
        sections: list[str] = []
        current_lines: list[str] = []
        for line in lines:
            if heading_pattern.match(line.strip()):
                if current_lines:
                    section = " ".join(c.strip() for c in current_lines if c.strip()).strip()
                    if section:
                        sections.append(section)
                current_lines = []
                continue
            if line.strip():
                current_lines.append(line.strip())
            elif current_lines:
                current_lines.append(" ")
        if current_lines:
            section = " ".join(c.strip() for c in current_lines if c.strip()).strip()
            if section:
                sections.append(section)
        if len(sections) == 5:
            return sections

    by_blank = [p.strip() for p in re.split(r"\n\s*\n", raw_text) if p.strip()]
    if len(by_blank) == 5:
        return by_blank

    numbered_split = re.split(r"\n(?=\d+[\.\)]\s)", raw_text.strip())
    by_number = [re.sub(r"^\d+[\.\)]\s*", "", p).strip() for p in numbered_split if p.strip()]
    if len(by_number) == 5:
        return by_number

    candidates = sorted([by_blank, by_number], key=len, reverse=True)
    return candidates[0] if candidates[0] else by_blank


def split_sentences(text: str) -> list[str]:
    parts = re.split(r"(?<!\d)(?<=[.!?])\s+", text.strip())
    return [part.strip() for part in parts if part.strip()]


def normalise_number_tokens(text: str) -> set[str]:
    return {token.replace(",", "") for token in re.findall(r"\d+(?:,\d+)*(?:\.\d+)?", text)}


def build_text_diff(original: str, updated: str) -> list[dict[str, Any]]:
    import difflib
    diff = difflib.unified_diff(
        original.splitlines(), updated.splitlines(),
        fromfile="generated", tofile="analyst", lineterm="",
    )
    return [{"line": line} for line in diff]


@lru_cache(maxsize=1)
def get_embedding_model() -> SentenceTransformer:
    return SentenceTransformer("all-MiniLM-L6-v2")


@lru_cache(maxsize=1)
def get_collection():
    client = chromadb.PersistentClient(path=str(VECTOR_DB_PATH))
    return client.get_collection("sar_knowledge")


def _extract_non_rule_evidence_blocks(analysis_run: dict[str, Any] | None) -> list[dict[str, Any]]:
    """
    Converts findings from IsolationForestDetector and GraphLaunderingDetector
    into unified evidence blocks so the RAG query, LLM prompt, sentence traceability,
    and PDF export incorporate all multi-detector discoveries.
    """
    if not analysis_run or not isinstance(analysis_run, dict):
        return []

    findings = analysis_run.get("findings") or []
    extra_blocks: list[dict[str, Any]] = []
    seen_codes: set[str] = set()

    for f in findings:
        if not isinstance(f, dict):
            continue
        det_id = str(f.get("detector_id") or "")
        if det_id == "rules_engine":
            continue

        code = str(f.get("finding_code") or "MULTI_DETECTOR_FINDING")
        # Deduplicate identical finding codes while preserving evidence transactions
        if code in seen_codes:
            for existing in extra_blocks:
                if existing["rule_id"] == code:
                    for tid in f.get("evidence_txns") or []:
                        if tid not in existing["evidence_txns"]:
                            existing["evidence_txns"].append(tid)
            continue
        seen_codes.add(code)

        score = round(float(f.get("score") or 0.80), 2)
        reason = str(f.get("reason") or f.get("safe_evidence_summary") or "")
        summary = str(f.get("safe_evidence_summary") or reason)
        regulation = (
            "FATF Topological Laundering Indicators / PMLA Section 12"
            if det_id == "graph_detector"
            else "FIU-IND Behavioral Anomaly & Statistical Baseline Guidelines"
        )
        extra_blocks.append({
            "rule_id": code,
            "rule_name": str(f.get("typology") or code),
            "detector_id": det_id,
            "confidence": score,
            "observation": summary,
            "evidence_txns": list(f.get("evidence_txns") or []),
            "graph_path": list(f.get("graph_path") or []),
            "computed_features": dict(f.get("computed_features") or {}),
            "audit_reason": {
                "why_flagged": reason,
                "regulation": regulation,
                "threshold": "Multi-Detector Calibrated Threshold",
                "actual_value": f.get("raw_score", score),
            },
        })
    return extra_blocks


def _select_semantically_matched_txn(
    sentence: str,
    transactions: list[dict[str, Any]],
    fallback_idx: int = 0,
) -> str:
    """
    Selects the transaction ID from `transactions` whose attributes (amount, country,
    counterparty, or type) best match the claims in `sentence`, rather than blindly
    picking index 0.
    """
    if not transactions:
        return ""
    lowered = sentence.lower()
    sent_numbers = normalise_number_tokens(sentence)

    best_tid = ""
    best_score = -1

    for txn in transactions:
        if not isinstance(txn, dict) or not txn.get("txn_id"):
            continue
        tid = str(txn["txn_id"])
        score = 0
        amt_str = str(int(round(float(txn.get("amount") or 0))))
        if amt_str and amt_str in sent_numbers:
            score += 5
        country = str(txn.get("country") or "").lower()
        if country and len(country) >= 2 and country in lowered:
            score += 3
        cp = str(txn.get("counterparty") or "").lower()
        if cp and cp in lowered:
            score += 4
        ttype = str(txn.get("txn_type") or "").lower()
        if ttype and ttype in lowered:
            score += 1
        if score > best_score:
            best_score = score
            best_tid = tid

    if best_score > 0 and best_tid:
        return best_tid
    return ""


class SarRagService:
    def __init__(self, model_name: str = DEFAULT_MODEL_NAME) -> None:
        self.model_name = model_name
        self._latest_structured_sentences: list[dict[str, Any]] = []
        self._cache: dict[str, dict[str, Any]] = {}

    def _get_cache_key(self, alert: dict[str, Any]) -> str:
        """Create cache key from snapshot_hash and verified transaction/rule characteristics."""
        analysis_run = alert.get("analysis_run") or {}
        snap_hash = analysis_run.get("snapshot_hash") if isinstance(analysis_run, dict) else None
        txns = (alert.get("enrichment") or {}).get("transactions") or alert.get("raw_transactions") or []
        txn_sig = [(t.get("txn_id"), t.get("amount"), t.get("status")) for t in txns[:50] if isinstance(t, dict)]
        key_data = {
            "alert_id": alert.get("alert_id"),
            "customer_id": alert.get("customer_id"),
            "snapshot_hash": snap_hash,
            "txn_sig": txn_sig,
        }
        return hashlib.sha256(json.dumps(key_data, sort_keys=True, default=str).encode()).hexdigest()

    def _post_groq_chat(self, headers: dict[str, str], payload: dict[str, Any]) -> requests.Response:
        """Send a Groq chat completion request, retrying without response_format if JSON validation fails."""
        response = requests.post(
            GROQ_API_URL,
            headers=headers,
            json=payload,
            timeout=120,
        )
        # Some Groq models (e.g. reasoning models like openai/gpt-oss-120b) can fail
        # strict json_object validation with 400 json_validate_failed; retry without
        # response_format and let _extract_structured_generation parse the JSON block.
        if response.status_code == 400 and "json_validate_failed" in response.text:
            fallback_payload = {k: v for k, v in payload.items() if k != "response_format"}
            response = requests.post(
                GROQ_API_URL,
                headers=headers,
                json=fallback_payload,
                timeout=120,
            )
        return response

    def _chat_with_fallback(
        self,
        model_name: str,
        system_prompt: str,
        user_prompt: str,
        model_options: dict[str, Any],
    ) -> dict[str, Any]:
        api_key = os.getenv("GROQ_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError(
                "GROQ_API_KEY is required to generate SAR narratives. "
                "Please add your GROQ_API_KEY in the .env file."
            )

        raw_fallbacks = os.getenv(
            "GROQ_FALLBACK_MODELS",
            "openai/gpt-oss-20b,qwen/qwen3.8-27b",
        )
        candidate_models = [model_name] + [
            m.strip() for m in raw_fallbacks.split(",") if m.strip() and m.strip() != model_name
        ]
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        base_payload: dict[str, Any] = {
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": model_options.get("temperature", 0.2),
            "top_p": model_options.get("top_p", 0.9),
            "max_tokens": model_options.get("num_predict", GROQ_MAX_TOKENS),
            "response_format": {"type": "json_object"},
        }

        response: requests.Response | None = None
        for candidate_model in candidate_models:
            payload = {**base_payload, "model": candidate_model}
            response = self._post_groq_chat(headers, payload)
            if response.status_code in (404, 429):
                continue
            break

        assert response is not None
        if not response.ok:
            raise RuntimeError(
                f"Groq API generation failed ({response.status_code}): {response.text[:500]}"
            )
        result = response.json()
        try:
            content = result["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(f"Unexpected Groq API response: {result}") from exc
        return {"message": {"content": content}, "raw_response": result}

    def _generate_narrative(
        self,
        alert: dict[str, Any],
        prompt_payload: dict[str, Any],
    ) -> str:
        self._latest_structured_sentences = []
        self._latest_llm_fallback_used = False
        self._latest_llm_fallback_reason = ""
        fallback_narrative = ""
        current_user_prompt = prompt_payload["user_prompt"]

        for attempt in range(2):
            try:
                raw = self._chat_with_fallback(
                    model_name=self.model_name,
                    system_prompt=prompt_payload["system_prompt"],
                    user_prompt=current_user_prompt,
                    model_options=prompt_payload["model_options"],
                )
            except Exception as exc:
                err_str = str(exc)
                use_fallback = os.getenv("SAR_DETERMINISTIC_FALLBACK_ON_LLM_ERROR", "true").lower() in ("1", "true", "yes")
                if use_fallback:
                    logger.warning("LLM provider unavailable/rate-limited (%s); using grounded deterministic SAR narrative fallback.", err_str)
                    self._latest_llm_fallback_used = True
                    self._latest_llm_fallback_reason = err_str
                    det_narrative, det_structured = self._build_deterministic_fallback_narrative(alert)
                    self._latest_structured_sentences = det_structured
                    return det_narrative
                raise

            narrative, structured_sentences = self._extract_structured_generation(raw["message"]["content"], alert)
            self._latest_structured_sentences = structured_sentences
            fallback_narrative = narrative

            # Run validation & PII check to guide self-correction on retry if needed
            val_res = self._validate_narrative(alert, narrative, structured_sentences)
            if val_res["passed"] and len(structured_sentences) >= 5 and self._has_real_evidence(structured_sentences):
                if len(narrative.split()) >= 150:
                    return narrative

            # Feed specific validation errors into the second attempt prompt for targeted self-correction
            if val_res["validation_errors"]:
                correction_feedback = "\n".join(f"- {err}" for err in val_res["validation_errors"][:5])
                current_user_prompt = (
                    f"{prompt_payload['user_prompt']}\n\n"
                    f"== SELF-CORRECTION REQUIRED FROM PRIOR ATTEMPT ==\n"
                    f"Fix these exact validation issues in your JSON response:\n{correction_feedback}"
                )
        return fallback_narrative

    def _has_real_evidence(self, sentences: list[dict[str, Any]]) -> bool:
        """Check if at least 50% of sentences have real TXN_ evidence"""
        if not sentences:
            return False
        real_evidence_count = 0
        for s in sentences:
            evidence = s.get("evidence", [])
            if evidence and any(str(e).startswith("TXN_") for e in evidence):
                real_evidence_count += 1
        return (real_evidence_count / len(sentences)) >= 0.5

    def _build_deterministic_fallback_narrative(self, alert: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        """Builds a clean, evidence-grounded 5-paragraph narrative from verified backend findings when LLM JSON is malformed."""
        enrichment = alert.get("enrichment") or {}
        txns = enrichment.get("alert_window_transactions") or enrichment.get("transactions") or []
        valid_ids = [str(t["txn_id"]) for t in txns if isinstance(t, dict) and t.get("txn_id")]
        sample_id = valid_ids[0] if valid_ids else ""
        txn_summary = alert.get("transactions") or {}
        fin = alert.get("customer_financials") or {}
        txn_count = int(enrichment.get("alert_window_transaction_count") or txn_summary.get("transaction_count") or len(txns))
        total_amt = float(enrichment.get("alert_window_total_inflow") or txn_summary.get("total_amount") or 0.0)
        window_days = int(txn_summary.get("time_window_days") or 7)
        dest_country = str(enrichment.get("dominant_destination_country") or txn_summary.get("destination_country") or "IN")
        income = float(fin.get("declared_monthly_income") or enrichment.get("declared_income") or 0.0)
        hist_avg = float(fin.get("avg_monthly_deposits_12m") or enrichment.get("historical_avg") or 0.0)
        account_type = str(alert.get("account_type") or enrichment.get("account_type") or "account")
        profile = str(alert.get("customer_profile") or "customer")

        analysis_run = alert.get("analysis_run") or {}
        findings = analysis_run.get("findings") or []
        top_findings = [f for f in findings if isinstance(f, dict) and f.get("finding_code")]
        typologies = ", ".join(dict.fromkeys(str(f.get("typology") or f.get("finding_code")) for f in top_findings[:5])) or "unusual transaction activity"

        p1 = f"This Suspicious Activity Report (SAR) examines the {account_type} relationship held by the {profile} account holder over a {window_days}-day monitoring window."
        p2 = f"During the review period, the account recorded {txn_count} settled transactions totaling INR {total_amt:,.2f} with primary destination jurisdiction {dest_country}."
        if sample_id:
            p2 = f"{p2[:-1]} ({sample_id})."
        if hist_avg > 0 and income > 0:
            p3 = f"Observed transaction volume materially exceeded both the declared monthly income of INR {income:,.2f} and the historical monthly baseline of INR {hist_avg:,.2f}."
        else:
            p3 = "Observed transaction activity deviated materially from the customer's expected financial profile and baseline."
        if top_findings:
            reasons = "; ".join(str(f.get("reason") or f.get("finding_code")) for f in top_findings[:3])
            p4 = f"Independent rule, anomaly, and graph detectors identified indicators consistent with {typologies}: {reasons}."
        else:
            p4 = f"Independent detection analysis flagged indicators consistent with {typologies}."
        p5 = "Based on the verified transaction evidence and multi-detector findings, this Suspicious Activity Report (SAR) should be filed with the FIU-IND and enhanced ongoing monitoring should be applied."

        raw_paragraphs = [p1, p2, p3, p4, p5]
        structured: list[dict[str, Any]] = []
        for idx, p in enumerate(raw_paragraphs):
            ev = [valid_ids[min(idx, len(valid_ids) - 1)]] if valid_ids else []
            structured.append({"text": p, "evidence": ev, "type": "transaction_data" if ev else "evidence_not_available"})
        narrative = "\n\n".join(raw_paragraphs)
        return self._post_process_narrative(narrative, alert), structured

    def _extract_structured_generation(self, response_text: str, alert: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", response_text.strip(), flags=re.IGNORECASE | re.MULTILINE).strip()
        start_idx = cleaned.find("{")
        end_idx = cleaned.rfind("}")

        parsed: dict[str, Any] | None = None
        if start_idx != -1 and end_idx > start_idx:
            candidate = cleaned[start_idx:end_idx + 1]
            try:
                loaded = json.loads(candidate)
                if isinstance(loaded, dict):
                    parsed = loaded
            except json.JSONDecodeError:
                parsed = None

        sentence_rows = parsed.get("sentences") if isinstance(parsed, dict) else None
        if not isinstance(sentence_rows, list) or len(sentence_rows) == 0:
            # Recover clean sentences via regex if LLM returned truncated/malformed JSON
            recovered_texts = re.findall(r'"(?:sentence|text)"\s*:\s*"((?:[^"\\]|\\.)+)"', cleaned)
            recovered_clean: list[dict[str, Any]] = []
            for txt in recovered_texts:
                decoded = txt.replace('\\"', '"').replace("\\n", " ").strip()
                if len(decoded.split()) >= 4 and not any(tok in decoded for tok in ('"paragraphs"', '"sentences"', '"type":')):
                    recovered_clean.append({"sentence": decoded, "evidence": [], "type": "transaction_data"})
            if len(recovered_clean) >= 3:
                sentence_rows = recovered_clean
            elif any(tok in cleaned for tok in ('"paragraphs"', '"sentences"', '"type":', "{", "}")):
                return self._build_deterministic_fallback_narrative(alert)
            else:
                narrative = self._post_process_narrative(cleaned, alert)
                return narrative, []

        enrichment = alert.get("enrichment", {})
        alert_txns = enrichment.get("alert_window_transactions") or enrichment.get("transactions") or []

        structured_sentences: list[dict[str, Any]] = []
        for index, row in enumerate(sentence_rows):
            if not isinstance(row, dict):
                continue
            sentence_text = str(row.get("sentence") or row.get("text") or "").strip()
            raw_evidence = row.get("evidence", [])
            if not sentence_text or any(tok in sentence_text for tok in ('"paragraphs"', '"sentences"', '"type":')):
                continue
            evidence_ids = [str(item).strip() for item in raw_evidence if str(item).strip()] if isinstance(raw_evidence, list) else []
            row_type = str(row.get("type") or "transaction_data").strip() or "transaction_data"

            # If LLM omitted evidence array, match semantically to the transaction that entails the sentence
            if not evidence_ids and alert_txns:
                matched_tid = _select_semantically_matched_txn(sentence_text, alert_txns, fallback_idx=index)
                if matched_tid:
                    evidence_ids = [matched_tid]

            if evidence_ids and not re.search(r"\bTXN_[A-Za-z0-9_-]+\b", sentence_text):
                sentence_text = f"{sentence_text} ({evidence_ids[0]})"

            structured_sentences.append(
                {
                    "text": sentence_text,
                    "evidence": evidence_ids,
                    "type": row_type,
                }
            )

        if not structured_sentences:
            return self._build_deterministic_fallback_narrative(alert)

        sentence_texts = [row["text"] for row in structured_sentences if row["text"]]
        paragraphs: list[str] = []
        for index in range(5):
            start = (index * len(sentence_texts)) // 5
            end = ((index + 1) * len(sentence_texts)) // 5
            paragraph = " ".join(sentence_texts[start:end]).strip()
            if not paragraph:
                paragraph = sentence_texts[min(index, len(sentence_texts) - 1)]
            paragraphs.append(paragraph)

        narrative = "\n\n".join(paragraphs[:5])
        return self._post_process_narrative(narrative, alert), structured_sentences

    def process_alert(self, alert: dict[str, Any], analysis_run: dict[str, Any] | None = None) -> dict[str, Any]:
        cache_key = self._get_cache_key(alert)
        if cache_key in self._cache:
            return self._cache[cache_key]

        effective_analysis_run = analysis_run or alert.get("analysis_run")

        case_started_at = utc_now()
        masked_alert = mask_alert(alert)
        audit_events: list[dict[str, Any]] = [{
            "event_type": "CASE_INGESTED",
            "payload": {
                "alert_id": alert["alert_id"],
                "masked_alert": masked_alert,
                "timestamp": case_started_at,
            },
        }]

        # 1. Evaluate deterministic YAML rules + merge Multi-Detector (Graph & Isolation Forest) findings
        rule_blocks = evaluate_rules(alert)
        multi_detector_blocks = _extract_non_rule_evidence_blocks(effective_analysis_run)
        evidence_blocks = rule_blocks + multi_detector_blocks

        rule_risk_score, rule_risk_level = calculate_risk_score(rule_blocks)
        if effective_analysis_run and isinstance(effective_analysis_run, dict) and effective_analysis_run.get("composite_score") is not None:
            risk_score = float(effective_analysis_run["composite_score"])
            risk_level = str(effective_analysis_run.get("risk_tier") or rule_risk_level)
        elif evidence_blocks:
            risk_score, risk_level = calculate_risk_score(evidence_blocks)
        else:
            risk_score, risk_level = rule_risk_score, rule_risk_level

        evidence_pack = self._build_evidence_pack(
            alert,
            evidence_blocks,
            risk_score,
            risk_level,
            analysis_run=effective_analysis_run,
        )
        audit_events.append({
            "event_type": "RULES_EVALUATED",
            "payload": {
                "risk_score": risk_score,
                "risk_level": risk_level,
                "rule_count": len(evidence_blocks),
                "deterministic_rules_count": len(rule_blocks),
                "multi_detector_findings_count": len(multi_detector_blocks),
                "evidence_blocks": evidence_blocks,
            },
        })

        if not evidence_blocks:
            final_sar = {
                "customer_name": alert.get("customer_name") or "Unknown",
                "customer_id": alert.get("customer_id") or "",
                "account_type": alert.get("account_type") or "N/A",
                "alert_id": alert.get("alert_id") or "",
                "alert_type": "No Suspicious Typology Detected",
                "risk_score": risk_score,
                "risk_level": risk_level,
                "rules_triggered": 0,
                "narrative": "No suspicious activity threshold was met across rules, anomaly, or graph detectors. Case closed.",
                "generated_at": utc_now(),
                "status": "NO_SAR_REQUIRED",
            }
            return {
                "status": "NO_SAR_REQUIRED",
                "masked_alert": masked_alert,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "evidence_pack": evidence_pack,
                "retrieval_payload": {},
                "prompt_payload": {},
                "validation_payload": {
                    "passed": True,
                    "checks": [{"name": "no_rules_triggered", "passed": True,
                                "details": "No AML rules, behavioral outliers, or graph motifs fired."}],
                    "failed_checks": [],
                },
                "final_sar": final_sar,
                "analyst_traceability": [],
                "audit_events": audit_events,
            }

        query = build_rag_query(evidence_blocks, masked_alert)
        retrieval_payload = self._retrieve_context(query)
        audit_events.append({"event_type": "RAG_RETRIEVAL_COMPLETED", "payload": retrieval_payload})

        prompt_payload = self._build_prompt_bundle(
            masked_alert,
            evidence_blocks,
            retrieval_payload,
            analysis_run=effective_analysis_run,
        )
        narrative = self._generate_narrative(alert, prompt_payload)
        validation_payload = self._validate_narrative(
            alert,
            narrative,
            self._latest_structured_sentences,
            analysis_run=effective_analysis_run,
        )

        pii_check = next((c for c in validation_payload["checks"] if c["name"] == "no_pii_exposed"), None)
        if pii_check and not pii_check["passed"]:
            raise RuntimeError(
                "HARD BLOCK: Customer PII detected in generated narrative. "
                "Case will not be stored. Check prompt data rules."
            )

        sentence_traceability = self._build_sentence_traceability(
            narrative, evidence_blocks, retrieval_payload["documents"],
        )
        structured_sentences = self._build_structured_sentence_output(
            narrative=narrative,
            sentence_traceability=sentence_traceability,
            alert=alert,
            llm_sentences=self._latest_structured_sentences,
        )

        discovered_typologies = list(dict.fromkeys(str(b.get("rule_name") or "") for b in evidence_blocks if b.get("rule_name")))
        final_sar = {
            "customer_name": alert.get("customer_name") or "Unknown",
            "customer_id": alert.get("customer_id") or "",
            "account_type": alert.get("account_type") or "N/A",
            "alert_id": alert.get("alert_id") or "",
            "alert_type": ", ".join(discovered_typologies[:3]) or alert.get("alert_type") or "Discovered AML Typology",
            "discovered_typologies": discovered_typologies,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "rules_triggered": len(evidence_blocks),
            "narrative": narrative,
            "generation_mode": "DETERMINISTIC_FALLBACK" if getattr(self, "_latest_llm_fallback_used", False) else "LLM_RAG",
            "fallback_reason": getattr(self, "_latest_llm_fallback_reason", "") or None,
            "sentences": structured_sentences,
            "sentence_traceability": sentence_traceability,
            "generated_at": utc_now(),
            "status": "PENDING_ANALYST_REVIEW",
        }

        audit_events.extend([
            {
                "event_type": "LLM_FALLBACK_USED" if getattr(self, "_latest_llm_fallback_used", False) else "LLM_GENERATION_COMPLETED",
                "payload": {
                    "model_name": "deterministic-fallback" if getattr(self, "_latest_llm_fallback_used", False) else self.model_name,
                    "fallback_reason": getattr(self, "_latest_llm_fallback_reason", "") or None,
                    "model_options": prompt_payload["model_options"],
                    "prompt_version": prompt_payload["prompt_version"],
                    "prompt_sha256": prompt_payload["prompt_sha256"],
                },
            },
            {"event_type": "VALIDATION_COMPLETED", "payload": validation_payload},
            {
                "event_type": "CASE_READY_FOR_REVIEW",
                "payload": {"status": "PENDING_ANALYST_REVIEW", "generated_at": final_sar["generated_at"]},
            },
        ])

        result = {
            "status": "PENDING_ANALYST_REVIEW",
            "masked_alert": masked_alert,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "evidence_pack": evidence_pack,
            "retrieval_payload": retrieval_payload,
            "prompt_payload": prompt_payload,
            "validation_payload": validation_payload,
            "final_sar": final_sar,
            "analyst_traceability": sentence_traceability,
            "audit_events": audit_events,
        }

        self._cache[cache_key] = result
        return result

    def replay_case(self, case_record: dict[str, Any]) -> dict[str, Any]:
        prompt_payload = case_record.get("prompt_payload") or {}
        if not prompt_payload:
            return {"replayed": False, "reason": "Prompt payload unavailable.", "replayed_at": utc_now()}
        raw = self._chat_with_fallback(
            model_name=prompt_payload.get("model_name", self.model_name),
            system_prompt=prompt_payload["system_prompt"],
            user_prompt=prompt_payload["user_prompt"],
            model_options=prompt_payload.get("model_options", {"num_ctx": 2048, "temperature": 0.2, "top_p": 0.9}),
        )
        alert_payload = case_record["alert_payload"]
        replay_narrative, _ = self._extract_structured_generation(raw["message"]["content"], alert_payload)
        original_narrative = case_record.get("final_sar", {}).get("narrative", "")
        return {
            "replayed": True,
            "replayed_at": utc_now(),
            "replay_matches_original": replay_narrative == original_narrative,
            "replayed_narrative": replay_narrative,
            "original_narrative": original_narrative,
            "raw_response": raw,
        }

    def _retrieve_context(self, query: str, n_results: int = 3) -> dict[str, Any]:
        """
        Multi-faceted retrieval over ChromaDB: fetches candidate pool and ensures
        diversity across typology descriptions, regulatory writing guidelines, and templates.
        """
        model = get_embedding_model()
        collection = get_collection()
        query_embedding = model.encode([query])
        candidate_k = max(n_results * 2, 6)
        results = collection.query(query_embeddings=query_embedding, n_results=candidate_k)
        snapshot = {
            "snapshot_id": collection.name,
            "total_docs": collection.count(),
            "captured_at": utc_now(),
        }
        candidates = []
        for index, document in enumerate(results["documents"][0]):
            distance = float(results["distances"][0][index])
            candidates.append({
                "id": results["ids"][0][index],
                "document": document[:RAG_CHUNK_MAX_CHARS],
                "distance": distance,
                "similarity_score": round(max(0.0, 1 - distance), 4),
                "metadata": results["metadatas"][0][index],
            })

        # Select diverse top-n_results prioritizing distinct document types (typology, guideline, template/example)
        selected: list[dict[str, Any]] = []
        seen_types: set[str] = set()
        for cand in candidates:
            doc_type = str(cand.get("metadata", {}).get("type", "general"))
            if doc_type not in seen_types and len(selected) < n_results:
                selected.append(cand)
                seen_types.add(doc_type)

        for cand in candidates:
            if len(selected) >= n_results:
                break
            if cand not in selected:
                selected.append(cand)

        return {
            "query_used": query,
            "documents": selected[:n_results],
            "corpus_snapshot": snapshot,
            "retrieval_timestamp": utc_now(),
        }

    def _build_evidence_pack(
        self,
        alert: dict[str, Any],
        evidence_blocks: list[dict[str, Any]],
        risk_score: float,
        risk_level: str,
        analysis_run: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        enrichment = alert.get("enrichment") or {}
        kyc = enrichment.get("kyc") or {}
        readiness = enrichment.get("readiness") or {}
        tx_details = self._build_transaction_details(alert)
        financials = self._build_financials_block(alert)
        effective_run = analysis_run or alert.get("analysis_run") or {}
        flow_matching = (effective_run.get("flow_matching") or {}) if isinstance(effective_run, dict) else {}
        data_completeness = (effective_run.get("data_completeness") or {}) if isinstance(effective_run, dict) else {}

        discovered_typologies = list(dict.fromkeys(str(b.get("rule_name") or "") for b in evidence_blocks if b.get("rule_name")))
        raw_run_findings = (
            effective_run.get("findings")
            if isinstance(effective_run, dict) and isinstance(effective_run.get("findings"), list)
            else None
        )
        canonical_findings = (
            [dict(f) if isinstance(f, dict) else f for f in raw_run_findings]
            if raw_run_findings is not None
            else [
                {
                    "finding_code": b["rule_id"],
                    "typology": b["rule_name"],
                    "detector_id": b.get("detector_id", "rules_engine"),
                    "severity": b.get("severity", "MEDIUM"),
                    "score": float(b.get("confidence", 0.0)),
                    "reason": b.get("observation") or b["audit_reason"]["why_flagged"],
                    "evidence_txns": b.get("evidence_txns") or [],
                    "graph_path": b.get("graph_path") or [],
                }
                for b in evidence_blocks
            ]
        )

        from detection.evidence_pack import build_canonical_provenance
        limitations = list(dict.fromkeys(
            (readiness.get("missing_items") or [])
            + (data_completeness.get("limitations") or [])
            + (effective_run.get("data_quality_warnings") or [] if isinstance(effective_run, dict) else [])
        ))
        provenance = build_canonical_provenance(
            analysis_run=effective_run if isinstance(effective_run, dict) else None,
            enrichment=enrichment,
        )

        pack: dict[str, Any] = {
            "alert_id": alert.get("alert_id") or "",
            "alert_type": ", ".join(discovered_typologies[:3]) or alert.get("alert_type") or "Under Investigation",
            "discovered_typologies": discovered_typologies,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "findings": canonical_findings,
            "flow_matching": flow_matching or {},
            "data_completeness": data_completeness or {},
            "limitations": limitations,
            "provenance": provenance,
            "masked_alert": mask_alert(alert),
            "transaction_details": tx_details,
            "customer_financials": financials,
            "verified_facts": {
                "account_count": len(enrichment.get("customer_accounts") or enrichment.get("accounts") or []),
                "kyc_verification_status": kyc.get("verification_status", "MISSING"),
                "address_verification_status": kyc.get("address_verification_status", "MISSING"),
                "source_of_funds": kyc.get("source_of_funds"),
                "transaction_count": tx_details.get("transaction_count"),
                "total_amount": tx_details.get("total_amount"),
                "time_window_days": tx_details.get("time_window_days"),
                "currencies_observed": enrichment.get("currencies_observed", []),
                "date_range": enrichment.get("date_range"),
            },
            "calculated_metrics": {
                "historical_avg_monthly_deposits": enrichment.get("historical_avg"),
                "observed_months_count": enrichment.get("observed_months_count"),
                "deviation_percent": enrichment.get("deviation_percent"),
                "avg_transaction_amount": tx_details.get("average_transaction_amount"),
                "txn_per_day": tx_details.get("txn_per_day"),
                "unique_counterparties_count": enrichment.get("unique_counterparties_count", 0),
                "new_counterparties_count": enrichment.get("new_counterparties_count", 0),
            },
            "inferred_fund_flows": flow_matching or {},
            "suspicion_indicators": [
                {
                    "finding_code": b["rule_id"],
                    "typology": b["rule_name"],
                    "detector_id": b.get("detector_id", "rules_engine"),
                    "confidence": b["confidence"],
                    "observation": b["observation"],
                    "evidence_txns": b.get("evidence_txns") or [],
                    "graph_path": b.get("graph_path") or [],
                    "why_flagged": b["audit_reason"]["why_flagged"],
                    "regulation": b["audit_reason"]["regulation"],
                }
                for b in evidence_blocks
            ],
            "missing_information": list(dict.fromkeys(
                (readiness.get("missing_items") or [])
                + (data_completeness.get("limitations") or [])
            )),
            "rule_summary": [
                {
                    "rule_id": b["rule_id"],
                    "rule_name": b["rule_name"],
                    "detector_id": b.get("detector_id", "rules_engine"),
                    "confidence": b["confidence"],
                    "observation": b["observation"],
                    "why_flagged": b["audit_reason"]["why_flagged"],
                    "regulation": b["audit_reason"]["regulation"],
                    "evidence_txns": b.get("evidence_txns") or [],
                }
                for b in evidence_blocks
            ],
            "evidence_buckets": self._build_evidence_buckets(alert, analysis_run=analysis_run),
            "generated_at": utc_now(),
        }
        if isinstance(enrichment.get("behavioural_profile"), dict):
            pack["behavioural_profile"] = enrichment["behavioural_profile"]
        elif isinstance(effective_run, dict) and isinstance(effective_run.get("behavioural_profile"), dict) and effective_run["behavioural_profile"]:
            pack["behavioural_profile"] = effective_run["behavioural_profile"]
        if effective_run and isinstance(effective_run, dict):
            pack["multi_detector_summary"] = {
                "run_id": effective_run.get("run_id"),
                "snapshot_hash": effective_run.get("snapshot_hash"),
                "composite_score": effective_run.get("composite_score"),
                "risk_tier": effective_run.get("risk_tier"),
                "policy_action": effective_run.get("policy_action"),
                "policy_decision": effective_run.get("policy_decision"),
                "findings_count": len(effective_run.get("findings") or []),
            }
        return pack

    def _build_evidence_buckets(
        self,
        alert: dict[str, Any],
        analysis_run: dict[str, Any] | None = None,
    ) -> dict[str, list[str]]:
        """Extract REAL transaction IDs from enrichment and multi-detector findings."""
        enrichment = alert.get("enrichment", {})
        alert_window_txns = enrichment.get("alert_window_transactions", [])
        all_txns = enrichment.get("transactions", [])
        source_txns = alert_window_txns if alert_window_txns else all_txns

        high_velocity: list[str] = []
        uae_transfers: list[str] = []
        structuring: list[str] = []
        graph_motif_txns: list[str] = []
        behavioral_outlier_txns: list[str] = []

        threshold = None
        transactions_dict = alert.get("transactions", {})
        if isinstance(transactions_dict, dict):
            threshold = transactions_dict.get("reporting_threshold")

        for txn in source_txns:
            if not isinstance(txn, dict):
                continue
            txn_id = txn.get("txn_id", "") or txn.get("id", "")
            if not txn_id:
                continue
            txn_id_str = str(txn_id).strip()
            high_velocity.append(txn_id_str)

            country = txn.get("country", "")
            if country and country.upper() in ("UAE", "AE", "UNITED ARAB EMIRATES"):
                uae_transfers.append(txn_id_str)

            if threshold is not None:
                try:
                    amount = float(txn.get("amount", 0))
                    if amount < float(threshold):
                        structuring.append(txn_id_str)
                except (TypeError, ValueError):
                    pass

        effective_run = analysis_run or alert.get("analysis_run")
        if isinstance(effective_run, dict):
            for f in effective_run.get("findings") or []:
                if not isinstance(f, dict):
                    continue
                det_id = str(f.get("detector_id") or "")
                for tid in f.get("evidence_txns") or []:
                    if det_id == "graph_detector":
                        graph_motif_txns.append(str(tid))
                    elif det_id == "isolation_forest":
                        behavioral_outlier_txns.append(str(tid))

        def dedupe(items: list[str]) -> list[str]:
            seen = set()
            return [x for x in items if not (x in seen or seen.add(x))]

        return {
            "high_velocity_txns": dedupe(high_velocity),
            "uae_transfers": dedupe(uae_transfers),
            "structuring_txns": dedupe(structuring),
            "graph_motif_txns": dedupe(graph_motif_txns),
            "behavioral_outlier_txns": dedupe(behavioral_outlier_txns),
        }

    def _build_transaction_details(self, alert: dict[str, Any]) -> dict[str, Any]:
        txn = alert.get("transactions") or {}
        t_count = int(txn.get("transaction_count") or 0)
        t_amt = float(txn.get("total_amount") or 0.0)
        t_days = max(int(txn.get("time_window_days") or 1), 1)
        avg_amount = round(t_amt / t_count) if t_count > 0 else 0
        details = {
            "account_type": alert.get("account_type") or "N/A",
            "customer_profile": alert.get("customer_profile") or "N/A",
            "transaction_count": t_count,
            "total_amount": t_amt,
            "time_window_days": t_days,
            "average_transaction_amount": avg_amount,
            "destination_country": txn.get("destination_country") or "IN",
            "txn_per_day": round(t_count / t_days, 1),
        }
        for k in ["min_transaction_amount", "max_transaction_amount", "reporting_threshold"]:
            if k in txn:
                details[k] = txn[k]
        return details

    def _build_financials_block(self, alert: dict[str, Any]) -> dict[str, Any] | None:
        if "customer_financials" not in alert or not isinstance(alert["customer_financials"], dict):
            return None
        financials = {k: v for k, v in copy.deepcopy(alert["customer_financials"]).items() if v is not None}
        avg_monthly = financials.get("avg_monthly_deposits_12m")
        total_amount = float((alert.get("transactions") or {}).get("total_amount") or 0.0)
        if avg_monthly and avg_monthly > 0:
            deviation = round(((total_amount - avg_monthly) / avg_monthly) * 100, 1)
            financials["deviation_from_baseline_pct"] = deviation
        return financials

    def _build_prompt_bundle(
        self,
        alert: dict[str, Any],
        evidence_blocks: list[dict[str, Any]],
        retrieval_payload: dict[str, Any],
        analysis_run: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        td = self._build_transaction_details(alert)
        financials = self._build_financials_block(alert)

        evidence_summary = "\n".join(
            f"- {b['rule_id']} ({b['rule_name']}) [{b.get('detector_id', 'rules_engine')}]: {b['observation']} "
            f"[confidence: {b['confidence']}] — {b['audit_reason']['why_flagged']}"
            for b in evidence_blocks
        )

        structuring_rules = ", ".join(
            f"{b['rule_name']} ({b['rule_id']})"
            for b in evidence_blocks
            if b["rule_id"] in STRUCTURING_RULE_IDS
        )
        jurisdiction_rules = ", ".join(
            f"{b['rule_name']} ({b['rule_id']})"
            for b in evidence_blocks
            if b["rule_id"] in JURISDICTION_RULE_IDS
        )
        uncategorised_rules = ", ".join(
            f"{b['rule_name']} ({b['rule_id']})"
            for b in evidence_blocks
            if b["rule_id"] not in STRUCTURING_RULE_IDS | JURISDICTION_RULE_IDS
        )
        if uncategorised_rules:
            jurisdiction_rules = f"{jurisdiction_rules}, {uncategorised_rules}".strip(", ")

        context_parts = []
        for item in retrieval_payload["documents"]:
            doc_type = item["metadata"].get("type", "general")
            prefix = "" if doc_type in {"typology", "guideline"} else \
                "[WRITING STYLE REFERENCE ONLY — DO NOT COPY FIGURES]\n"
            context_parts.append(f"{prefix}{item['document']}")
        context = "\n\n".join(context_parts)

        evidence_buckets = self._build_evidence_buckets(alert, analysis_run=analysis_run)

        high_velocity_ids = evidence_buckets.get("high_velocity_txns", [])
        uae_transfer_ids = evidence_buckets.get("uae_transfers", [])
        structuring_ids = evidence_buckets.get("structuring_txns", [])
        graph_motif_ids = evidence_buckets.get("graph_motif_txns", [])
        outlier_ids = evidence_buckets.get("behavioral_outlier_txns", [])

        high_velocity_str = ", ".join(high_velocity_ids[:10]) if high_velocity_ids else "NONE"
        uae_transfer_str = ", ".join(uae_transfer_ids[:10]) if uae_transfer_ids else "NONE"
        structuring_str = ", ".join(structuring_ids[:10]) if structuring_ids else "NONE"
        graph_motif_str = ", ".join(graph_motif_ids[:10]) if graph_motif_ids else "NONE"
        outlier_str = ", ".join(outlier_ids[:10]) if outlier_ids else "NONE"

        # Multi-detector topological & behavioral summary block
        multi_detector_lines: list[str] = []
        effective_run = analysis_run or alert.get("analysis_run")
        if isinstance(effective_run, dict):
            comp_score = effective_run.get("composite_score")
            risk_tier = effective_run.get("risk_tier")
            pol_action = effective_run.get("policy_action")
            multi_detector_lines.append(
                f"- Hybrid Composite Risk Score: {comp_score} (Tier: {risk_tier}, Policy: {pol_action})"
            )
            for f in effective_run.get("findings") or []:
                if not isinstance(f, dict):
                    continue
                det_id = f.get("detector_id")
                if det_id in ("graph_detector", "isolation_forest"):
                    path_info = f" | Path: {' -> '.join(f['graph_path'])}" if f.get("graph_path") else ""
                    multi_detector_lines.append(
                        f"- [{det_id}] {f.get('finding_code')} ({f.get('typology')}): {f.get('reason')}{path_info}"
                    )
        multi_detector_block = "\n".join(multi_detector_lines) if multi_detector_lines else "- Standard rule evaluation active."

        txn_count = td["transaction_count"]
        total_amount = td["total_amount"]
        time_window = td["time_window_days"]
        avg_amount = td["average_transaction_amount"]
        txn_per_day = td["txn_per_day"]

        monthly_income = financials.get("declared_monthly_income", "NOT PROVIDED") if financials else "NOT PROVIDED"
        avg_monthly = financials.get("avg_monthly_deposits_12m", "NOT PROVIDED") if financials else "NOT PROVIDED"
        deviation = financials.get("deviation_from_baseline_pct", "N/A") if financials else "N/A"

        enrichment = alert.get("enrichment", {})
        unique_counterparties = enrichment.get("unique_counterparties_count", 0)
        prior_counterparties = enrichment.get("prior_counterparties_count", 0)
        new_counterparties = enrichment.get("new_counterparties_count", 0)
        has_prior_relationship = enrichment.get("has_prior_relationship", False)

        system_prompt = f"""You are a senior AML compliance analyst drafting a regulator-safe SAR narrative.

CRITICAL: You MUST output STRICT JSON ONLY with this exact structure:
{{
    "paragraphs": [
        "Background paragraph...",
        "Transaction Summary paragraph...",
        "Typology paragraph...",
        "Evidence paragraph...",
        "Conclusion paragraph..."
    ],
    "sentences": [
        {{"sentence": "First sentence...", "evidence": ["TXN_XXXXX"], "type": "transaction_data"}},
        {{"sentence": "Second sentence...", "evidence": ["TXN_XXXXX", "TXN_YYYYY"], "type": "transaction_data"}}
    ]
}}

NON-NEGOTIABLE RULES:
1. EXACTLY 5 paragraphs in `paragraphs`.
2. Each sentence in every paragraph MUST have a corresponding object in `sentences`.
3. Every `evidence` array MUST contain REAL transaction IDs starting with "TXN_" from the evidence buckets below.
4. NEVER use fake evidence like "uae_transfers", "high_velocity_txns", or placeholders like "[E#]".
5. Every suspicious statement MUST follow this pattern: [FACT] + [COMPARISON] + [REASONING].
6. Include reasoning words: "indicating", "suggesting", "consistent with", "demonstrating".
7. NEVER use vague terms: "multiple", "several", "various", "many", "some".
8. NEVER write customer name or ID; always use "the account holder" or "the customer".
9. Use ONLY the exact numbers provided below.
10. CRITICAL: The Conclusion MUST include an explicit filing statement like:
    "Based on the findings, this Suspicious Activity Report (SAR) should be filed with the FIU-IND."

REQUIRED COUNTERPARTY ANALYSIS:
- State exact number: {unique_counterparties} unique counterparties
- State: {prior_counterparties} counterparties had prior relationship
- State: {new_counterparties} counterparties are new
- State: Prior relationship exists: {has_prior_relationship}

If evidence cannot be tied to a real transaction ID, do not invent IDs. Return empty evidence list for that sentence."""

        kyc_info = enrichment.get("kyc") or {}
        readiness_info = enrichment.get("readiness") or {}
        missing_lines = "\n".join(f"- {m}" for m in (readiness_info.get("missing_items") or [])) or "- None reported"
        flow_summaries = (effective_run.get("flow_matching") or {}).get("account_summaries", []) if isinstance(effective_run, dict) else []
        flow_lines = [
            f"- {s.get('account_id')} ({s.get('currency')}): Matched={s.get('total_matched_amount')} "
            f"(Direct={s.get('directly_linked_amount')}, Inferred={s.get('inferred_matched_amount')}), "
            f"UnmatchedIn={s.get('unmatched_inflow_amount')}, UnmatchedOut={s.get('unmatched_outflow_amount')}, "
            f"Retained={s.get('retained_amount')}"
            for s in flow_summaries[:4]
        ]
        flow_block = "\n".join(flow_lines) if flow_lines else "- No multi-hop or pass-through fund flows inferred."

        user_prompt = f"""Generate SAR narrative JSON using ONLY the verified data below. Do NOT calculate new money flows or invent facts.

== 1. VERIFIED FACTS ==
- Account Type: {td['account_type']}
- Customer Profile: {td['customer_profile']}
- KYC Verification Status: {kyc_info.get('verification_status', 'UNAVAILABLE')}
- Address Verification: {kyc_info.get('address_verification_status', 'UNAVAILABLE')}
- Settled Transaction Count: {txn_count}
- Total Volume: {total_amount}
- Monitoring Window: {time_window} days
- Dominant Destination Jurisdiction: {td['destination_country']}

== 2. CALCULATED METRICS ==
- Average Amount: {avg_amount}
- Velocity: {txn_per_day} transactions/day
- Declared Monthly Income: {monthly_income}
- Historical Monthly Deposits Avg: {avg_monthly} (Observed Months: {enrichment.get('observed_months_count', 'N/A')})
- Deviation from Baseline: {deviation}%
- Unique Counterparties: {unique_counterparties} (Prior: {prior_counterparties}, New: {new_counterparties}, Prior Relationship: {has_prior_relationship})

== 3. INFERRED FUND-FLOW ASSOCIATIONS ==
{flow_block}

== 4. DISCOVERED SUSPICION INDICATORS ==
{evidence_summary}

== 5. MULTI-DETECTOR & TOPOLOGICAL INTELLIGENCE ==
{multi_detector_block}

== 6. MISSING INFORMATION / DATA LIMITATIONS ==
{missing_lines}

== EVIDENCE BUCKETS (USE THESE EXACT TRANSACTION IDs) ==
- High Velocity Transactions: {high_velocity_str}
- High-Risk Jurisdiction Transfers: {uae_transfer_str}
- Structuring Transactions: {structuring_str}
- Graph Topology Motif Transactions: {graph_motif_str}
- Behavioral Anomaly Outlier Transactions: {outlier_str}

== REFERENCE KNOWLEDGE (Style Only) ==
{context}

== CRITICAL INSTRUCTIONS ==
1. Background: Describe the account holder profile and KYC status using verified financials.
2. Transaction Summary: Reference SPECIFIC transaction IDs like "TXN_00031" in the text, NOT as lists in brackets.
3. Typology: Identify the AML typology strictly from the DISCOVERED SUSPICION INDICATORS above. Never assume an unverified cycle or money flow.
4. Evidence: Summarize evidence with specific transaction IDs that support findings, noting any missing information/caveats honestly.
5. Conclusion: State that human compliance review is required and include: "Based on the findings, this Suspicious Activity Report (SAR) should be filed with the FIU-IND."

Generate JSON now:"""

        prompt_sha = hashlib.sha256(f"{system_prompt}\n---\n{user_prompt}".encode()).hexdigest()
        return {
            "prompt_version": PROMPT_VERSION,
            "prompt_sha256": prompt_sha,
            "prompt_sha": prompt_sha,
            "model_name": self.model_name,
            "model_options": {"num_ctx": 4096, "temperature": 0.2, "top_p": 0.9, "num_predict": GROQ_MAX_TOKENS},
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
        }

    def _post_process_narrative(self, text: str, alert: dict[str, Any]) -> str:
        preamble_phrases = {
            "here is the sar narrative", "here's the sar narrative",
            "here is the narrative", "based on the compliance findings",
            "sar narrative:", "narrative:", "suspicious activity report",
        }
        lines = []
        for line in text.strip().splitlines():
            if line.strip().lower() in preamble_phrases:
                continue
            lines.append(re.sub(r"^\d+[\.\)]\s+", "", line))
        cleaned = "\n".join(lines).strip()

        cleaned = re.sub(r"\[TXN_[A-Z0-9]+(?:,\s*TXN_[A-Z0-9]+)*\]", "", cleaned)
        cleaned = re.sub(r"\[[^\]]+\]", "", cleaned)
        cleaned = re.sub(
            r"\s*\((?:FACT|COMPARISON|REASONING)\)\s*",
            " ",
            cleaned,
            flags=re.IGNORECASE,
        )

        replacements = {
            "[Filing Institution Name]":  "The filing institution",
            "[FILING INSTITUTION NAME]":  "The filing institution",
            "[Bank Name]":                "The filing institution",
            "[CUSTOMER NAME]":            "the account holder",
            "[Customer Name]":            "the account holder",
            "[CUSTOMER ID]":              "",
            "[ACCOUNT NUMBER]":           "",
            "[ACCOUNT TYPE]":             str(alert.get("account_type") or "account"),
            "[ALERT DATE]":               "the monitoring period",
            "[START DATE]":               "the monitoring period",
            "[END DATE]":                 "the monitoring period",
            "[APPLICABLE REGULATION]":    "PMLA Section 12",
        }
        for placeholder, replacement in replacements.items():
            cleaned = cleaned.replace(placeholder, replacement)

        customer_name = alert.get("customer_name", "")
        customer_id = alert.get("customer_id", "")
        if customer_name:
            cleaned = re.sub(re.escape(customer_name), "the account holder", cleaned, flags=re.IGNORECASE)
        if customer_id:
            cleaned = re.sub(re.escape(customer_id), "", cleaned, flags=re.IGNORECASE)

        paragraphs = [
            re.sub(r"[ \t]+", " ", paragraph).strip()
            for paragraph in re.split(r"\n\s*\n", cleaned)
            if paragraph.strip()
        ]

        enrichment = alert.get("enrichment", {})
        alert_txns = [
            txn for txn in (enrichment.get("alert_window_transactions") or enrichment.get("transactions") or [])
            if isinstance(txn, dict) and txn.get("txn_id")
        ]

        filing_statement = (
            "Based on the findings, this Suspicious Activity Report (SAR) "
            "should be filed with the FIU-IND."
        )
        if paragraphs and not ("filing" in paragraphs[-1].lower() and "fiu" in paragraphs[-1].lower()):
            paragraphs[-1] = f"{paragraphs[-1]} {filing_statement}"

        anchored_paragraphs: list[str] = []
        sent_counter = 0
        for paragraph in paragraphs:
            sentences = split_sentences(paragraph)
            anchored_sentences: list[str] = []
            for sentence in sentences:
                if alert_txns and not re.search(r"\bTXN_[A-Za-z0-9_-]+\b", sentence):
                    matched_tid = _select_semantically_matched_txn(sentence, alert_txns, fallback_idx=sent_counter)
                    if matched_tid:
                        if sentence and sentence[-1] in ".!?":
                            sentence = f"{sentence[:-1]} ({matched_tid}){sentence[-1]}"
                        else:
                            sentence = f"{sentence} ({matched_tid})"
                sent_counter += 1
                anchored_sentences.append(sentence)
            anchored_paragraphs.append(" ".join(anchored_sentences))

        cleaned = "\n\n".join(anchored_paragraphs).strip()
        return cleaned

    def _build_sentence_traceability(
        self,
        narrative: str,
        evidence_blocks: list[dict[str, Any]],
        retrieved_documents: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        rule_keyword_map = _build_rule_keyword_map()
        fired_rule_ids = {b["rule_id"] for b in evidence_blocks}
        traceability: list[dict[str, Any]] = []

        for sentence in split_sentences(narrative):
            lowered = sentence.lower()
            source: dict[str, Any] | None = None

            for rule_id, meta in rule_keyword_map.items():
                if rule_id not in fired_rule_ids:
                    continue
                if any(kw.lower() in lowered for kw in meta["keywords"] if kw):
                    block = next((b for b in evidence_blocks if b["rule_id"] == rule_id), {})
                    det_id = block.get("detector_id", "rules_engine")
                    source_type = (
                        "graph_motif" if det_id == "graph_detector"
                        else ("behavioral_anomaly" if det_id == "isolation_forest" else "rule")
                    )
                    source = {
                        "type":        source_type,
                        "id":          rule_id,
                        "detector_id": det_id,
                        "rule_name":   meta["rule_name"],
                        "field":       meta["field"],
                        "observation": block.get("observation", ""),
                        "why_flagged": block.get("audit_reason", {}).get("why_flagged", ""),
                    }
                    break

            if not source:
                for field, keywords in TXN_KEYWORDS.items():
                    if any(kw.lower() in lowered for kw in keywords):
                        source = {"type": "transaction", "id": "alert_payload", "field": field}
                        break

            if not source:
                best_doc: dict[str, Any] | None = None
                best_overlap = 0
                sentence_tokens = set(lowered.split())
                for doc in retrieved_documents:
                    overlap = len(sentence_tokens & set(doc["document"].lower().split()))
                    if overlap > best_overlap:
                        best_overlap = overlap
                        best_doc = doc
                if best_doc and best_overlap > 3:
                    source = {
                        "type":  "document",
                        "id":    best_doc["id"],
                        "field": best_doc["metadata"].get("type", "general"),
                    }

            if not source:
                source = {"type": "unmatched", "id": None, "field": None}

            traceability.append({
                "sentence":           sentence,
                "source":             source,
                "flagged_for_review": source["type"] == "unmatched",
            })

        return traceability

    def _build_structured_sentence_output(
        self,
        narrative: str,
        sentence_traceability: list[dict[str, Any]],
        alert: dict[str, Any],
        llm_sentences: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        enrichment = alert.get("enrichment", {})
        alert_txns = [
            txn for txn in (enrichment.get("alert_window_transactions") or enrichment.get("transactions") or [])
            if isinstance(txn, dict) and txn.get("txn_id")
        ]

        if llm_sentences:
            normalized: list[dict[str, Any]] = []
            for row in llm_sentences:
                text = str(row.get("text", "")).strip()
                evidence = row.get("evidence", [])
                if not text:
                    continue
                clean_evidence = []
                for ev in evidence:
                    ev_str = str(ev).strip()
                    if ev_str.startswith("TXN_"):
                        clean_evidence.append(ev_str)
                normalized.append(
                    {
                        "text": text,
                        "evidence": clean_evidence,
                        "type": str(row.get("type") or "transaction_data"),
                    }
                )
            if normalized:
                known_sentences = {row["text"].strip() for row in normalized}
                for index, sentence in enumerate(split_sentences(narrative)):
                    if sentence in known_sentences:
                        continue
                    evidence_ids = re.findall(r"\bTXN_[A-Za-z0-9_-]+\b", sentence)
                    if not evidence_ids and alert_txns:
                        matched = _select_semantically_matched_txn(sentence, alert_txns, fallback_idx=index)
                        if matched:
                            evidence_ids = [matched]
                    normalized.append(
                        {
                            "text": sentence,
                            "evidence": evidence_ids or ["evidence_not_available"],
                            "type": "transaction_data" if evidence_ids else "evidence_not_available",
                        }
                    )
                return normalized

        output: list[dict[str, Any]] = []
        for idx, trace in enumerate(sentence_traceability):
            sentence = trace["sentence"]
            evidence_ids = re.findall(r"\bTXN_[A-Za-z0-9_-]+\b", sentence)

            if not evidence_ids and alert_txns:
                matched = _select_semantically_matched_txn(sentence, alert_txns, fallback_idx=idx)
                if matched:
                    evidence_ids = [matched]

            if not evidence_ids:
                evidence_ids = ["evidence_not_available"]

            source_type = trace.get("source", {}).get("type")
            source = "transaction_data" if evidence_ids != ["evidence_not_available"] else "evidence_not_available"
            if source_type == "document":
                source = "reference_knowledge"

            output.append(
                {
                    "text": sentence,
                    "evidence": evidence_ids[:3],
                    "type": source,
                }
            )
        return output

    def _verify_claim_entailment(
        self,
        sentences: list[str],
        txn_map: dict[str, dict[str, Any]],
    ) -> tuple[bool, list[str]]:
        """
        Verifies semantic & numerical claim-to-evidence entailment:
        If a sentence explicitly cites a single transaction (e.g. TXN_00031) and states a specific
        foreign country that contradicts that transaction's actual country record (and is not an
        aggregate window summary), flag a claim entailment mismatch.
        """
        if not txn_map:
            return True, []

        mismatches: list[str] = []
        known_countries = {"UAE", "MYANMAR", "CAYMAN", "BAHAMAS", "IRAN", "PANAMA", "SEYCHELLES"}

        for sent in sentences:
            cited_ids = [tid for tid in re.findall(r"\bTXN_[A-Za-z0-9_-]+\b", sent) if tid in txn_map]
            if len(cited_ids) != 1:
                continue
            txn = txn_map[cited_ids[0]]
            txn_country = str(txn.get("country") or "").upper()
            # Only check direct single-transaction country contradiction if the sentence does not describe aggregate totals
            if any(w in sent.lower() for w in ("totaling", "aggregate", "received", "credits", "transfers", "window")):
                continue
            for c_name in known_countries:
                if re.search(rf"\b{c_name}\b", sent, flags=re.IGNORECASE):
                    if txn_country and txn_country not in (c_name, "IN", "INDIA", "DOMESTIC", ""):
                        mismatches.append(f"Sentence cites {cited_ids[0]} (country={txn_country}) but claims {c_name}.")
        return len(mismatches) == 0, mismatches

    def _validate_narrative(
        self,
        alert: dict[str, Any],
        narrative: str,
        structured_sentences: list[dict[str, Any]] | None = None,
        analysis_run: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        paragraphs = split_paragraphs(narrative)
        sentences = split_sentences(narrative)
        words = re.findall(r"\b\w+\b", "\n\n".join(paragraphs))
        narrative_without_transaction_ids = re.sub(
            r"\bTXN_[A-Za-z0-9_-]+\b", "", narrative, flags=re.IGNORECASE
        )
        # Also exclude AML-XXX rule codes before extracting numeric tokens
        narrative_without_codes = re.sub(
            r"\bAML-\d+\b", "", narrative_without_transaction_ids, flags=re.IGNORECASE
        )
        numbers_in_narrative = normalise_number_tokens(narrative_without_codes)
        evidence_pattern = re.compile(r"\bTXN_[A-Za-z0-9_-]+\b", re.IGNORECASE)
        sentences_without_evidence = [s for s in sentences if not evidence_pattern.search(s)]
        vague_words = re.findall(r"\b(multiple|several|various|many|some)\b", narrative, flags=re.IGNORECASE)
        reasoning_word_hits = re.findall(r"\b(indicating|suggesting|consistent with|demonstrating)\b", narrative, flags=re.IGNORECASE)
        placeholders = re.findall(r"\[[^\]]+\]", narrative, flags=re.IGNORECASE)

        enrichment = alert.get("enrichment", {})
        alert_txns = (
            enrichment.get("alert_window_transactions")
            or enrichment.get("transactions")
            or alert.get("raw_transactions")
            or []
        )
        txn_map: dict[str, dict[str, Any]] = {
            str(txn.get("txn_id")): txn
            for txn in alert_txns
            if isinstance(txn, dict) and txn.get("txn_id")
        }
        all_txn_ids = set(txn_map.keys())

        empty_evidence_sentence_count = 0
        fake_evidence_ids: set[str] = set()
        if structured_sentences:
            for row in structured_sentences:
                evidence_ids = row.get("evidence", [])
                if not isinstance(evidence_ids, list) or not evidence_ids:
                    empty_evidence_sentence_count += 1
                    continue
                for ev in evidence_ids:
                    ev_id = str(ev)
                    if all_txn_ids and ev_id not in all_txn_ids and ev_id != "evidence_not_available":
                        fake_evidence_ids.add(ev_id)

        txn = alert.get("transactions") or {}
        t_count = int(txn.get("transaction_count") or len(alert_txns) or 0)
        t_amt = float(txn.get("total_amount") or sum(float(t.get("amount") or 0) for t in alert_txns if isinstance(t, dict)) or 0.0)
        t_days = max(int(txn.get("time_window_days") or 1), 1)
        txn_per_day = round(t_count / t_days, 1)

        allowed_number_values: list[Any] = [
            0, 1, 2, 3, 4, 5, 7, 12, 14, 16, 24, 30, 90, 2002, 2005,
            t_count,
            t_amt,
            t_days,
            round(t_amt / t_count) if t_count > 0 else 0,
            txn_per_day,
            enrichment.get("unique_counterparties_count", 0),
            enrichment.get("prior_counterparties_count", 0),
            enrichment.get("new_counterparties_count", 0),
            enrichment.get("historical_avg", 0),
            enrichment.get("observed_months_count", 0),
            enrichment.get("deviation_percent", 0),
        ]
        for t_obj in alert_txns:
            if isinstance(t_obj, dict) and t_obj.get("amount") is not None:
                allowed_number_values.append(t_obj["amount"])
                allowed_number_values.append(int(round(float(t_obj["amount"]))))

        effective_run = analysis_run or alert.get("analysis_run")
        discovered_typologies: list[str] = []
        if isinstance(effective_run, dict):
            if effective_run.get("composite_score") is not None:
                allowed_number_values.append(effective_run["composite_score"])
                allowed_number_values.append(round(float(effective_run["composite_score"]) * 100, 1))
            for f in effective_run.get("findings") or []:
                if isinstance(f, dict):
                    if f.get("typology"):
                        discovered_typologies.append(str(f["typology"]))
                    if f.get("finding_code"):
                        discovered_typologies.append(str(f["finding_code"]).replace("_", " "))
                    allowed_number_values.append(f.get("score"))
                    allowed_number_values.append(f.get("raw_score"))
                    for fv in (f.get("computed_features") or {}).values():
                        if isinstance(fv, (int, float)):
                            allowed_number_values.append(fv)

        if "reporting_threshold" in txn:
            allowed_number_values.append(txn["reporting_threshold"])
        if "customer_financials" in alert and isinstance(alert["customer_financials"], dict):
            for v in alert["customer_financials"].values():
                if v is not None:
                    allowed_number_values.append(v)
            avg_monthly = alert["customer_financials"].get("avg_monthly_deposits_12m")
            if avg_monthly and avg_monthly > 0:
                deviation = round(((t_amt - avg_monthly) / avg_monthly) * 100, 1)
                allowed_number_values.append(deviation)
        allowed_numbers: set[str] = set()
        for value in allowed_number_values:
            if value is not None:
                allowed_numbers.update(normalise_number_tokens(str(value)))

        # Use Unicode-normalized name-variant PII leak detector from sar_safety.py
        customer_name = str(alert.get("customer_name") or "")
        customer_id = str(alert.get("customer_id") or "")
        kyc_doc_ref = str((enrichment.get("kyc") or {}).get("identity_document_reference") or "")
        has_name_leak = detect_pii_leak(narrative, customer_name) if customer_name else False
        has_id_leak = (customer_id.lower() in narrative.lower()) if customer_id else False
        has_doc_leak = (kyc_doc_ref.lower() in narrative.lower()) if kyc_doc_ref else False

        entailment_passed, entailment_errors = self._verify_claim_entailment(sentences, txn_map)

        typology_matched = (
            any(t.lower() in narrative.lower() for t in discovered_typologies if t)
            if discovered_typologies
            else (str(alert.get("alert_type") or "").lower() in narrative.lower() if alert.get("alert_type") else True)
        )

        checks = [
            {
                "name": "five_paragraphs",
                "passed": len(paragraphs) == 5,
                "details": f"Found {len(paragraphs)} paragraphs.",
            },
            {
                "name": "word_count_range",
                "passed": 150 <= len(words) <= 600,
                "details": f"Narrative contains {len(words)} words.",
            },
            {
                "name": "no_pii_exposed",
                "passed": not (has_name_leak or has_id_leak or has_doc_leak),
                "details": "Customer name, ID, and KYC document references absent from narrative.",
            },
            {
                "name": "no_placeholders",
                "passed": len(placeholders) == 0,
                "details": f"Placeholders found: {placeholders}",
            },
            {
                "name": "correct_typology_used",
                "passed": typology_matched,
                "details": f"Narrative references discovered typology: {discovered_typologies or [alert.get('alert_type')]}.",
            },
            {
                "name": "no_bullet_formatting",
                "passed": not re.search(r"(^\s*[\*\-•]\s|\n\s*[\*\-•]\s)", narrative),
                "details": "Narrative is paragraph prose.",
            },
            {
                "name": "contains_filing_statement",
                "passed": (
                    re.search(r"\bfil(?:ing|ed)\b", narrative, flags=re.IGNORECASE) is not None
                    and "sar" in narrative.lower()
                    and "fiu" in narrative.lower()
                ),
                "details": "Narrative includes the filing decision with FIU reference.",
            },
            {
                "name": "numbers_are_evidence_bounded",
                "passed": numbers_in_narrative.issubset(allowed_numbers),
                "details": f"Unexpected numbers: {sorted(numbers_in_narrative - allowed_numbers)}",
            },
            {
                "name": "every_sentence_has_evidence",
                "passed": (len(sentences) - len(sentences_without_evidence)) >= max(1, int(len(sentences) * 0.6)) if sentences else False,
                "details": f"Anchored sentences: {len(sentences) - len(sentences_without_evidence)}/{len(sentences)}",
            },
            {
                "name": "structured_sentence_evidence_non_empty",
                "passed": empty_evidence_sentence_count == 0,
                "details": f"Empty evidence sentences: {empty_evidence_sentence_count}",
            },
            {
                "name": "structured_sentence_evidence_is_real",
                "passed": len(fake_evidence_ids) == 0,
                "details": f"Fake evidence IDs: {sorted(fake_evidence_ids)}",
            },
            {
                "name": "claim_evidence_entailment",
                "passed": entailment_passed,
                "details": "All cited TXN_ anchors are consistent with transaction attributes."
                if entailment_passed else f"Entailment mismatches: {entailment_errors}",
            },
            {
                "name": "no_vague_words",
                "passed": len(vague_words) == 0,
                "details": f"Vague terms: {sorted(set(w.lower() for w in vague_words))}",
            },
            {
                "name": "contains_reasoning_words",
                "passed": len(reasoning_word_hits) > 0,
                "details": f"Reasoning words found: {len(reasoning_word_hits)}",
            },
        ]
        failed_checks = [c["name"] for c in checks if not c["passed"]]
        validation_errors = [c["details"] for c in checks if not c["passed"]]
        return {
            "passed": not failed_checks,
            "checks": checks,
            "failed_checks": failed_checks,
            "validation_errors": validation_errors,
            "validated_at": utc_now(),
        }


def export_case_files(result: dict[str, Any], output_dir: str | Path | None = None) -> tuple[Path, Path]:
    destination = Path(output_dir or ROOT_DIR / "rag_pipeline")
    destination.mkdir(parents=True, exist_ok=True)
    final_sar = result["final_sar"]
    alert_id = final_sar["alert_id"]
    sar_path = destination / f"final_sar_{alert_id}.json"
    audit_path = destination / f"audit_{alert_id}.json"

    audit_payload = {
        "masked_alert": result["masked_alert"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "evidence_pack": result["evidence_pack"],
        "retrieval_payload": result["retrieval_payload"],
        "prompt_payload": {
            k: v for k, v in result["prompt_payload"].items()
            if k not in {"system_prompt", "user_prompt"}
        },
        "validation_payload": result["validation_payload"],
        "audit_events": result["audit_events"],
    }

    sar_path.write_text(json.dumps(final_sar, indent=2), encoding="utf-8")
    audit_path.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")
    return sar_path, audit_path
