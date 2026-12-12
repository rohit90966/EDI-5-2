from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from io import BytesIO
import logging
import os
import re
import secrets
from typing import Any
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from jose import JWTError, jwt
from pydantic import BaseModel
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    Frame,
    HRFlowable,
    PageBreak,
    PageTemplate,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

load_dotenv()

from audit.ledger import verify_ledger
from detection.service import MultiDetectorService
from graph.graph_builder import build_validated_transaction_graph, parse_timestamp_strict
from rag_pipeline.pipeline_service import SarRagService, build_text_diff, mask_alert
from .database import (
    append_audit_event,
    create_case,
    delete_demo_data,
    get_alert_record,
    get_analysis_run,
    get_audit_events,
    get_audit_ledger_events,
    get_case,
    get_connection,
    get_customer_accounts,
    get_customer_kyc_records,
    get_customer_record,
    get_customer_transactions,
    get_latest_analysis_run,
    init_db,
    list_alerts,
    list_analysis_runs,
    list_cases,
    list_customers,
    save_analysis_run,
    update_case,
)
from .demo_scenarios import (
    SCENARIO_MAP,
    evaluate_all_demo_scenarios,
    list_demo_scenarios,
    provision_demo_scenario,
)
from .enrichment import CustomerNotFoundError, build_customer_readiness, build_investigation_context, enrich_case
from .scenario_studio import (
    create_custom_scenario,
    create_studio_account,
    create_studio_customer,
    create_studio_ownership,
    create_studio_transaction,
    create_studio_transactions_bulk,
    delete_studio_transaction,
    get_studio_scenario_templates,
    import_studio_transactions_csv,
    list_custom_scenarios,
    query_studio_transactions,
    resolve_time_window,
    simulate_custom_studio_scenario,
    update_studio_transaction,
)
from .schemas import (
    AlertPayload,
    DemoResetRequest,
    DemoScenarioRunRequest,
    InvestigationCreateRequest,
    ReplayResponse,
    ReviewRequest,
    StudioAccountCreateRequest,
    StudioBulkTransactionRequest,
    StudioCsvImportRequest,
    StudioCustomerCreateRequest,
    StudioInvestigationRunRequest,
    StudioOwnershipCreateRequest,
    StudioScenarioCreateRequest,
    StudioSimulateRequest,
    StudioTransactionCreateRequest,
    StudioTransactionUpdateRequest,
)

logger = logging.getLogger("aml.api")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="AML Intelligence & SAR Investigation Platform", version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5500",
        "http://127.0.0.1:5500",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

service = SarRagService()
multi_detector = MultiDetectorService()

# ════════════════════════════════════════════════════════
# SECURITY, PASSWORD HASHING & RBAC
# ════════════════════════════════════════════════════════

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY") or secrets.token_hex(32)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "720"))


def validate_runtime_security_config() -> None:
    """
    Fail-closed guard for non-development / production deployments:
    rejects ephemeral JWT fallback, default HMAC secrets, and default 'password123' credentials.
    """
    app_env = os.getenv("ENV", os.getenv("APP_ENV", "development")).strip().lower()
    if app_env not in ("production", "prod", "staging"):
        return
    jwt_sec = os.getenv("JWT_SECRET_KEY", "").strip()
    if not jwt_sec or len(jwt_sec) < 32:
        raise RuntimeError("Production security check failed: JWT_SECRET_KEY must be set (>= 32 chars).")
    hmac_sec = os.getenv("LEDGER_HMAC_SECRET", "").strip()
    if not hmac_sec or hmac_sec == "sar-audit-ledger-notary-key-2026" or len(hmac_sec) < 16:
        raise RuntimeError("Production security check failed: LEDGER_HMAC_SECRET must be set (>= 16 chars, non-default).")
    for env_key in ("ANALYST_DEFAULT_PASSWORD", "MANAGER_DEFAULT_PASSWORD", "ADMIN_DEFAULT_PASSWORD"):
        val = os.getenv(env_key, "").strip()
        if not val or val == "password123":
            raise RuntimeError(f"Production security check failed: {env_key} cannot be unset or 'password123'.")


validate_runtime_security_config()


def _hash_password(password: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return dk.hex()


def _verify_password(password: str, salt: str, expected_hash: str) -> bool:
    candidate = _hash_password(password, salt)
    return hmac.compare_digest(candidate, expected_hash)


_USERS_DB: dict[str, dict[str, str]] = {
    "analyst": {
        "salt": "aml-salt-analyst-2026",
        "password_hash": _hash_password(os.getenv("ANALYST_DEFAULT_PASSWORD", "password123"), "aml-salt-analyst-2026"),
        "role": "analyst",
    },
    "manager": {
        "salt": "aml-salt-manager-2026",
        "password_hash": _hash_password(os.getenv("MANAGER_DEFAULT_PASSWORD", "password123"), "aml-salt-manager-2026"),
        "role": "manager",
    },
    "admin": {
        "salt": "aml-salt-admin-2026",
        "password_hash": _hash_password(os.getenv("ADMIN_DEFAULT_PASSWORD", "password123"), "aml-salt-admin-2026"),
        "role": "admin",
    },
}


# ════════════════════════════════════════════════════════
# UTILITIES
# ════════════════════════════════════════════════════════

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def serialise(payload: Any) -> Any:
    return jsonable_encoder(payload)


def _safe_append_audit(case_id: str, event_type: str, payload: dict[str, Any], actor_id: str = "system") -> None:
    import inspect
    sig = inspect.signature(append_audit_event)
    if "actor_id" in sig.parameters:
        append_audit_event(case_id, event_type, payload, actor_id=actor_id)
    else:
        append_audit_event(case_id, event_type, payload)


def build_case_response(case_record: dict[str, Any]) -> dict[str, Any]:
    response = serialise(case_record)
    case_id = str(case_record["case_id"])
    response["audit_events"] = serialise(get_audit_events(case_id))
    try:
        latest_run = get_latest_analysis_run(case_id)
        if latest_run:
            response["latest_analysis_run"] = serialise(latest_run)
    except Exception as exc:
        logger.warning("Could not load latest analysis run for case %s: %s", case_id, exc)
    return response


class LoginRequest(BaseModel):
    username: str
    password: str


def get_current_user(authorization: str = Header(default="")) -> dict[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")

    token = authorization.replace("Bearer ", "", 1)
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except JWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc

    username = payload.get("username")
    role = payload.get("role")
    if not username or not role or username not in _USERS_DB:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    return {"username": str(username), "role": str(role)}


def require_roles(*allowed_roles: str):
    def _guard(current_user: dict[str, str] = Depends(get_current_user)) -> dict[str, str]:
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{current_user['role']}' is not authorized for this operation. Required: {allowed_roles}",
            )
        return current_user

    return _guard


# ════════════════════════════════════════════════════════
# PDF NARRATIVE HELPERS
# ════════════════════════════════════════════════════════

def _clean_evidence_tags(text: str) -> str:
    cleaned = re.sub(r"\[E#?\d+\]", "", text)
    cleaned = re.sub(r"\(E#?\d+\)", "", cleaned)
    cleaned = re.sub(r"\[TXN:[A-Za-z0-9_\-]+\]", "", cleaned)
    cleaned = re.sub(r"\(TXN:[A-Za-z0-9_\-]+\)", "", cleaned)
    cleaned = re.sub(r"  +", " ", cleaned)
    return cleaned.strip()


def _format_iso_dates(text: str) -> str:
    def _fmt(match: re.Match) -> str:
        try:
            dt = datetime.fromisoformat(match.group(0))
            return dt.strftime("%d %b %Y")
        except Exception:
            return match.group(0)

    return re.sub(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+\-]\d{2}:\d{2}|Z)?",
        _fmt,
        text,
    )


def _sanitise_narrative_text(text: str, alert_payload: dict[str, Any]) -> str:
    result = _clean_evidence_tags(text)
    result = _format_iso_dates(result)

    customer_name = str(alert_payload.get("customer_name") or "").strip()
    customer_id = str(alert_payload.get("customer_id") or "").strip()

    if customer_name and customer_name not in ("N/A", ""):
        result = re.sub(re.escape(customer_name), "the account holder", result, flags=re.IGNORECASE)
    if customer_id and customer_id not in ("N/A", ""):
        result = re.sub(re.escape(customer_id), "", result, flags=re.IGNORECASE)

    return result.strip()


def enrich_narrative_with_pii(narrative: str, alert_payload: dict[str, Any]) -> str:
    account_type = str(alert_payload.get("account_type") or "N/A")
    customer_profile = str(alert_payload.get("customer_profile") or "N/A")

    replacements = [
        (r"\ba\s+savings\s+account\b", f"a {account_type} account"),
        (r"\ba\s+student\b", f"a {customer_profile}"),
    ]

    enriched = narrative or ""
    for pattern, replacement in replacements:
        enriched = re.sub(pattern, replacement, enriched, flags=re.IGNORECASE)

    customer_name = str(alert_payload.get("customer_name") or "").strip()
    customer_id = str(alert_payload.get("customer_id") or "").strip()

    if customer_name and customer_name not in ("N/A", ""):
        enriched = re.sub(re.escape(customer_name), "the account holder", enriched, flags=re.IGNORECASE)
    if customer_id and customer_id not in ("N/A", ""):
        enriched = re.sub(re.escape(customer_id), "", enriched, flags=re.IGNORECASE)

    return enriched


class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        page_count = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_number(page_count)
            super().showPage()
        super().save()

    def _draw_page_number(self, page_count: int) -> None:
        self.saveState()
        self.setFillColor(colors.HexColor("#6C757D"))
        self.setFont("Helvetica", 8)
        self.drawRightString(A4[0] - (2 * cm), 1.1 * cm, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


def _safe_value(value: Any) -> str:
    if value is None:
        return "N/A"
    text = str(value).strip()
    return text if text else "N/A"


def _section_bar(title: str) -> Table:
    bar = Table([[title]], colWidths=[A4[0] - (4 * cm)])
    bar.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#003366")),
            ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ])
    )
    return bar


def _risk_color(risk_level: str) -> colors.Color:
    level = (risk_level or "N/A").upper()
    if level in ("HIGH", "CRITICAL"):
        return colors.HexColor("#DC3545")
    if level == "MEDIUM":
        return colors.HexColor("#FD7E14")
    if level == "LOW":
        return colors.HexColor("#28A745")
    return colors.black


def _make_footer(decision: str):
    dec_upper = (decision or "PENDING").upper()
    if dec_upper == "APPROVE":
        review_label = "Reviewed and APPROVED by qualified compliance analyst"
    elif dec_upper in ("REJECT", "REJECTED"):
        review_label = "Reviewed and REJECTED by qualified compliance analyst"
    else:
        review_label = "Pending analyst review"

    def _draw_footer(canvas_obj: canvas.Canvas, _doc: Any) -> None:
        canvas_obj.saveState()
        footer_gray = colors.HexColor("#6C757D")
        y_line = 1.7 * cm
        canvas_obj.setStrokeColor(footer_gray)
        canvas_obj.setLineWidth(0.5)
        canvas_obj.line(2 * cm, y_line, A4[0] - (2 * cm), y_line)
        canvas_obj.setFillColor(footer_gray)
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.drawString(2 * cm, 1.15 * cm, "CONFIDENTIAL - NOT FOR DISTRIBUTION")
        canvas_obj.drawCentredString(A4[0] / 2, 1.15 * cm, f"AML Intelligence Platform | {review_label}")
        canvas_obj.restoreState()

    return _draw_footer


def _extract_narrative_sections(
    final_sar: dict[str, Any],
    alert_payload: dict[str, Any],
) -> list[tuple[str, str]]:
    narrative = final_sar.get("narrative", "")
    default_titles = ["Background", "Transaction Summary", "Typology", "Evidence", "Conclusion"]

    def _process(raw_text: str) -> str:
        formatted = _format_iso_dates(_clean_evidence_tags(_safe_value(raw_text)))
        return enrich_narrative_with_pii(formatted, alert_payload)

    if isinstance(narrative, dict):
        return [(_safe_value(key), _process(value)) for key, value in narrative.items()]

    paragraphs = [p.strip() for p in str(narrative).split("\n\n") if p.strip()]
    while len(paragraphs) < 5:
        paragraphs.append("N/A")

    return [(title, _process(paragraphs[idx])) for idx, title in enumerate(default_titles)]


def _build_pdf(case_record: dict[str, Any]) -> bytes:
    final_sar = case_record.get("final_sar") or {}
    alert_payload = case_record.get("alert_payload") or {}
    evidence_pack = case_record.get("evidence_pack") or {}
    analyst_review = case_record.get("analyst_review") or {}
    prompt_payload = case_record.get("prompt_payload") or {}
    retrieval_payload = case_record.get("retrieval_payload") or {}
    enrichment = alert_payload.get("enrichment") or {}
    prof = enrichment.get("customer_profile") or {}

    customer_name = _safe_value(alert_payload.get("customer_name") or prof.get("full_name") or prof.get("name"))
    customer_id = _safe_value(alert_payload.get("customer_id") or case_record.get("customer_id"))
    account_type = _safe_value(alert_payload.get("account_type"))
    alert_id = _safe_value(alert_payload.get("alert_id") or case_record.get("alert_id"))
    discovered_typs = final_sar.get("discovered_typologies") or evidence_pack.get("discovered_typologies") or []
    alert_type = _safe_value(", ".join(discovered_typs[:3]) if discovered_typs else (final_sar.get("alert_type") or alert_payload.get("alert_type")))
    customer_profile = _safe_value(alert_payload.get("customer_profile") or prof.get("occupation"))

    transactions = alert_payload.get("transactions") or {}
    total_amount = _safe_value(transactions.get("total_amount"))
    transaction_count = _safe_value(transactions.get("transaction_count"))
    time_window_days = _safe_value(transactions.get("time_window_days"))
    destination_country = _safe_value(transactions.get("destination_country"))

    risk_level = _safe_value(case_record.get("risk_level") or final_sar.get("risk_level"))
    risk_score = case_record.get("risk_score")
    try:
        risk_score_pct = f"{round(float(risk_score) * 100)}%"
    except Exception:
        risk_score_pct = "N/A"

    decision = _safe_value(analyst_review.get("decision") or "PENDING")
    generated_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    styles = getSampleStyleSheet()
    body_style = ParagraphStyle("BodyHelvetica", parent=styles["BodyText"], fontName="Helvetica", fontSize=10, leading=14)
    normal_9 = ParagraphStyle("Normal9", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=12)
    bold_9 = ParagraphStyle("Bold9", parent=normal_9, fontName="Helvetica-Bold")
    italic_8_gray = ParagraphStyle("Italic8Gray", parent=styles["Italic"], fontName="Helvetica-Oblique", fontSize=8, textColor=colors.HexColor("#6C757D"))

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm)
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="content")
    doc.addPageTemplates([PageTemplate(id="with-footer", frames=[frame], onPage=_make_footer(decision))])

    flow: list[Any] = []
    header = Table(
        [[
            Paragraph("SUSPICIOUS ACTIVITY REPORT", ParagraphStyle("HeaderTitle", fontName="Helvetica-Bold", fontSize=16, textColor=colors.white)),
            Paragraph("CONFIDENTIAL", ParagraphStyle("HeaderConf", fontName="Helvetica-Bold", fontSize=11, textColor=colors.HexColor("#DC3545"), alignment=2)),
        ]],
        colWidths=[doc.width * 0.75, doc.width * 0.25],
    )
    header.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#003366")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    flow.append(header)
    flow.append(Spacer(1, 8))

    risk_color_text = "#28A745"
    if risk_level.upper() in ("HIGH", "CRITICAL"):
        risk_color_text = "#DC3545"
    elif risk_level.upper() == "MEDIUM":
        risk_color_text = "#FD7E14"

    meta_left = Paragraph(f"<b>Case ID:</b> {_safe_value(case_record.get('case_id'))}<br/><b>Alert ID:</b> {alert_id}", normal_9)
    meta_right = Paragraph(f"<b>Generated:</b> {generated_date}<br/><b>Risk Level:</b> <font color='{risk_color_text}'>{risk_level}</font>", normal_9)
    meta_table = Table([[meta_left, meta_right]], colWidths=[doc.width * 0.5, doc.width * 0.5])
    meta_table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))
    flow.append(meta_table)
    flow.append(Spacer(1, 6))
    flow.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#003366")))
    flow.append(Spacer(1, 12))

    flow.append(_section_bar("Identity Verification Notice"))
    pii_body = Paragraph(
        "<b>Identity Verification Notice</b><br/>"
        "PII fields were excluded from AI processing to prevent model exposure. "
        "Personal details have been reinserted at export time from the verified database record only.",
        normal_9,
    )
    pii_data = [
        [Paragraph("Customer Name", bold_9), Paragraph("Customer ID", bold_9), Paragraph("Account Type", bold_9)],
        [Paragraph(customer_name, normal_9), Paragraph(customer_id, normal_9), Paragraph(account_type, normal_9)],
    ]
    pii_inner = Table(pii_data, colWidths=[doc.width / 3, doc.width / 3, doc.width / 3])
    pii_inner.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, 0), 0.5, colors.HexColor("#D4AF37")),
        ("LINEAFTER", (0, 0), (0, -1), 0.5, colors.HexColor("#D4AF37")),
        ("LINEAFTER", (1, 0), (1, -1), 0.5, colors.HexColor("#D4AF37")),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    pii_outer = Table([[[pii_body, Spacer(1, 6), pii_inner]]], colWidths=[doc.width])
    pii_outer.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FFFBE6")),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E6C800")),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    flow.append(pii_outer)
    flow.append(Spacer(1, 12))

    flow.append(_section_bar("Subject & Activity Summary"))
    left_summary = f"<b>Discovered Typologies:</b> {alert_type}<br/><b>Customer Profile:</b> {customer_profile}<br/><b>Account Type:</b> {account_type}"
    right_summary = f"<b>Total Amount:</b> {total_amount}<br/><b>Transaction Count:</b> {transaction_count}<br/><b>Time Window:</b> {time_window_days} days<br/><b>Destination:</b> {destination_country}"
    summary_table = Table([[Paragraph(left_summary, normal_9), Paragraph(right_summary, normal_9)]], colWidths=[doc.width / 2, doc.width / 2])
    summary_table.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    flow.append(summary_table)
    flow.append(Spacer(1, 12))

    flow.append(_section_bar("Triggered AML Rules & Multi-Detector Findings"))
    rules = evidence_pack.get("rule_summary") or []
    if not rules and evidence_pack.get("findings"):
        rules = [
            {
                "rule_id": f.get("finding_code"),
                "rule_name": f.get("typology"),
                "confidence": f.get("score"),
                "detector_id": f.get("detector_id"),
            }
            for f in evidence_pack.get("findings") or []
        ]
    rules_data: list[list[Any]] = [["Code / ID", "Finding / Rule Name", "Confidence", "Detector"]]
    for rule in rules:
        confidence_value = rule.get("confidence")
        try:
            confidence_pct = f"{round(float(confidence_value) * 100)}%"
        except Exception:
            confidence_pct = "N/A"
        detector_label = rule.get("detector_id") or rule.get("contribution") or confidence_pct
        rules_data.append([_safe_value(rule.get("rule_id")), _safe_value(rule.get("rule_name")), confidence_pct, _safe_value(detector_label)])
    rules_data.append(["Aggregate Risk Score", "", risk_score_pct, risk_level])

    rules_table = Table(rules_data, colWidths=[85, 165, 80, 80])
    rule_style = [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DDE7F0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#C7CED6")),
        ("ALIGN", (2, 1), (3, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    for row_index in range(1, max(len(rules_data) - 1, 1)):
        if row_index % 2 == 0:
            rule_style.append(("BACKGROUND", (0, row_index), (-1, row_index), colors.HexColor("#F5F5F5")))
    aggregate_row = len(rules_data) - 1
    rule_style.extend([
        ("FONTNAME", (0, aggregate_row), (-1, aggregate_row), "Helvetica-Bold"),
        ("BACKGROUND", (3, aggregate_row), (3, aggregate_row), _risk_color(risk_level)),
        ("TEXTCOLOR", (3, aggregate_row), (3, aggregate_row), colors.white if risk_level.upper() != "MEDIUM" else colors.HexColor("#1F2937")),
    ])
    rules_table.setStyle(TableStyle(rule_style))
    flow.append(rules_table)
    flow.append(PageBreak())

    flow.append(Paragraph("Note: Narrative below contains reinserted identity fields not processed by the AI model.", italic_8_gray))
    flow.append(Spacer(1, 12))

    for title, section_text in _extract_narrative_sections(final_sar, alert_payload):
        flow.append(_section_bar(title))
        flow.append(Paragraph(_safe_value(section_text), body_style))
        flow.append(Spacer(1, 12))

    flow.append(_section_bar("Analyst Review"))
    if decision.upper() == "APPROVE":
        decision_label, decision_color = "APPROVED", colors.HexColor("#28A745")
    elif decision.upper() in ("REJECT", "REJECTED"):
        decision_label, decision_color = "REJECTED", colors.HexColor("#DC3545")
    else:
        decision_label, decision_color = "PENDING REVIEW", colors.HexColor("#6C757D")

    decision_box = Table([[decision_label]], colWidths=[doc.width])
    decision_box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), decision_color),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    flow.append(decision_box)
    flow.append(Spacer(1, 6))

    if analyst_review:
        comment = _safe_value(analyst_review.get("comment"))
        analyst_username = _safe_value(analyst_review.get("analyst_id"))
        review_timestamp = _format_iso_dates(_safe_value(analyst_review.get("submitted_at")))
        flow.append(Paragraph(f"<b>Comment:</b> {comment}", normal_9))
        flow.append(Paragraph(f"<b>Reviewed by:</b> {analyst_username}", normal_9))
        flow.append(Paragraph(f"<b>Timestamp:</b> {review_timestamp}", normal_9))
    else:
        flow.append(Paragraph("Awaiting analyst review", italic_8_gray))
    flow.append(Spacer(1, 12))

    flow.append(_section_bar("Audit & Reproducibility Reference"))
    prompt_sha256 = _safe_value(prompt_payload.get("prompt_sha256") or prompt_payload.get("prompt_sha"))
    corpus_snapshot = retrieval_payload.get("corpus_snapshot") if isinstance(retrieval_payload, dict) else {}
    corpus_snapshot_id = _safe_value((corpus_snapshot or {}).get("snapshot_id"))
    model_name = _safe_value(prompt_payload.get("model_name"))
    temperature = _safe_value((prompt_payload.get("model_options") or {}).get("temperature"))
    pipeline_version = _safe_value(case_record.get("pipeline_version") or prompt_payload.get("pipeline_version") or "2.0.0")
    md_summary = evidence_pack.get("multi_detector_summary") or {}
    snapshot_hash = _safe_value(md_summary.get("snapshot_hash"))
    narrative_sha = _safe_value(analyst_review.get("narrative_sha256") or hashlib.sha256(str(final_sar.get("narrative") or "").encode("utf-8")).hexdigest())

    mono_style = ParagraphStyle("Mono8", parent=normal_9, fontName="Courier", fontSize=8, leading=10)
    audit_rows = [
        [Paragraph("Prompt SHA256:", bold_9), Paragraph(prompt_sha256, mono_style)],
        [Paragraph("Snapshot SHA256:", bold_9), Paragraph(snapshot_hash, mono_style)],
        [Paragraph("Narrative SHA256:", bold_9), Paragraph(narrative_sha, mono_style)],
        [Paragraph("Corpus Snapshot:", bold_9), Paragraph(corpus_snapshot_id, normal_9)],
        [Paragraph("Model:", bold_9), Paragraph(model_name, normal_9)],
        [Paragraph("Temperature:", bold_9), Paragraph(temperature, normal_9)],
        [Paragraph("Pipeline Version:", bold_9), Paragraph(pipeline_version, normal_9)],
    ]
    audit_table = Table(audit_rows, colWidths=[doc.width * 0.28, doc.width * 0.72])
    audit_table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#D0D7DE")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]))
    flow.append(audit_table)
    flow.append(Spacer(1, 8))
    flow.append(Paragraph("This report was generated by an AI-assisted pipeline. The narrative was reviewed by a qualified compliance analyst.", italic_8_gray))

    doc.build(flow, canvasmaker=NumberedCanvas)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes


# ════════════════════════════════════════════════════════
# GRAPH SERIALIZATION FOR CYTOSCAPE.JS INVESTIGATION STUDIO
# ════════════════════════════════════════════════════════

def _build_cytoscape_graph_payload(
    transactions: list[dict[str, Any]],
    accounts: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    flow_matching: dict[str, Any] | None = None,
) -> dict[str, Any]:
    validated = build_validated_transaction_graph(transactions=transactions, accounts=accounts, max_transactions=2000)
    G = validated.graph
    acc_map = {str(a.get("account_id")): a for a in accounts if a.get("account_id")}

    suspicious_txn_ids: set[str] = set()
    suspicious_nodes: set[str] = set()
    suspicious_paths: list[dict[str, Any]] = []
    for f in findings:
        for tid in f.get("evidence_txns") or []:
            suspicious_txn_ids.add(str(tid))
        for ent in f.get("evidence_entities") or []:
            suspicious_nodes.add(str(ent))
        if f.get("graph_path"):
            suspicious_paths.append({
                "finding_code": f.get("finding_code"),
                "typology": f.get("typology"),
                "severity": f.get("severity"),
                "path": f.get("graph_path"),
                "evidence_txns": f.get("evidence_txns") or [],
            })

    nodes: list[dict[str, Any]] = []
    for node_id, data in G.nodes(data=True):
        acc_meta = acc_map.get(str(node_id)) or {}
        in_amt = sum(float(d.get("amount") or 0) for _, _, d in G.in_edges(node_id, data=True))
        out_amt = sum(float(d.get("amount") or 0) for _, _, d in G.out_edges(node_id, data=True))
        nodes.append({
            "id": str(node_id),
            "label": str(node_id),
            "node_type": data.get("node_type", "EXTERNAL_COUNTERPARTY"),
            "is_internal_account": bool(data.get("is_internal_account") or str(node_id) in acc_map),
            "account_type": acc_meta.get("account_type"),
            "currency": acc_meta.get("currency"),
            "country": acc_meta.get("country") or data.get("country"),
            "account_status": acc_meta.get("account_status"),
            "in_degree": G.in_degree(node_id),
            "out_degree": G.out_degree(node_id),
            "total_inflow": round(in_amt, 2),
            "total_outflow": round(out_amt, 2),
            "is_suspicious": str(node_id) in suspicious_nodes,
        })

    edges: list[dict[str, Any]] = []
    for u, v, d in G.edges(data=True):
        tid = str(d.get("txn_id") or "")
        edges.append({
            "id": tid,
            "txn_id": tid,
            "source": str(u),
            "target": str(v),
            "amount": float(d.get("amount") or 0.0),
            "currency": d.get("currency", "INR"),
            "timestamp": d.get("timestamp_iso"),
            "txn_type": d.get("txn_type"),
            "transaction_type": d.get("transaction_type"),
            "channel": d.get("channel"),
            "status": d.get("status"),
            "country": d.get("country"),
            "origin_country": d.get("origin_country"),
            "destination_country": d.get("destination_country"),
            "reference_id": d.get("reference_id"),
            "is_suspicious": tid in suspicious_txn_ids,
        })

    edges.sort(key=lambda e: (e["timestamp"] or "", e["txn_id"]))
    return {
        "nodes": nodes,
        "edges": edges,
        "suspicious_paths": suspicious_paths,
        "data_completeness": validated.data_completeness,
        "flow_matching": flow_matching or {},
    }


# ════════════════════════════════════════════════════════
# DATABASE-FIRST INVESTIGATION PIPELINE
# ════════════════════════════════════════════════════════

def _execute_database_first_investigation(
    *,
    customer_id: str,
    alert_id: str | None = None,
    lookback_days: int = 365,
    actor_username: str = "system",
    is_demo: bool = False,
    demo_scenario_id: str | None = None,
    idempotency_key: str | None = None,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    is_custom_scenario: bool = False,
    custom_scenario_id: str | None = None,
    time_window_label: str | None = None,
) -> dict[str, Any]:
    try:
        enrichment = build_investigation_context(
            customer_id=customer_id,
            alert_id=alert_id,
            lookback_days=lookback_days,
            window_start=window_start,
            window_end=window_end,
        )
    except CustomerNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    prof = enrichment["customer_profile"]
    accounts = enrichment.get("customer_accounts") or enrichment.get("accounts") or []
    primary_account_type = accounts[0].get("account_type", "N/A") if accounts else "N/A"
    readiness = enrichment.get("readiness") or {}
    alert_meta = enrichment.get("alert_metadata") or {}

    effective_alert_id = alert_id or f"INV_{uuid4().hex[:8].upper()}"
    alert_dt_start = parse_timestamp_strict(enrichment.get("alert_start"))
    ref_dt_end = parse_timestamp_strict(enrichment.get("reference_end"))
    if alert_dt_start is not None and ref_dt_end is not None:
        computed_window_days = max(int(round((ref_dt_end - alert_dt_start).total_seconds() / 86400.0)), 1)
    elif window_start is not None and window_end is not None:
        computed_window_days = max(int(round((window_end - window_start).total_seconds() / 86400.0)), 1)
    else:
        computed_window_days = 7

    alert_payload: dict[str, Any] = {
        "alert_id": effective_alert_id,
        "customer_id": customer_id,
        "customer_name": prof.get("full_name") or prof.get("name"),
        "account_type": primary_account_type,
        "customer_profile": prof.get("occupation"),
        "customer_financials": {
            "declared_monthly_income": prof.get("declared_income"),
            "avg_monthly_deposits_12m": enrichment.get("historical_avg"),
            "observed_months_count": enrichment.get("observed_months_count"),
        },
        "transactions": {
            "transaction_count": enrichment.get("alert_window_transaction_count", 0),
            "total_amount": enrichment.get("alert_window_total_inflow", 0.0),
            "time_window_days": computed_window_days,
            "destination_country": enrichment.get("dominant_destination_country", "IN"),
            "lookback_days": lookback_days,
        },
        # Untrusted metadata preserved separately from detection
        "untrusted_upstream_metadata": alert_meta,
        "enrichment": enrichment,
    }

    case_id = str(uuid4())
    masked_alert_payload = mask_alert(alert_payload)
    masked_alert_payload["_created_by"] = actor_username
    create_case(
        case_id,
        alert_payload,
        masked_alert_payload,
        customer_id=customer_id,
        lookback_days=lookback_days,
        is_demo=is_demo,
        demo_scenario_id=demo_scenario_id,
    )

    try:
        analysis_run = multi_detector.run_analysis(
            alert_payload=alert_payload,
            enrichment=enrichment,
            case_id=case_id,
            idempotency_key=idempotency_key,
            record_ledger=False,
        )
        run_dict = analysis_run.model_dump()
        alert_payload["analysis_run"] = run_dict
        save_analysis_run(run_dict)
    except Exception as exc:
        logger.exception("Critical failure in MultiDetectorService for case %s", case_id)
        update_case(case_id, status="ANALYSIS_FAILED", risk_score=None, risk_level="UNKNOWN", data_completeness=readiness)
        append_audit_event(
            case_id,
            "ANALYSIS_FAILED",
            {"error": str(exc), "failed_at": utc_now()},
            actor_id=actor_username,
        )
        raise HTTPException(status_code=500, detail=f"Detection engine failed: {exc}") from exc

    graph_snapshot = _build_cytoscape_graph_payload(
        transactions=enrichment.get("network_transactions") or enrichment.get("transactions") or [],
        accounts=enrichment.get("accounts") or [],
        findings=[f.model_dump() for f in analysis_run.findings],
        flow_matching=analysis_run.flow_matching,
    )

    policy_action = analysis_run.policy_action.value
    is_eligible = analysis_run.policy_decision.is_sar_draft_eligible

    if is_eligible:
        try:
            result = service.process_alert(alert_payload, analysis_run=run_dict)
        except Exception as exc:
            # Preserve all deterministic findings & scores; do NOT zero out risk or lose the investigation!
            logger.warning("SAR generation failed for case %s (preserving deterministic findings): %s", case_id, exc)
            result = {
                "status": "SAR_GENERATION_FAILED",
                "risk_score": analysis_run.composite_score,
                "risk_level": analysis_run.risk_tier,
                "masked_alert": masked_alert_payload,
                "evidence_pack": {
                    "findings": [f.model_dump() for f in analysis_run.findings],
                    "multi_detector_summary": {
                        "run_id": analysis_run.run_id,
                        "snapshot_hash": analysis_run.snapshot_hash,
                        "composite_score": analysis_run.composite_score,
                        "risk_tier": analysis_run.risk_tier,
                        "policy_action": policy_action,
                        "rules_version": run_dict.get("rules_version"),
                        "model_versions": run_dict.get("model_versions"),
                        "detector_results": run_dict.get("detector_results"),
                    },
                },
                "retrieval_payload": {},
                "prompt_payload": {},
                "validation_payload": {"passed": False, "error": str(exc)},
                "final_sar": {
                    "status": "SAR_GENERATION_FAILED",
                    "narrative": (
                        f"SAR narrative generation failed ({exc}). "
                        "Deterministic rule, ML, and graph findings remain valid and require manual analyst review."
                    ),
                },
                "audit_events": [
                    {
                        "event_type": "SAR_GENERATION_FAILED",
                        "payload": {"error": str(exc), "composite_score": analysis_run.composite_score},
                    }
                ],
            }
    else:
        case_status = (
            "INSUFFICIENT_DATA"
            if policy_action == "INSUFFICIENT_DATA"
            else ("ANALYSIS_FAILED" if policy_action in ("ANALYSIS_FAILED", "ANALYSIS_INCOMPLETE")
                  else ("MANUAL_REVIEW_REQUIRED" if policy_action in ("MANUAL_REVIEW_REQUIRED", "ANALYST_REVIEW_REQUIRED")
                        else "NO_SAR_REQUIRED"))
        )
        from detection.evidence_pack import build_canonical_non_sar_evidence_pack
        result = {
            "status": case_status,
            "risk_score": analysis_run.composite_score,
            "risk_level": analysis_run.risk_tier,
            "masked_alert": masked_alert_payload,
            "evidence_pack": build_canonical_non_sar_evidence_pack(
                analysis_run=run_dict,
                enrichment=enrichment,
                masked_alert=masked_alert_payload,
                readiness=readiness,
                accounts=accounts,
            ),
            "retrieval_payload": {},
            "prompt_payload": {},
            "validation_payload": {"passed": True, "note": f"Policy decision: {policy_action}"},
            "final_sar": {
                "status": case_status,
                "narrative": " ".join(analysis_run.policy_decision.rationale),
            },
            "audit_events": [
                {
                    "event_type": "DETECTION_POLICY_EVALUATED",
                    "payload": {
                        "policy_action": policy_action,
                        "composite_score": analysis_run.composite_score,
                        "risk_tier": analysis_run.risk_tier,
                    },
                }
            ],
        }

    if isinstance(result.get("masked_alert"), dict):
        result["masked_alert"]["_created_by"] = actor_username

    update_case(
        case_id,
        alert_id=effective_alert_id,
        customer_id=customer_id,
        lookback_days=lookback_days,
        is_custom_scenario=is_custom_scenario,
        custom_scenario_id=custom_scenario_id,
        time_window_label=time_window_label,
        status=result["status"],
        risk_score=analysis_run.composite_score,
        risk_level=analysis_run.risk_tier,
        masked_alert_payload=result["masked_alert"],
        evidence_pack=result["evidence_pack"],
        retrieval_payload=result["retrieval_payload"],
        prompt_payload=result["prompt_payload"],
        validation_payload=result["validation_payload"],
        final_sar=result["final_sar"],
        data_completeness=analysis_run.data_completeness,
        flow_matching=analysis_run.flow_matching,
        graph_snapshot=graph_snapshot,
    )
    for event in result["audit_events"]:
        append_audit_event(case_id, event["event_type"], serialise(event["payload"]), actor_id=actor_username)

    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=500, detail="Investigation created but could not be reloaded.")
    return build_case_response(case_record)


# ════════════════════════════════════════════════════════
# ROUTES
# ════════════════════════════════════════════════════════

@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "aml-intelligence-platform",
        "version": "2.0.0",
        "timestamp": utc_now(),
    }


@app.post("/login")
def login(request: LoginRequest) -> dict[str, Any]:
    user = _USERS_DB.get(request.username)
    if not user or not _verify_password(request.password, user["salt"], user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    now_dt = datetime.now(timezone.utc)
    payload = {
        "username": request.username,
        "role": user["role"],
        "iat": int(now_dt.timestamp()),
        "exp": int((now_dt + timedelta(minutes=JWT_EXPIRE_MINUTES)).timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": request.username,
        "role": user["role"],
        "expires_in_minutes": JWT_EXPIRE_MINUTES,
    }


# ── DATABASE-FIRST CUSTOMER / KYC / ACCOUNT / TRANSACTION / ALERT ENDPOINTS ──

@app.get("/customers")
def api_list_customers(
    search: str | None = None,
    include_demo: bool = True,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    return serialise(list_customers(search=search, include_demo=include_demo))


@app.get("/customers/{customer_id}")
def api_get_customer(
    customer_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    cust = get_customer_record(customer_id)
    if cust is None:
        raise HTTPException(status_code=404, detail=f"Customer '{customer_id}' not found.")
    return serialise(cust)


@app.get("/customers/{customer_id}/kyc")
def api_get_customer_kyc(
    customer_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    cust = get_customer_record(customer_id)
    if cust is None:
        raise HTTPException(status_code=404, detail=f"Customer '{customer_id}' not found.")
    records = get_customer_kyc_records(customer_id)
    return serialise({"customer_id": customer_id, "kyc_records": records, "latest_kyc": records[0] if records else None})


@app.get("/customers/{customer_id}/accounts")
def api_get_customer_accounts(
    customer_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    cust = get_customer_record(customer_id)
    if cust is None:
        raise HTTPException(status_code=404, detail=f"Customer '{customer_id}' not found.")
    return serialise(get_customer_accounts(customer_id))


@app.get("/customers/{customer_id}/transactions")
def api_get_customer_transactions(
    customer_id: str,
    lookback_days: int | None = None,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    cust = get_customer_record(customer_id)
    if cust is None:
        raise HTTPException(status_code=404, detail=f"Customer '{customer_id}' not found.")
    return serialise(get_customer_transactions(customer_id, lookback_days=lookback_days))


@app.get("/customers/{customer_id}/readiness")
def api_get_customer_readiness(
    customer_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        return serialise(build_customer_readiness(customer_id))
    except CustomerNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/alerts")
def api_list_alerts(
    customer_id: str | None = None,
    include_demo: bool = True,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    return serialise(list_alerts(customer_id=customer_id, include_demo=include_demo))


@app.post("/investigations")
def api_create_investigation(
    req: InvestigationCreateRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    if req.alert_id:
        alert_rec = get_alert_record(req.alert_id)
        if alert_rec is None:
            raise HTTPException(status_code=404, detail=f"Alert '{req.alert_id}' not found.")
    return _execute_database_first_investigation(
        customer_id=req.customer_id,
        alert_id=req.alert_id,
        lookback_days=req.lookback_days,
        actor_username=current_user["username"],
        idempotency_key=req.idempotency_key,
    )


@app.get("/investigations/{investigation_id}")
def api_get_investigation(
    investigation_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    case_record = get_case(investigation_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    resp = build_case_response(case_record)
    cid = case_record.get("customer_id") or (case_record.get("alert_payload") or {}).get("customer_id")
    if cid:
        try:
            resp["customer"] = serialise(get_customer_record(cid))
            resp["kyc_records"] = serialise(get_customer_kyc_records(cid))
            resp["accounts"] = serialise(get_customer_accounts(cid))
            resp["transactions"] = serialise(get_customer_transactions(cid))
        except Exception as exc:
            logger.warning("Failed attaching DB profile to investigation %s: %s", investigation_id, exc)
    return resp


@app.get("/investigations/{investigation_id}/graph")
def api_get_investigation_graph(
    investigation_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    case_record = get_case(investigation_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if case_record.get("graph_snapshot"):
        return serialise(case_record["graph_snapshot"])
    enrichment = (case_record.get("alert_payload") or {}).get("enrichment") or {}
    txns = enrichment.get("network_transactions") or enrichment.get("transactions") or []
    accounts = enrichment.get("accounts") or []
    latest_run = get_latest_analysis_run(investigation_id) or {}
    findings = latest_run.get("findings") or (case_record.get("evidence_pack") or {}).get("findings") or []
    return serialise(_build_cytoscape_graph_payload(txns, accounts, findings, case_record.get("flow_matching")))


# ── DEMONSTRATION LAB & EVALUATION ENDPOINTS ─────────────────────────────────

@app.get("/demo/scenarios")
def api_list_demo_scenarios(
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    return serialise(list_demo_scenarios())


@app.post("/demo/scenarios/{scenario_id}/run")
def api_run_demo_scenario(
    scenario_id: str,
    req: DemoScenarioRunRequest | None = None,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    if scenario_id not in SCENARIO_MAP:
        raise HTTPException(status_code=404, detail=f"Demo scenario '{scenario_id}' not found.")
    prov = provision_demo_scenario(scenario_id)
    scenario_meta = SCENARIO_MAP[scenario_id]
    lookback = req.lookback_days if req else 365
    if req and not req.run_investigation:
        return serialise({"provisioned": prov, "scenario": scenario_meta})

    investigation = _execute_database_first_investigation(
        customer_id=prov["customer_id"],
        alert_id=prov["alert_id"],
        lookback_days=lookback,
        actor_username=current_user["username"],
        is_demo=True,
        demo_scenario_id=scenario_id,
    )
    return serialise({
        "scenario": scenario_meta,
        "provisioned": prov,
        "investigation": investigation,
    })


@app.post("/demo/evaluate")
def api_evaluate_demo_scenarios(
    _: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(evaluate_all_demo_scenarios(detector_service=multi_detector))


@app.post("/demo/reset")
def api_reset_demo_data(
    req: DemoResetRequest | None = None,
    _: dict[str, str] = Depends(require_roles("manager", "admin")),
) -> dict[str, Any]:
    deleted = delete_demo_data(demo_scenario_id=req.scenario_id if req else None)
    return serialise({"status": "ok", "deleted": deleted, "note": "Only isolated is_demo=TRUE records were removed."})


# ── AML SCENARIO STUDIO ENDPOINTS (Custom Customers, Accounts, Transactions, CSV) ──

@app.post("/studio/customers")
def api_studio_create_customer(
    req: StudioCustomerCreateRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(create_studio_customer(req, actor_id=current_user["username"]))


@app.post("/studio/accounts")
def api_studio_create_account(
    req: StudioAccountCreateRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(create_studio_account(req, actor_id=current_user["username"]))


@app.post("/studio/account-ownerships")
def api_studio_create_ownership(
    req: StudioOwnershipCreateRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(create_studio_ownership(req, actor_id=current_user["username"]))


@app.get("/studio/transactions")
def api_studio_list_transactions(
    customer_id: str | None = None,
    account_id: str | None = None,
    status: str | None = None,
    currency: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    search: str | None = None,
    limit: int = 500,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    return serialise(
        query_studio_transactions(
            customer_id=customer_id,
            account_id=account_id,
            status=status,
            currency=currency,
            date_from=date_from,
            date_to=date_to,
            search=search,
            limit=limit,
        )
    )


@app.post("/studio/transactions")
def api_studio_create_transaction(
    req: StudioTransactionCreateRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(create_studio_transaction(req, actor_id=current_user["username"]))


@app.post("/studio/transactions/bulk")
def api_studio_create_transactions_bulk(
    req: StudioBulkTransactionRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(create_studio_transactions_bulk(req, actor_id=current_user["username"]))


@app.post("/studio/transactions/import-csv")
def api_studio_import_csv(
    req: StudioCsvImportRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(import_studio_transactions_csv(req, actor_id=current_user["username"]))


@app.put("/studio/transactions/{txn_id}")
def api_studio_update_transaction(
    txn_id: str,
    req: StudioTransactionUpdateRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(update_studio_transaction(txn_id, req, actor_id=current_user["username"]))


@app.delete("/studio/transactions/{txn_id}")
def api_studio_delete_transaction(
    txn_id: str,
    current_user: dict[str, str] = Depends(require_roles("manager", "admin")),
) -> dict[str, Any]:
    return serialise(delete_studio_transaction(txn_id, actor_id=current_user["username"]))


@app.get("/studio/scenarios")
def api_studio_list_scenarios(
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    return serialise(list_custom_scenarios())


@app.post("/studio/scenarios")
def api_studio_create_scenario(
    req: StudioScenarioCreateRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(create_custom_scenario(req, actor_id=current_user["username"]))


@app.get("/studio/templates")
def api_studio_templates(
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    return serialise(get_studio_scenario_templates())


@app.post("/studio/simulate")
def api_studio_simulate(
    req: StudioSimulateRequest,
    _: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    return serialise(simulate_custom_studio_scenario(req, detector_service=multi_detector))


@app.post("/studio/investigations")
def api_studio_run_investigation(
    req: StudioInvestigationRunRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    eff_days, ws, we = resolve_time_window(
        req.time_window_label,
        lookback_days=req.lookback_days,
        window_start=req.window_start,
        window_end=req.window_end,
    )
    baseline_lookback = max(int(req.lookback_days or 365), eff_days) if ws is not None else eff_days
    return _execute_database_first_investigation(
        customer_id=req.customer_id,
        lookback_days=baseline_lookback,
        actor_username=current_user["username"],
        idempotency_key=req.idempotency_key,
        window_start=ws,
        window_end=we,
        is_custom_scenario=True,
        custom_scenario_id=req.scenario_id,
        time_window_label=req.time_window_label,
    )


# ── EXISTING CASE ENDPOINTS (UPGRADED WITH SAFE ERROR HANDLING & DB-FIRST ENRICHMENT) ──

@app.get("/cases")
def get_cases(
    include_demo: bool = True,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    return serialise(list_cases(include_demo=include_demo))


@app.post("/cases")
def create_new_case(
    alert: AlertPayload,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    alert_payload = serialise(alert)
    enrichment = enrich_case(alert_payload)

    alert_payload["enrichment"] = enrichment
    profile = enrichment.get("customer_profile", {})
    if profile.get("occupation"):
        alert_payload["customer_profile"] = profile["occupation"]
    if profile.get("name"):
        alert_payload["customer_name"] = profile["name"]

    if enrichment.get("customer_found"):
        obs_months = max(int(enrichment.get("observed_months_count") or 1), 1)
        alert_payload["customer_financials"] = {
            "declared_monthly_income": profile.get("monthly_income"),
            "avg_monthly_deposits_12m": enrichment.get("historical_avg"),
            "historical_baseline_txn_count": round(len(enrichment.get("transactions", [])) / obs_months)
            if enrichment.get("transactions")
            else 0,
        }

    if "transactions" in alert_payload and isinstance(alert_payload["transactions"], dict):
        if enrichment.get("alert_window_transaction_count"):
            alert_payload["transactions"]["transaction_count"] = enrichment["alert_window_transaction_count"]
        if enrichment.get("alert_window_total_inflow"):
            alert_payload["transactions"]["total_amount"] = enrichment["alert_window_total_inflow"]
        if enrichment.get("dominant_destination_country") and enrichment.get("dominant_destination_country") != "UNKNOWN":
            alert_payload["transactions"]["destination_country"] = enrichment["dominant_destination_country"]

    case_id = str(uuid4())
    masked_alert_payload = mask_alert(alert_payload)
    masked_alert_payload["_created_by"] = current_user["username"]
    create_case(case_id, alert_payload, masked_alert_payload)

    try:
        analysis_run = multi_detector.run_analysis(
            alert_payload=alert_payload,
            enrichment=enrichment,
            case_id=case_id,
            record_ledger=False,
        )
        run_dict = analysis_run.model_dump()
        alert_payload["analysis_run"] = run_dict
        try:
            save_analysis_run(run_dict)
        except Exception as db_exc:
            logger.warning("Could not persist analysis_run in legacy /cases flow (may be mocked in tests): %s", db_exc)
    except Exception as exc:
        logger.exception("MultiDetectorService failed during POST /cases for case %s", case_id)
        update_case(case_id, status="ANALYSIS_FAILED", risk_score=None, risk_level="UNKNOWN")
        _safe_append_audit(case_id, "ANALYSIS_FAILED", {"error": str(exc), "failed_at": utc_now()}, actor_id=current_user["username"])
        raise HTTPException(status_code=500, detail=f"Detection analysis failed: {exc}") from exc

    is_eligible = analysis_run.policy_decision.is_sar_draft_eligible

    if is_eligible:
        try:
            result = service.process_alert(alert_payload)
        except Exception as exc:
            update_case(case_id, status="FAILED")
            _safe_append_audit(case_id, "CASE_FAILED", {"error": str(exc), "failed_at": utc_now()}, actor_id=current_user["username"])
            raise HTTPException(status_code=500, detail=f"Case processing failed: {exc}") from exc
    else:
        pol_act = analysis_run.policy_action.value
        case_status = (
            "INSUFFICIENT_DATA" if pol_act == "INSUFFICIENT_DATA"
            else ("MANUAL_REVIEW_REQUIRED" if pol_act in ("MANUAL_REVIEW_REQUIRED", "ANALYST_REVIEW_REQUIRED")
                  else "NO_SAR_REQUIRED")
        )
        from detection.evidence_pack import build_canonical_non_sar_evidence_pack
        result = {
            "status": case_status,
            "risk_score": analysis_run.composite_score,
            "risk_level": analysis_run.risk_tier,
            "masked_alert": masked_alert_payload,
            "evidence_pack": build_canonical_non_sar_evidence_pack(
                analysis_run=run_dict,
                enrichment=enrichment,
                masked_alert=masked_alert_payload,
                readiness=enrichment.get("readiness") if isinstance(enrichment, dict) else {},
                accounts=(enrichment.get("customer_accounts") or enrichment.get("accounts") or []) if isinstance(enrichment, dict) else [],
            ),
            "retrieval_payload": {},
            "prompt_payload": {},
            "validation_payload": {"passed": True, "note": f"Policy decision: {pol_act}"},
            "final_sar": {
                "status": case_status,
                "narrative": " ".join(analysis_run.policy_decision.rationale),
            },
            "audit_events": [
                {
                    "event_type": "DETECTION_POLICY_EVALUATED",
                    "payload": {
                        "policy_action": pol_act,
                        "composite_score": analysis_run.composite_score,
                    },
                }
            ],
        }

    if isinstance(result.get("masked_alert"), dict):
        result["masked_alert"]["_created_by"] = current_user["username"]

    update_case(
        case_id,
        alert_id=alert_payload["alert_id"],
        status=result["status"],
        risk_score=analysis_run.composite_score,
        risk_level=analysis_run.risk_tier,
        masked_alert_payload=result["masked_alert"],
        evidence_pack=result["evidence_pack"],
        retrieval_payload=result["retrieval_payload"],
        prompt_payload=result["prompt_payload"],
        validation_payload=result["validation_payload"],
        final_sar=result["final_sar"],
    )
    for event in result["audit_events"]:
        _safe_append_audit(case_id, event["event_type"], serialise(event["payload"]), actor_id=current_user["username"])

    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=500, detail="Case was created but could not be reloaded.")
    return build_case_response(case_record)


@app.get("/cases/{case_id}")
def get_case_detail(
    case_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return build_case_response(case_record)


@app.get("/cases/{case_id}/audit")
def get_case_audit(
    case_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return serialise(get_audit_events(case_id))


@app.post("/cases/{case_id}/review")
def submit_review(
    case_id: str,
    request: ReviewRequest,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> dict[str, Any]:
    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    if request.decision == "APPROVE":
        if current_user["role"] not in ("manager", "admin"):
            raise HTTPException(
                status_code=403,
                detail="Final SAR approval requires 'manager' or 'admin' role.",
            )
        creator = (case_record.get("masked_alert_payload") or {}).get("_created_by")
        if creator and creator == current_user["username"]:
            raise HTTPException(
                status_code=403,
                detail="Four-eyes separation violation: investigation creator cannot self-approve final SAR.",
            )

    final_sar = case_record.get("final_sar") or {}
    original_narrative = final_sar.get("narrative", "")
    updated_narrative = request.edited_narrative or original_narrative
    review_status = "APPROVED" if request.decision == "APPROVE" else "REJECTED"
    review_timestamp = utc_now()
    edit_diff = build_text_diff(original_narrative, updated_narrative)

    original_sha256 = hashlib.sha256(original_narrative.encode("utf-8")).hexdigest()
    updated_sha256 = hashlib.sha256(updated_narrative.encode("utf-8")).hexdigest()

    # Enforce authenticated user identity (prevent analyst_id spoofing)
    authenticated_actor = current_user["username"]
    analyst_review = {
        "analyst_id": authenticated_actor,
        "reviewer_role": current_user["role"],
        "decision": request.decision,
        "comment": request.comment,
        "submitted_at": review_timestamp,
        "edit_diff": edit_diff,
        "edited": updated_narrative != original_narrative,
        "original_narrative_sha256": original_sha256,
        "narrative_sha256": updated_sha256,
    }
    final_sar["narrative"] = updated_narrative
    final_sar["status"] = review_status
    final_sar["reviewed_at"] = review_timestamp

    update_case(case_id, status=review_status, analyst_review=analyst_review, final_sar=final_sar)
    _safe_append_audit(case_id, "ANALYST_REVIEW_SUBMITTED", analyst_review, actor_id=authenticated_actor)
    if request.decision == "APPROVE":
        _safe_append_audit(
            case_id,
            "EXPORT_TRIGGERED",
            {
                "status": "LOCAL_EXPORT_READY",
                "comment": "Case approved in local workflow and ready for downstream export.",
                "narrative_sha256": updated_sha256,
                "triggered_at": review_timestamp,
            },
            actor_id=authenticated_actor,
        )

    refreshed_case = get_case(case_id)
    if refreshed_case is None:
        raise HTTPException(status_code=500, detail="Reviewed case could not be reloaded.")
    return build_case_response(refreshed_case)


@app.post("/cases/{case_id}/replay", response_model=ReplayResponse)
def replay_case(
    case_id: str,
    current_user: dict[str, str] = Depends(require_roles("analyst", "manager", "admin")),
) -> ReplayResponse:
    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    replay_payload = service.replay_case(serialise(case_record))
    update_case(case_id, replay_payload=replay_payload)
    append_audit_event(case_id, "CASE_REPLAYED", serialise(replay_payload), actor_id=current_user["username"])
    return ReplayResponse(**serialise(replay_payload))


@app.get("/cases/{case_id}/export/pdf")
def export_case_pdf(
    case_id: str,
    _: dict[str, str] = Depends(require_roles("manager", "admin")),
) -> StreamingResponse:
    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    pdf_bytes = _build_pdf(case_record)
    stream = BytesIO(pdf_bytes)
    return StreamingResponse(
        stream,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=SAR_{case_id}.pdf"},
    )


@app.get("/cases/{case_id}/analysis-runs")
def get_case_analysis_runs(
    case_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return serialise(list_analysis_runs(case_id))


@app.get("/cases/{case_id}/analysis-runs/latest")
def get_case_latest_analysis_run(
    case_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    run = get_latest_analysis_run(case_id)
    if run is None:
        raise HTTPException(status_code=404, detail="No analysis run found for this case.")
    return serialise(run)


@app.get("/analysis-runs/{run_id}")
def get_analysis_run_detail(
    run_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    run = get_analysis_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Analysis run not found.")
    return serialise(run)


@app.get("/analysis-runs/{run_id}/findings")
def get_analysis_run_findings(
    run_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    run = get_analysis_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Analysis run not found.")
    return serialise(run.get("findings") or [])


@app.get("/cases/{case_id}/ledger")
def get_case_ledger(
    case_id: str,
    _: dict[str, str] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    case_record = get_case(case_id)
    if case_record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return serialise(get_audit_ledger_events(case_id=case_id))


@app.get("/audit/ledger/verify")
def verify_audit_ledger(
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    events = get_audit_ledger_events()
    res = verify_ledger(events if events else None)
    return serialise(res.model_dump())


@app.get("/analytics/data-science")
def get_data_science_analytics(
    customer_id: str | None = None,
    _: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    from .ds_analytics import compute_data_science_workbench
    return serialise(compute_data_science_workbench(customer_id=customer_id))


@app.get("/rules/catalog")
def get_aml_rule_catalog(
    current_user: dict[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Returns the centralized research-backed AML rule catalog, jurisdiction risk tiers,
    and Isolation Forest feature schema for examiner transparency.
    Sensitive raw threshold values are masked for non-manager/non-admin roles if flagged restricted.
    """
    from detection.jurisdiction_risk import get_jurisdiction_risk_metadata
    from ml.anomaly_detector import MODEL_VERSION as IF_MODEL_VERSION
    from ml.features import FEATURE_NAMES_V2, FEATURE_SCHEMA_VERSION_V2
    from rag_pipeline.rule_engine import load_rule_config

    cfg = load_rule_config()
    is_privileged = current_user.get("role") in ("manager", "admin")
    rules_out = []
    for r in cfg.get("rules", []):
        rules_out.append({
            "rule_id": r.get("id"),
            "name": r.get("name"),
            "category": r.get("category", "GENERAL"),
            "jurisdiction": r.get("jurisdiction", "IN"),
            "source": r.get("source"),
            "source_reference": r.get("source_reference"),
            "statutory_vs_configurable": r.get("statutory_vs_configurable", "CONFIGURABLE"),
            "detection_level": r.get("detection_level", "TEMPORAL"),
            "applicable_entities": r.get("applicable_entities", ["INDIVIDUAL", "BUSINESS"]),
            "required_features": r.get("required_features", []),
            "lookback_window": r.get("lookback_window"),
            "severity": r.get("severity", "MEDIUM"),
            "legitimate_explanations": r.get("legitimate_explanations", []),
            "enabled": r.get("enabled", True),
            "conditions": r.get("conditions", []) if is_privileged else [{"type": c.get("type"), "path": c.get("path") or c.get("item_path")} for c in r.get("conditions", [])],
        })
    return serialise({
        "catalog_version": cfg.get("version"),
        "effective_date": cfg.get("effective_date"),
        "review_date": cfg.get("review_date"),
        "jurisdiction": cfg.get("jurisdiction", "IN"),
        "thresholds": cfg.get("thresholds", {}) if is_privileged else {"note": "Internal tuning thresholds restricted to manager/admin roles; statutory limits: CTR=1,000,000 INR, CBWTR=500,000 INR."},
        "jurisdiction_risk": get_jurisdiction_risk_metadata(),
        "isolation_forest": {
            "model_version": IF_MODEL_VERSION,
            "feature_schema_version": FEATURE_SCHEMA_VERSION_V2,
            "feature_names": FEATURE_NAMES_V2,
        },
        "rules": rules_out,
    })
