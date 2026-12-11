from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_root_and_frontend_index_html_in_sync() -> None:
    """AUD-FE-001: Root index.html and frontend/index.html must reference identical styling and bundle version."""
    root_html = (ROOT / "index.html").read_text(encoding="utf-8")
    fe_html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    assert "app.bundle.js?v=6" in root_html
    assert "app.bundle.js?v=6" in fe_html
    assert "#f4f7fb" in root_html
    assert "tabular-nums" in root_html
    assert root_html == fe_html


def test_app_bundles_are_identical() -> None:
    """Root app.bundle.js and frontend/app.bundle.js must never diverge."""
    root_bundle = ROOT / "app.bundle.js"
    fe_bundle = ROOT / "frontend" / "app.bundle.js"
    assert root_bundle.exists() and fe_bundle.exists()
    h1 = hashlib.sha256(root_bundle.read_bytes()).hexdigest()
    h2 = hashlib.sha256(fe_bundle.read_bytes()).hexdigest()
    assert h1 == h2


def test_frontend_api_js_exports_and_content_type_headers() -> None:
    """AUD-FE-001: api.js must send Content-Type JSON headers on POST payloads and export all investigation helpers."""
    api_js = (ROOT / "frontend" / "api.js").read_text(encoding="utf-8")
    for fn_name in (
        "listCustomers",
        "getCustomerReadiness",
        "listAlerts",
        "createInvestigation",
        "getInvestigation",
        "getInvestigationGraph",
        "listDemoScenarios",
        "runDemoScenario",
        "evaluateDemoScenarios",
        "resetDemoScenarios",
    ):
        assert re.search(rf"\bexport\s*\{{[^}}]*\b{fn_name}\b", api_js, re.DOTALL), f"Missing export: {fn_name}"

    for endpoint in ("/investigations", "/demo/scenarios/${encodeURIComponent(scenarioId)}/run", "/demo/reset"):
        idx = api_js.find(endpoint)
        assert idx != -1
        snippet = api_js[idx : idx + 220]
        assert "application/json" in snippet, f"Missing Content-Type application/json for {endpoint}"
