const API_BASE = "http://localhost:8000";

function getToken() {
  return sessionStorage.getItem("jwt_token");
}

function getAuthHeaders(extraHeaders = {}) {
  const token = getToken();
  return {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...extraHeaders,
  };
}

async function apiFetch(path, options = {}) {
  const headers = getAuthHeaders(options.headers || {});
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401) {
    sessionStorage.removeItem("jwt_token");
    sessionStorage.removeItem("username");
    sessionStorage.removeItem("role");
    window.location.href = "index.html";
    throw new Error("Unauthorized");
  }

  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || `Request failed with status ${response.status}`);
  }

  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/pdf")) {
    return response.blob();
  }
  if (contentType.includes("application/json")) {
    return response.json();
  }
  return response.text();
}

async function getCases() {
  return apiFetch("/cases", { method: "GET" });
}

async function getCase(id) {
  return apiFetch(`/cases/${id}`, { method: "GET" });
}

async function createCase(alert) {
  return apiFetch("/cases", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(alert),
  });
}

async function reviewCase(id, decision, comment, narrative) {
  return apiFetch(`/cases/${id}/review`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      decision,
      comment,
      edited_narrative: narrative,
    }),
  });
}

async function replayCase(id) {
  return apiFetch(`/cases/${id}/replay`, { method: "POST" });
}

async function getAudit(id) {
  return apiFetch(`/cases/${id}/audit`, { method: "GET" });
}

async function exportPDF(id) {
  return apiFetch(`/cases/${id}/export/pdf`, { method: "GET" });
}

async function getAnalysisRuns(caseId) {
  return apiFetch(`/cases/${caseId}/analysis-runs`, { method: "GET" });
}

async function verifyLedger() {
  return apiFetch("/audit/ledger/verify", { method: "GET" });
}

async function listCustomers(search = "", limit = 100) {
  const qs = new URLSearchParams();
  if (search) qs.set("search", search);
  qs.set("limit", String(limit));
  return apiFetch(`/customers?${qs.toString()}`, { method: "GET" });
}

async function getCustomerReadiness(customerId, lookbackDays = 365) {
  return apiFetch(`/customers/${encodeURIComponent(customerId)}/readiness?lookback_days=${lookbackDays}`, { method: "GET" });
}

async function listAlerts(status = null) {
  const qs = status ? `?status=${encodeURIComponent(status)}` : "";
  return apiFetch(`/alerts${qs}`, { method: "GET" });
}

async function createInvestigation(payload) {
  return apiFetch("/investigations", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

async function getInvestigation(investigationId) {
  return apiFetch(`/investigations/${encodeURIComponent(investigationId)}`, { method: "GET" });
}

async function getInvestigationGraph(investigationId) {
  return apiFetch(`/investigations/${encodeURIComponent(investigationId)}/graph`, { method: "GET" });
}

async function listDemoScenarios() {
  return apiFetch("/demo/scenarios", { method: "GET" });
}

async function runDemoScenario(scenarioId, lookbackDays = 365) {
  return apiFetch(`/demo/scenarios/${encodeURIComponent(scenarioId)}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ lookback_days: lookbackDays }),
  });
}

async function evaluateDemoScenarios() {
  return apiFetch("/demo/evaluate", { method: "POST" });
}

async function resetDemoScenarios() {
  return apiFetch("/demo/reset", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
}

export {
  API_BASE,
  getToken,
  apiFetch,
  getCases,
  getCase,
  createCase,
  reviewCase,
  replayCase,
  getAudit,
  exportPDF,
  getAnalysisRuns,
  verifyLedger,
  listCustomers,
  getCustomerReadiness,
  listAlerts,
  createInvestigation,
  getInvestigation,
  getInvestigationGraph,
  listDemoScenarios,
  runDemoScenario,
  evaluateDemoScenarios,
  resetDemoScenarios,
};
