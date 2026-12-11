from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.app import app
from backend.database import get_latest_analysis_run, init_db
from data_generator.benchmark import BenchmarkRunner
from ml.anomaly_detector import MODEL_VERSION
from ml.features import FEATURE_SCHEMA_VERSION_V2


def _auth(client: TestClient, u: str = "manager") -> dict[str, str]:
    tok = client.post("/login", json={"username": u, "password": "password123"}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_analysis_runs_persists_complete_telemetry() -> None:
    """Regression test for AUD-OBS-001: analysis_runs DB table stores rules_version, model_versions, flow_matching, as_of_time."""
    init_db()
    with TestClient(app) as client:
        h_a = _auth(client, "analyst")
        h_m = _auth(client, "manager")
        r = client.post("/demo/scenarios/POS_05_LAYERING_3HOP/run", json={"lookback_days": 365}, headers=h_a)
        assert r.status_code == 200
        case_id = r.json()["investigation"]["case_id"]

        run = get_latest_analysis_run(case_id)
        assert run is not None
        assert run.get("rules_version") is not None
        assert run.get("rules_hash")
        assert run.get("feature_schema_version") == FEATURE_SCHEMA_VERSION_V2
        mv = run.get("model_versions") or {}
        assert mv.get("isolation_forest") == MODEL_VERSION
        assert mv.get("autoencoder") == "NOT_IMPLEMENTED"
        assert isinstance(run.get("flow_matching"), dict)
        assert run.get("as_of_time") is not None

        assert client.post("/demo/reset", json={"scenario_id": "POS_05_LAYERING_3HOP"}, headers=h_m).status_code == 200


def test_benchmark_and_fifo_assertion_truthfulness() -> None:
    """Regression test for AUD-EVAL-001: BenchmarkRunner uses RulesEngineDetector and hybrid weights (0.35, 0.25, 0.40)."""
    runner = BenchmarkRunner()
    base = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": "BM_1", "account_id": "ACC_BM", "from_account_id": "ACC_BM", "to_account_id": "EXT_IR", "amount": 250000.0, "currency": "INR", "txn_type": "debit", "country": "IR", "destination_country": "IR", "timestamp": base.isoformat(), "status": "SETTLED"},
    ]
    scores = runner.evaluate_detector_scores(txns)
    # Iran transfer triggers AML-006 inside real RulesEngineDetector even at ₹2.5L (< 10L hardcoded legacy hack!)
    assert scores["rules_only"][0] >= 0.85
    expected_hybrid = round(0.35 * scores["rules_only"][0] + 0.25 * scores["anomaly_only"][0] + 0.40 * scores["graph_only"][0], 4)
    assert abs(scores["hybrid"][0] - expected_hybrid) < 1e-6
