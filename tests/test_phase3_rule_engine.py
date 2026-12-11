from __future__ import annotations

from datetime import datetime, timedelta, timezone

from detection.contracts import Severity
from detection.rules_adapter import RulesEngineDetector
from detection.service import MultiDetectorService
from rag_pipeline.rule_engine import evaluate_rules, load_rule_config


def test_actual_span_days_prevents_7d_velocity_inflation() -> None:
    """Regression test for AUD-BUG-008: stale time_window_days=7 must not inflate 78-day velocity."""
    load_rule_config.cache_clear()
    cfg = load_rule_config()
    base = datetime(2026, 9, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {
            "txn_id": f"SPAN_{i}",
            "amount": 5000.0,
            "currency": "INR",
            "txn_type": "debit",
            "country": "IN",
            "counterparty": f"MERCH_{i % 3}",
            "timestamp": (base + timedelta(days=i * 2)).isoformat(),
            "status": "SETTLED",
        }
        for i in range(40)  # 40 txns over 78 days -> 0.51 txn/day (< 5/day limit)
    ]
    alert = {
        "customer_id": "CUST_SPAN",
        "customer_profile": "Salaried",
        "monthly_income": 120000.0,
        "transactions": {"transaction_count": 40, "total_amount": 200000.0, "time_window_days": 7},
        "raw_transactions": txns,
    }
    blocks = evaluate_rules(alert, cfg)
    fired = {b["rule_id"] for b in blocks}
    assert "AML-002" not in fired


def test_dormancy_and_30d_rules_see_full_lookback_with_alert_slice() -> None:
    """Regression test for AUD-BUG-009: 120d dormancy & 30d structuring must detect across 7d alert slice."""
    load_rule_config.cache_clear()
    base = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    old_txn = {
        "txn_id": "TXN_OLD",
        "account_id": "ACC_D1",
        "from_account_id": "EXT_1",
        "to_account_id": "ACC_D1",
        "amount": 5000.0,
        "currency": "INR",
        "txn_type": "credit",
        "country": "IN",
        "counterparty": "EXT_1",
        "timestamp": (base - timedelta(days=120)).isoformat(),
        "status": "SETTLED",
    }
    wake_txn = {
        "txn_id": "TXN_WAKE",
        "account_id": "ACC_D1",
        "from_account_id": "EXT_2",
        "to_account_id": "ACC_D1",
        "amount": 450000.0,
        "currency": "INR",
        "txn_type": "credit",
        "country": "IN",
        "counterparty": "EXT_2",
        "timestamp": base.isoformat(),
        "status": "SETTLED",
    }
    enrichment = {
        "customer_accounts": [{"account_id": "ACC_D1", "account_type": "SAVINGS", "current_balance": 10000.0}],
        "customer_profile": {"occupation": "Salaried", "customer_type": "INDIVIDUAL", "declared_income": 80000.0},
        "kyc": {"verification_status": "VERIFIED"},
        "reference_end": base.isoformat(),
        "alert_start": (base - timedelta(days=7)).isoformat(),
        "transactions": [old_txn, wake_txn],
        "alert_window_transactions": [wake_txn],
        "has_historical_baseline": False,
        "new_counterparties_count": 1,
        "new_counterparties": ["EXT_2"],
    }
    det = RulesEngineDetector().analyze({
        "alert_id": "A_DORM",
        "customer_id": "C_DORM",
        "raw_transactions": [wake_txn],
        "enrichment": enrichment,
    })
    by_code = {f.finding_code: f for f in det.findings}
    assert "AML-S05" in by_code
    assert by_code["AML-S05"].evidence_txns == ["TXN_WAKE"]


def test_new_account_age_anchored_to_reference_end() -> None:
    """Regression test for AUD-BUG-010: AML-A02 checks opened_date against reference_end, not wall-clock now."""
    load_rule_config.cache_clear()
    cfg = load_rule_config()
    ref_end = datetime(2024, 6, 15, 12, 0, tzinfo=timezone.utc)
    opened = datetime(2024, 6, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {
            "txn_id": "HIST_NEWACC_1",
            "account_id": "ACC_2024",
            "from_account_id": "EXT_SRC",
            "to_account_id": "ACC_2024",
            "amount": 750000.0,
            "currency": "INR",
            "txn_type": "credit",
            "country": "IN",
            "timestamp": (ref_end - timedelta(days=1)).isoformat(),
            "status": "SETTLED",
        }
    ]
    alert = {
        "customer_id": "C_2024",
        "raw_transactions": txns,
        "enrichment": {
            "customer_accounts": [{"account_id": "ACC_2024", "account_type": "SAVINGS", "opened_date": opened.isoformat(), "current_balance": 100000.0}],
            "customer_profile": {"occupation": "Salaried", "customer_type": "INDIVIDUAL", "declared_income": 50000.0},
            "reference_end": ref_end.isoformat(),
        },
    }
    fired = {b["rule_id"] for b in evaluate_rules(alert, cfg)}
    assert "AML-A02" in fired


def test_cumulative_partial_payments_exceeding_invoice_trigger_t01() -> None:
    """Regression test for AUD-BUG-011: split partial payments exceeding invoice trigger AML-T01."""
    load_rule_config.cache_clear()
    cfg = load_rule_config()
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {
            "txn_id": f"TBML_PART_{i}",
            "amount": 350000.0,
            "currency": "INR",
            "txn_type": "debit",
            "country": "SG",
            "destination_country": "SG",
            "timestamp": (now + timedelta(hours=i * 6)).isoformat(),
            "status": "SETTLED",
            "metadata_json": {"invoice_id": "INV_SPLIT_1", "invoice_amount": 400000.0, "partial_payment": True},
        }
        for i in range(3)  # Cumulative 10.5L vs 4L invoice = 162.5% overpayment
    ]
    fired = {
        b["rule_id"]
        for b in evaluate_rules({"customer_id": "C_TBML", "customer_type": "BUSINESS", "raw_transactions": txns}, cfg)
    }
    assert "AML-T01" in fired


def test_missing_kyc_triggers_aml_k01_cdd_review() -> None:
    """Regression test for AUD-BUG-012: missing KYC record (None) triggers CDD gate AML-K01."""
    load_rule_config.cache_clear()
    cfg = load_rule_config()
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [{"txn_id": "KYC_MISS_1", "amount": 250000.0, "currency": "INR", "txn_type": "credit", "country": "IN", "timestamp": now.isoformat(), "status": "SETTLED"}]
    blocks = evaluate_rules({"customer_id": "C_MKYC", "raw_transactions": txns, "enrichment": {"kyc": None}}, cfg)
    assert any(b["rule_id"] == "AML-K01" for b in blocks)


def test_multi_jurisdiction_destinations_not_masked() -> None:
    """Regression test for AUD-BUG-013: co-occurring KE + AE destinations trigger BOTH AML-G02 and AML-G03."""
    load_rule_config.cache_clear()
    cfg = load_rule_config()
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": "J1", "amount": 200000.0, "currency": "INR", "txn_type": "debit", "country": "KE", "destination_country": "KE", "timestamp": now.isoformat(), "status": "SETTLED"},
        {"txn_id": "J2", "amount": 200000.0, "currency": "INR", "txn_type": "debit", "country": "AE", "destination_country": "AE", "timestamp": (now + timedelta(hours=2)).isoformat(), "status": "SETTLED"},
        {"txn_id": "J3", "amount": 200000.0, "currency": "INR", "txn_type": "debit", "country": "AE", "destination_country": "AE", "timestamp": (now + timedelta(hours=4)).isoformat(), "status": "SETTLED"},
    ]
    fired = {b["rule_id"] for b in evaluate_rules({"customer_id": "C_JUR", "monthly_income": 50000.0, "raw_transactions": txns}, cfg)}
    assert "AML-G02" in fired
    assert "AML-G03" in fired


def test_rules_adapter_evidence_and_yaml_severity() -> None:
    """Regression test for AUD-BUG-014: YAML severity preserved & no arbitrary sanctions fallback txns."""
    load_rule_config.cache_clear()
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    txns = [
        {"txn_id": "WIRE_1", "amount": 150000.0, "currency": "INR", "txn_type": "debit", "country": "SG", "destination_country": "SG", "timestamp": now.isoformat(), "status": "SETTLED"},
        {"txn_id": "WIRE_2", "amount": 150000.0, "currency": "INR", "txn_type": "debit", "country": "SG", "destination_country": "SG", "timestamp": (now + timedelta(days=1)).isoformat(), "status": "SETTLED"},
    ]
    res = RulesEngineDetector().analyze({
        "alert_id": "A_SEV",
        "customer_id": "C_SEV",
        "sanctions_fuzzy_hit": True,
        "raw_transactions": txns,
        "enrichment": {"kyc": {"verification_status": "VERIFIED"}, "reference_end": (now + timedelta(days=1)).isoformat()},
    })
    by_code = {f.finding_code: f for f in res.findings}
    assert "AML-007" in by_code
    assert by_code["AML-007"].severity == Severity.MEDIUM  # YAML severity respected instead of confidence HIGH override
    assert by_code["AML-S04F"].evidence_txns == []  # No arbitrary settled_txns[:5] fabrication
