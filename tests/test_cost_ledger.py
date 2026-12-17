import json
import os
from datetime import datetime

import pytest

from agentguard.cost import Pricing, SpendGuard, estimate_tokens
from agentguard.ledger import AuditLedger, payload_hash, today_local

RATES = {
    "models": {
        "claude-sonnet-4-5": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75},
        "gpt-5-mini": {"input": 0.25, "output": 2.0},
        "default": {"input": 3.0, "output": 15.0},
    }
}


def guard(**budgets):
    limits = {"session_usd": 2.0, "daily_usd": 10.0, "warn_at": 0.75}
    limits.update(budgets)
    return SpendGuard(pricing=Pricing.from_data(RATES), budgets=limits)


def test_cost_math_exact():
    pricing = Pricing.from_data(RATES)
    assert pricing.cost("claude-sonnet-4-5", input_tokens=1_000_000) == 3.0
    assert pricing.cost("claude-sonnet-4-5", output_tokens=1_000_000) == 15.0
    assert pricing.cost("claude-sonnet-4-5", input_tokens=12_000, output_tokens=3_000) == 0.081
    assert pricing.cost("claude-sonnet-4-5", cache_read=1_000_000) == 0.3


def test_provider_prefix_and_case_are_normalized():
    pricing = Pricing.from_data(RATES)
    assert pricing.resolve("anthropic/claude-sonnet-4-5")[0] == "claude-sonnet-4-5"
    assert pricing.resolve("Claude-Sonnet-4-5")[0] == "claude-sonnet-4-5"
    assert pricing.resolve("unknown-model-xyz")[0] == "default"


def test_unknown_model_falls_back_to_default_rates():
    pricing = Pricing.from_data(RATES)
    assert pricing.cost("mystery", input_tokens=1_000_000) == 3.0


def test_estimate_tokens():
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("a" * 40) == 10


def test_charge_records_a_spend_entry(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES))
    result = spend.charge("claude-sonnet-4-5", input_tokens=10_000, output_tokens=2_000)
    assert result.cost_usd == 0.06
    assert result.decision == "allow"
    entries = list(ledger.spend_entries())
    assert len(entries) == 1
    assert entries[0]["cost_usd"] == 0.06
    assert entries[0]["session"] == result.session_id


def test_session_budget_blocks_and_returns_exit_2(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES), budgets={"session_usd": 0.1, "daily_usd": 10})
    first = spend.charge("claude-sonnet-4-5", input_tokens=20_000, output_tokens=5_000)  # 0.135
    assert first.decision == "block"
    assert first.exit_code == 2
    assert first.limit_hit == "session"
    assert "session budget exhausted" in first.message


def test_block_is_recorded_but_not_charged(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES), budgets={"session_usd": 0.1, "daily_usd": 10})
    spend.charge("claude-sonnet-4-5", input_tokens=100_000)
    assert ledger.total_cost(session_id=spend.session_id) == 0.0
    entries = list(ledger.entries())
    assert entries[-1]["event"] == "budget_block"
    assert entries[-1]["attempted_usd"] == 0.3


def test_daily_budget_blocks_across_sessions(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES), budgets={"session_usd": 100, "daily_usd": 0.5})
    assert spend.charge("claude-sonnet-4-5", input_tokens=100_000).decision == "allow"  # 0.3
    spend.reset_session()
    second = spend.charge("claude-sonnet-4-5", input_tokens=100_000)  # 0.6 total
    assert second.decision == "block"
    assert second.limit_hit == "daily"


def test_warn_threshold(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES), budgets={"session_usd": 1.0, "daily_usd": 10, "warn_at": 0.5})
    result = spend.charge("claude-sonnet-4-5", input_tokens=200_000)  # 0.6 → above 50%
    assert result.decision == "warn"
    assert result.exit_code == 0


def test_dry_run_does_not_touch_the_ledger(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES))
    result = spend.charge("claude-sonnet-4-5", input_tokens=1000, dry_run=True)
    assert result.cost_usd > 0
    assert list(ledger.entries()) == []


def test_session_reset_starts_a_new_budget(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES))
    first_session = spend.session_id
    spend.charge("claude-sonnet-4-5", input_tokens=100_000)
    new_session = spend.reset_session()
    assert new_session != first_session
    assert spend.status()["session_usd"] == 0.0
    assert spend.status()["day_usd"] == 0.3


def test_env_session_id_override(ledger, monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SESSION_ID", "s-fixed-test")
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES))
    assert spend.session_id == "s-fixed-test"
    spend.charge("claude-sonnet-4-5", input_tokens=1000)
    assert ledger.total_cost(session_id="s-fixed-test") > 0


def test_status_reports_remaining(ledger):
    spend = SpendGuard(ledger=ledger, pricing=Pricing.from_data(RATES), budgets={"session_usd": 2, "daily_usd": 10})
    spend.charge("claude-sonnet-4-5", input_tokens=100_000)
    status = spend.status()
    assert status["session_usd"] == 0.3
    assert status["session_remaining_usd"] == 1.7
    assert status["daily_limit_usd"] == 10.0


def test_ledger_append_and_read(ledger):
    ledger.append("scan", decision="block", rules=["secret.aws_access_key_id"])
    ledger.append("spend", cost_usd=0.01, session="s1")
    entries = list(ledger.entries())
    assert len(entries) == 2
    assert entries[0]["event"] == "scan"
    assert entries[0]["v"] == 1
    assert entries[1]["cost_usd"] == 0.01


def test_ledger_ignores_corrupt_lines(ledger):
    ledger.append("scan", decision="allow")
    with open(ledger.path, "a", encoding="utf-8") as handle:
        handle.write("{not json\n")
    ledger.append("scan", decision="block")
    assert len(list(ledger.entries())) == 2


def test_ledger_rotates(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path=path, max_bytes=300)
    for index in range(30):
        ledger.append("scan", decision="allow", index=index)
    rotated = path.with_suffix(".jsonl.1")
    assert rotated.exists()
    assert path.exists()


def test_ledger_file_permissions(ledger):
    ledger.append("scan", decision="allow")
    mode = oct(ledger.path.stat().st_mode & 0o777)
    assert mode == "0o600"


def test_payload_hash_never_contains_the_value():
    value = "AKIAIOSFODNN7EXAMPLE"
    digest = payload_hash(value)
    assert digest.startswith("sha256:")
    assert value not in digest
    assert payload_hash(value) == payload_hash(value)


def test_total_cost_filters_by_day(ledger):
    ledger.append("spend", cost_usd=1.25, session="s1")
    ledger.append("spend", cost_usd=2.5, session="s2")
    assert ledger.total_cost(day=today_local()) == 3.75
    assert ledger.total_cost(day="1999-01-01") == 0.0
    assert ledger.total_cost(session_id="s1") == 1.25


def test_count_and_stats(ledger):
    ledger.append("scan", decision="block")
    ledger.append("scan", decision="allow")
    assert ledger.count() == 2
    assert ledger.count(event="scan") == 2
    assert ledger.count(event="spend") == 0
