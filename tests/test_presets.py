"""Tests for policy presets and validation (``agentguard policy``)."""

import json
from pathlib import Path

import pytest

from agentguard.cli import main
from agentguard.engine import GuardEngine
from agentguard.policy import Policy
from agentguard.presets import (
    PRESETS,
    WARN_RULE_IDS,
    preset_policy,
    validate_policy_data,
)

ROOT = Path(__file__).resolve().parents[1]
RULES = json.loads((ROOT / "src" / "agentguard" / "data" / "rules.json").read_text(encoding="utf-8"))
BUILTIN_IDS = {rule["id"] for rule in RULES["detectors"]}
TEMPLATE_JSON = ROOT / "examples" / "policy.json"


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def engine_for(preset_name):
    policy_data = preset_policy(preset_name)
    return GuardEngine(Policy(data=policy_data).ruleset())


# ---------------------------------------------------------------------------
# preset catalog
def test_policy_list_shows_all_four_presets_with_one_line_descriptions(capsys):
    code, out, _ = run(["policy", "list"], capsys)
    assert code == 0
    for name in ("balanced", "strict", "ci-only", "fintech-kr"):
        line = next((row for row in out.splitlines() if row.startswith(name)), None)
        assert line, name
        assert len(line.split(None, 1)[1].strip()) >= 20
    assert "4 presets" in out


def test_policy_list_json(capsys):
    code, out, _ = run(["policy", "list", "--json"], capsys)
    assert code == 0
    rows = json.loads(out)
    assert [row["name"] for row in rows] == ["balanced", "strict", "ci-only", "fintech-kr"]
    for row in rows:
        assert row["title"] and row["description"]


def test_policy_show_prints_valid_json_for_every_preset(capsys):
    for name in PRESETS:
        code, out, _ = run(["policy", "show", name], capsys)
        assert code == 0, name
        data = json.loads(out)
        assert data["version"] == 1
        assert validate_policy_data(data) == [], name


def test_policy_show_unknown_preset_exits_1(capsys):
    code, _, err = run(["policy", "show", "nope"], capsys)
    assert code == 1
    assert "unknown preset" in err
    assert "balanced" in err


def test_every_preset_rule_id_exists_in_the_rule_engine():
    for name, entry in PRESETS.items():
        data = entry["policy"]
        extra_ids = {raw["id"] for raw in data.get("extra_detectors", [])}
        known = BUILTIN_IDS | extra_ids
        referenced = set((data.get("overrides") or {}).keys()) | set(data.get("disabled") or [])
        assert referenced <= known, (name, sorted(referenced - known))
        for rule_id in (data.get("overrides") or {}):
            assert rule_id in BUILTIN_IDS or rule_id in extra_ids, (name, rule_id)
        # extra detector ids never shadow a built-in rule
        assert not (extra_ids & BUILTIN_IDS)
        assert validate_policy_data(data) == [], name


def test_strict_and_ci_only_reference_the_actual_warn_rules():
    actual_warn = {rule["id"] for rule in RULES["detectors"] if rule["action"] == "warn"}
    assert actual_warn == set(WARN_RULE_IDS)
    assert set(preset_policy("ci-only")["disabled"]) == actual_warn
    strict_overrides = preset_policy("strict")["overrides"]
    for rule_id in actual_warn:
        assert strict_overrides[rule_id]["action"] == "block"
    assert preset_policy("strict")["strict_warn"] is True
    assert preset_policy("strict")["budgets"]["session_usd"] == 1.0
    assert preset_policy("strict")["budgets"]["daily_usd"] == 5.0
    assert preset_policy("strict")["hook"]["warn_permission"] == "deny"


def test_fintech_kr_covers_pii_and_korean_bank_account():
    policy = preset_policy("fintech-kr")
    extra = policy["extra_detectors"]
    assert [raw["id"] for raw in extra] == ["pii.kr_bank_account"]
    assert extra[0]["category"] == "pii"
    assert extra[0]["action"] == "block"
    for rule_id in ("pii.kr_rrn", "pii.credit_card", "pii.kr_business_no", "pii.kr_phone"):
        assert policy["overrides"][rule_id]["action"] == "block"
    assert policy["overrides"]["pii.email"]["action"] == "warn"
    for rule_id in ("secret.generic_assignment", "secret.env_plaintext", "secret.jwt"):
        assert policy["overrides"][rule_id]["action"] == "block"
    for rule_id in ("sql.alter_drop_column", "sql.grant_all", "sql.user_and_password", "sql.union_select"):
        assert policy["overrides"][rule_id]["action"] == "block"


# ---------------------------------------------------------------------------
# engine behaviour per preset
def test_balanced_blocks_secrets_and_commands_but_warns_on_pii():
    engine = engine_for("balanced")
    assert engine.scan_text("AKIAIOSFODNN7EXAMPLE").decision == "block"
    assert engine.scan_command("rm -rf /").decision == "block"
    assert engine.scan_text("900101-1234567").decision == "warn"
    assert engine.scan_text("card 4111 1111 1111 1111").decision == "warn"
    assert engine.scan_command("git push --force origin main").decision == "warn"


def test_strict_promotes_every_warn_to_block():
    engine = engine_for("strict")
    assert engine.scan_command("git push --force origin main").decision == "block"
    assert engine.scan_text("mail me at dev@example.com").decision == "block"
    assert engine.scan_sql("SELECT * FROM a UNION SELECT * FROM b;").decision == "block"
    assert engine.scan_command("rm -rf ./build").decision == "block"


def test_ci_only_blocks_secrets_and_fatal_sql_and_silences_warning_noise():
    engine = engine_for("ci-only")
    assert engine.scan_text("AKIAIOSFODNN7EXAMPLE").decision == "block"
    assert engine.scan_sql("DROP TABLE users;").decision == "block"
    assert engine.scan_sql("DELETE FROM customers;").decision == "block"
    assert engine.scan_command("rm -rf /").decision == "block"
    # warning-level noise is switched off
    assert engine.scan_text("dev@example.com").decision == "allow"
    assert engine.scan_command("git push --force origin main").decision == "allow"
    assert engine.scan_sql("SELECT * FROM a UNION SELECT * FROM b;").decision == "allow"
    # the entropy heuristic is off as well
    assert engine.scan_text("aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW").decision == "allow"
    # scoped statements still pass
    assert engine.scan_sql("DELETE FROM customers WHERE id = 7;").decision == "allow"


def test_fintech_kr_blocks_korean_pii_and_every_sql_rule():
    engine = engine_for("fintech-kr")
    rrn = engine.scan_text("주민번호 900101-1234567")
    assert rrn.decision == "block"
    assert "pii.kr_rrn" in rrn.rule_ids
    card = engine.scan_text("카드 4111 1111 1111 1111")
    assert card.decision == "block"
    assert "pii.credit_card" in card.rule_ids
    bank = engine.scan_text("계좌 110-123-456789 로 입금")
    assert bank.decision == "block"
    assert "pii.kr_bank_account" in bank.rule_ids
    for sample in ("123456-01-234567", "3333-01-2345678", "123-123456-12345", "1234-123-456789"):
        result = engine.scan_text(f"account {sample}")
        assert result.decision == "block", sample
        assert "pii.kr_bank_account" in result.rule_ids, sample
    # business registration numbers / phones / dates are not misread as bank accounts
    business = engine.scan_text("사업자번호 123-45-67890")
    assert "pii.kr_business_no" in business.rule_ids
    assert "pii.kr_bank_account" not in business.rule_ids
    assert business.decision == "block"
    phone = engine.scan_text("연락처 010-1234-5678")
    assert "pii.kr_phone" in phone.rule_ids
    assert "pii.kr_bank_account" not in phone.rule_ids
    assert phone.decision == "block"
    date = engine.scan_text("기준일 2026-12-20")
    assert "pii.kr_bank_account" not in date.rule_ids
    # email stays a warning
    email = engine.scan_text("contact dev@example.com")
    assert email.decision == "warn"
    # every SQL warning now blocks
    assert engine.scan_sql("SELECT * FROM a UNION SELECT * FROM b;").decision == "block"
    assert engine.scan_sql("GRANT ALL PRIVILEGES ON db.* TO u;").decision == "block"
    assert engine.scan_sql("ALTER TABLE users DROP COLUMN email;").decision == "block"
    assert engine.scan_command("git push --force origin main").decision == "block"
    assert engine.scan_sql("DELETE FROM customers WHERE id = 7;").decision == "allow"


# ---------------------------------------------------------------------------
# policy init / validate
def test_policy_init_writes_policy_that_the_cli_loads(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["policy", "init", "--preset", "strict"], capsys)
    assert code == 0
    target = tmp_path / ".agentguard.json"
    assert target.exists()
    assert "preset: strict" in out
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["strict_warn"] is True
    loaded = Policy.load(target)
    engine = GuardEngine(loaded.ruleset())
    assert engine.scan_command("git push --force origin main").decision == "block"


def test_policy_init_dry_run_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["policy", "init", "--preset", "fintech-kr", "--dry-run"], capsys)
    assert code == 0
    assert "dry run" in out
    assert "pii.kr_bank_account" in out
    assert not (tmp_path / ".agentguard.json").exists()


def test_policy_init_keeps_existing_and_force_backs_up(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    target = tmp_path / ".agentguard.json"
    target.write_text(json.dumps({"version": 1, "strict_warn": False}), encoding="utf-8")
    code, out, _ = run(["policy", "init", "--preset", "ci-only"], capsys)
    assert code == 0
    assert "already exists" in out
    assert json.loads(target.read_text(encoding="utf-8")) == {"version": 1, "strict_warn": False}

    code, out, _ = run(["policy", "init", "--preset", "ci-only", "--force"], capsys)
    assert code == 0
    assert "policy written" in out
    assert target.with_suffix(".json.bak").exists()
    assert json.loads(target.with_suffix(".json.bak").read_text(encoding="utf-8"))["strict_warn"] is False
    data = json.loads(target.read_text(encoding="utf-8"))
    assert "pii.email" in data["disabled"]


def test_policy_init_custom_out_path(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "config" / "guard.json"
    code, out, _ = run(["policy", "init", "--preset", "balanced", "--out", str(custom)], capsys)
    assert code == 0
    assert custom.exists()
    assert json.loads(custom.read_text(encoding="utf-8"))["overrides"]["pii.kr_rrn"]["action"] == "warn"


def test_policy_init_unknown_preset_exits_1(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, _, err = run(["policy", "init", "--preset", "nope"], capsys)
    assert code == 1
    assert "unknown preset" in err
    assert not (tmp_path / ".agentguard.json").exists()


def test_policy_validate_accepts_every_preset_and_example(tmp_path, capsys):
    code, out, _ = run(["policy", "validate", str(TEMPLATE_JSON)], capsys)
    assert code == 0, out
    assert "valid AgentGuard policy" in out
    for name in PRESETS:
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(preset_policy(name)), encoding="utf-8")
        code, out, _ = run(["policy", "validate", str(path)], capsys)
        assert code == 0, (name, out)


def test_policy_validate_uses_project_policy_by_default(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, _, err = run(["policy", "validate"], capsys)
    assert code == 1
    assert "no policy file found" in err
    (tmp_path / ".agentguard.json").write_text(json.dumps(preset_policy("balanced")), encoding="utf-8")
    code, out, _ = run(["policy", "validate"], capsys)
    assert code == 0
    assert str(tmp_path / ".agentguard.json") in out


def test_policy_validate_rejects_bad_json_and_bad_fields(tmp_path, capsys):
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not json", encoding="utf-8")
    code, _, err = run(["policy", "validate", str(bad_json)], capsys)
    assert code == 1
    assert "invalid JSON" in err

    cases = {
        "unknown rule": {"overrides": {"no.such_rule": {"action": "block"}}},
        "bad action": {"overrides": {"pii.email": {"action": "deny"}}},
        "bad severity": {"overrides": {"pii.email": {"severity": "urgent"}}},
        "unknown top key": {"budget": {"session_usd": 1}},
        "bad disabled id": {"disabled": ["cmd.make_coffee"]},
        "negative budget": {"budgets": {"session_usd": -1}},
        "bad warn_at": {"budgets": {"warn_at": 1.5}},
        "non numeric daily": {"budgets": {"daily_usd": "ten"}},
        "bad hook permission": {"hook": {"warn_permission": "maybe"}},
        "bad allowlist regex": {"allowlist": ["("]},
        "bad extra detector regex": {
            "extra_detectors": [
                {
                    "id": "custom.x",
                    "name": "x",
                    "category": "secret",
                    "context": "text",
                    "severity": "high",
                    "action": "block",
                    "regex": "(",
                    "message": "x",
                }
            ]
        },
        "extra collides builtin": {
            "extra_detectors": [
                {
                    "id": "pii.email",
                    "name": "x",
                    "category": "pii",
                    "context": "text",
                    "severity": "high",
                    "action": "block",
                    "regex": "x",
                    "message": "x",
                }
            ]
        },
    }
    for label, payload in cases.items():
        path = tmp_path / "bad.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        code, _, err = run(["policy", "validate", str(path)], capsys)
        assert code == 1, label
        assert "error(s)" in err, label


def test_validate_policy_data_catches_each_problem_type():
    errors = validate_policy_data({"overrides": {"pii.email": {"action": "nope", "severity": "huge"}}})
    joined = "\n".join(errors)
    assert "overrides.pii.email.action" in joined
    assert "overrides.pii.email.severity" in joined
    assert validate_policy_data([]) == ["policy root must be a JSON object"]
    assert validate_policy_data({"budgets": {"warn_at": 0}}) != []


def test_init_policy_preset_and_default_template(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["init", "--policy", "--preset", "ci-only"], capsys)
    assert code == 0
    assert "preset: ci-only" in out
    data = json.loads((tmp_path / ".agentguard.json").read_text(encoding="utf-8"))
    assert "pii.email" in data["disabled"]

    (tmp_path / ".agentguard.json").unlink()
    code, out, _ = run(["init", "--policy", "--force"], capsys)
    assert code == 0
    starter = json.loads((tmp_path / ".agentguard.json").read_text(encoding="utf-8"))
    assert starter["budgets"]["session_usd"] == 2.0
    assert starter["disabled"] == []
    assert "extra_detectors" in starter


def test_init_policy_with_unknown_preset_exits_1(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, _, err = run(["init", "--policy", "--preset", "nope"], capsys)
    assert code == 1
    assert "unknown preset" in err
    assert not (tmp_path / ".agentguard.json").exists()
