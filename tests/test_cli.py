import io
import json
from pathlib import Path

import pytest

from agentguard.cli import main


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_check_command_blocks(capsys):
    code, out, _ = run(["check", "-c", "rm -rf /"], capsys)
    assert code == 2
    assert "BLOCK" in out


def test_check_sql_blocks(capsys):
    code, out, _ = run(["check", "-s", "DROP TABLE users;"], capsys)
    assert code == 2
    assert "sql.drop" in out


def test_check_text_json(capsys):
    code, out, _ = run(["check", "-t", "AKIAIOSFODNN7EXAMPLE", "--json"], capsys)
    assert code == 2
    payload = json.loads(out)
    assert payload["decision"] == "block"
    assert payload["findings"][0]["rule_id"] == "secret.aws_access_key_id"


def test_check_warn_is_zero_unless_strict(capsys):
    code, _, _ = run(["check", "-c", "git push --force origin main"], capsys)
    assert code == 0
    strict_code, _, _ = run(["check", "-c", "git push --force origin main", "--strict-warn"], capsys)
    assert strict_code == 2


def test_scan_file(tmp_path, capsys):
    target = tmp_path / "config.env"
    target.write_text("API_KEY=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    code, out, _ = run(["scan", str(target), "--redact"], capsys)
    assert code == 2
    assert "AKIAIOSFODNN7EXAMPLE" not in out


def test_scan_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("nothing to see"))
    code, out, _ = run(["scan"], capsys)
    assert code == 0
    assert "ALLOW" in out


def test_run_executes_clean_command(capfd):
    code = main(["run", "--", "echo", "hello-agentguard"])
    out, _ = capfd.readouterr()
    assert code == 0
    assert "hello-agentguard" in out


def test_run_refuses_destructive_command(tmp_path, capsys):
    victim = tmp_path / "keep.txt"
    victim.write_text("important", encoding="utf-8")
    code, _, err = run(["run", "--", "rm", "-rf", "/"], capsys)
    assert code == 2
    assert "blocked" in err


def test_run_reports_missing_binary(capsys):
    code, _, err = run(["run", "--", "definitely-not-a-real-binary-xyz"], capsys)
    assert code == 127
    assert "not found" in err


def test_spend_charge_and_status(capsys):
    code, out, _ = run(
        ["spend", "charge", "--model", "claude-sonnet-4-5", "--input", "1000", "--output", "500", "--json"],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["cost_usd"] == 0.0105
    status_code, status_out, _ = run(["spend", "status", "--json"], capsys)
    assert status_code == 0
    assert json.loads(status_out)["session_usd"] == 0.0105


def test_spend_charge_blocks_over_budget(tmp_path, capsys):
    home = Path(__import__("os").environ["AGENTGUARD_HOME"])
    home.mkdir(parents=True, exist_ok=True)
    (home / "policy.json").write_text(json.dumps({"budgets": {"session_usd": 0.001, "daily_usd": 10}}), encoding="utf-8")
    code, out, _ = run(["spend", "charge", "--model", "claude-sonnet-4-5", "--input", "1000000"], capsys)
    assert code == 2
    assert "BLOCK" in out


def test_spend_budget_writes_policy(capsys):
    code, out, _ = run(["spend", "budget", "--session", "3.5", "--daily", "25"], capsys)
    assert code == 0
    home = Path(__import__("os").environ["AGENTGUARD_HOME"])
    policy = json.loads((home / "policy.json").read_text(encoding="utf-8"))
    assert policy["budgets"]["session_usd"] == 3.5
    assert policy["budgets"]["daily_usd"] == 25


def test_init_creates_policy(capsys):
    code, out, _ = run(["init"], capsys)
    assert code == 0
    home = Path(__import__("os").environ["AGENTGUARD_HOME"])
    assert (home / "policy.json").exists()
    assert "agentguard hook claude" in out


def test_init_does_not_overwrite_without_force(capsys):
    run(["init"], capsys)
    code, out, _ = run(["init"], capsys)
    assert code == 0
    assert "already exists" in out
    code, _, _ = run(["init", "--force"], capsys)
    assert code == 0


def test_init_merges_claude_settings(tmp_path, capsys):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"model": "opus"}), encoding="utf-8")
    code, out, _ = run(["init", "--claude-settings", str(settings)], capsys)
    assert code == 0
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert data["model"] == "opus"
    hooks = data["hooks"]["PreToolUse"]
    assert any("agentguard hook claude" in hook["hooks"][0]["command"] for hook in hooks)
    assert settings.with_suffix(".json.bak").exists()
    before = settings.read_text(encoding="utf-8")
    run(["init", "--claude-settings", str(settings)], capsys)
    assert settings.read_text(encoding="utf-8") == before


def test_rules_list_json(capsys):
    code, out, _ = run(["rules", "list", "--json"], capsys)
    assert code == 0
    rules = json.loads(out)
    assert len(rules) >= 50
    assert any(rule["id"] == "secret.aws_access_key_id" for rule in rules)


def test_rules_list_filters_by_context(capsys):
    run(["rules", "list", "--context", "sql", "--json"], capsys)
    code, out, _ = run(["rules", "list", "--context", "sql", "--json"], capsys)
    rules = json.loads(out)
    assert all(rule["context"] in ("sql", "any") for rule in rules)


def test_rules_show_and_unknown(capsys):
    code, out, _ = run(["rules", "show", "sql.drop"], capsys)
    assert code == 0
    assert json.loads(out)["regex"]
    code, out, _ = run(["rules", "show", "does.not.exist"], capsys)
    assert code == 1


def test_demo_runs(capsys):
    code, out, _ = run(["demo"], capsys)
    assert code == 0
    assert "blocked" in out


def test_audit_stats(capsys):
    run(["check", "-c", "rm -rf /"], capsys)
    code, out, _ = run(["audit", "stats"], capsys)
    assert code == 0
    stats = json.loads(out)
    assert stats["scans"] >= 1
    assert stats["blocks"] >= 1


def test_audit_tail(capsys):
    run(["check", "-c", "ls -la"], capsys)
    code, out, _ = run(["audit", "tail", "-n", "5"], capsys)
    assert code == 0
    assert "scan" in out


def test_hook_cli(monkeypatch, capsys):
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}, "session_id": "s1"})
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    code = main(["hook", "claude"])
    out = capsys.readouterr().out
    assert code == 2
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_hook_cli_rejects_bad_json(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    code = main(["hook", "claude"])
    assert code == 1


def test_version_flag():
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0


def test_mcp_requires_a_server_command(capsys):
    code = main(["mcp"])
    err = capsys.readouterr().err
    assert code == 1
    assert "no MCP server command" in err
