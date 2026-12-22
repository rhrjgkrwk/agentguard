"""Tests for ``agentguard doctor`` — the one-command environment diagnosis."""

import json
from pathlib import Path

from agentguard import __version__
from agentguard.cli import main
from agentguard.doctor import run_checks, summarize
from agentguard.onboarding import claude_hook_entry


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def healthy_project(tmp_path: Path, monkeypatch):
    """A project where every check should PASS."""
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    write(claude_dir / "settings.json", json.dumps({"hooks": {"PreToolUse": [claude_hook_entry()]}}))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))

    write(
        tmp_path / ".cursor" / "mcp.json",
        json.dumps({"mcpServers": {"github": {"command": "agentguard", "args": ["mcp", "--", "npx", "-y", "srv"]}}}),
    )
    write(tmp_path / ".agentguard.json", json.dumps({"version": 1, "budgets": {"session_usd": 2.0, "daily_usd": 10.0}}))
    write(
        tmp_path / ".github" / "workflows" / "agentguard.yml",
        "name: agentguard\njobs:\n  guard:\n    steps:\n"
        f"      - uses: rhrjgkrwk/agentguard@v{__version__}\n"
        "      - run: agentguard policy validate .agentguard.json\n",
    )
    write(
        tmp_path / ".pre-commit-config.yaml",
        "repos:\n"
        "  - repo: https://github.com/rhrjgkrwk/agentguard\n"
        f"    rev: v{__version__}\n"
        "    hooks:\n"
        "      - id: agentguard-staged\n"
        "      - id: agentguard-policy\n",
    )
    home = tmp_path / "agentguard-home"
    write(
        home / "audit.jsonl",
        json.dumps({"ts": "2026-12-21T10:00:00+09:00", "v": 1, "event": "scan", "decision": "block", "rules": ["secret.aws_access_key_id"]})
        + "\n"
        + json.dumps({"ts": "2026-12-21T10:01:00+09:00", "v": 1, "event": "scan", "decision": "allow"})
        + "\n",
    )
    return home


def test_healthy_project_all_pass_and_exit_zero(tmp_path, monkeypatch, capsys):
    healthy_project(tmp_path, monkeypatch)
    code, out, err = run(["doctor"], capsys)
    assert code == 0
    assert err == ""
    assert "AgentGuard " + __version__ + " · doctor" in out
    assert "8 pass · 0 warn · 0 fail — exit 0" in out
    assert "[PASS] AgentGuard & Python" in out
    assert "[PASS] Claude Code hook" in out
    assert "[PASS] Cursor MCP config" in out
    assert "[PASS] Policy file" in out
    assert "[PASS] Audit log" in out and "2 event(s)" in out
    assert "[PASS] GitHub Actions workflow" in out and "policy validate step: yes" in out
    assert "[PASS] pre-commit config" in out and "agentguard-staged, agentguard-policy" in out
    assert "[PASS] SpendGuard budgets" in out
    assert "fix:" not in out


def test_healthy_project_json_payload(tmp_path, monkeypatch, capsys):
    healthy_project(tmp_path, monkeypatch)
    code, out, _ = run(["doctor", "--json"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert payload["tool"] == "agentguard"
    assert payload["version"] == __version__
    assert payload["ok"] is True
    assert payload["exit_code"] == 0
    assert payload["summary"] == {"pass": 8, "warn": 0, "fail": 0}
    assert [check["id"] for check in payload["checks"]] == [
        "version",
        "claude_hook",
        "cursor_mcp",
        "policy",
        "audit_log",
        "workflow",
        "pre_commit",
        "spend_budget",
    ]
    assert all(check["status"] == "PASS" for check in payload["checks"])


def test_fresh_environment_warns_with_fix_commands_and_exits_zero(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    code, out, _ = run(["doctor"], capsys)
    assert code == 0
    checks = {check.id: check for check in run_checks(cwd=tmp_path, home=tmp_path / "agentguard-home", settings_path=tmp_path / "claude-config" / "settings.json")}
    assert checks["claude_hook"].status == "WARN"
    assert checks["claude_hook"].fix == "agentguard init --claude"
    assert checks["cursor_mcp"].status == "PASS"  # no .cursor/mcp.json -> nothing to wrap
    assert checks["policy"].status == "WARN"
    assert "agentguard policy init --preset balanced" in checks["policy"].fix
    assert checks["audit_log"].status == "PASS"
    assert "0 events" in checks["audit_log"].detail
    assert checks["workflow"].status == "WARN"
    assert checks["workflow"].fix == "agentguard init --github-action"
    assert checks["pre_commit"].status == "WARN"
    assert checks["pre_commit"].fix == "agentguard init --pre-commit"
    assert checks["spend_budget"].status == "PASS"
    assert "shipped defaults" in checks["spend_budget"].detail
    assert "WARN] Claude Code hook" in out
    assert "fix: agentguard init --claude" in out
    assert "— exit 0" in out


def test_invalid_claude_settings_fails_with_exit_1(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    settings = tmp_path / "settings.json"
    settings.write_text("{not json", encoding="utf-8")
    code, out, _ = run(["doctor", "--settings-path", str(settings)], capsys)
    assert code == 1
    assert "[FAIL] Claude Code hook" in out
    assert "not readable JSON" in out
    assert "exit 1" in out


def test_claude_hook_missing_is_warn_even_when_other_hooks_exist(tmp_path, capsys):
    settings = tmp_path / "settings.json"
    settings.write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my.sh"}]}]}}),
        encoding="utf-8",
    )
    checks = run_checks(settings_path=settings, cwd=tmp_path, home=tmp_path / "home")
    hook = next(check for check in checks if check.id == "claude_hook")
    assert hook.status == "WARN"
    assert "1 other PreToolUse entry kept" in hook.detail


def test_cursor_unwrapped_server_warns_and_invalid_json_fails(tmp_path, capsys):
    mcp = tmp_path / ".cursor" / "mcp.json"
    write(mcp, json.dumps({"mcpServers": {"github": {"command": "npx", "args": ["-y", "srv"]}}}))
    checks = run_checks(cursor_path=mcp, cwd=tmp_path, home=tmp_path / "home")
    cursor = next(check for check in checks if check.id == "cursor_mcp")
    assert cursor.status == "WARN"
    assert "not wrapped: github" in cursor.detail
    assert cursor.fix == "agentguard init --cursor"

    write(mcp, json.dumps({"mcpServers": {"remote": {"url": "https://example.com/mcp"}}}))
    checks = run_checks(cursor_path=mcp, cwd=tmp_path, home=tmp_path / "home")
    cursor = next(check for check in checks if check.id == "cursor_mcp")
    assert cursor.status == "PASS"
    assert "remote/url-only" in cursor.detail

    write(mcp, "{broken")
    code, out, _ = run(["doctor", "--cursor-path", str(mcp)], capsys)
    assert code == 1
    assert "[FAIL] Cursor MCP config" in out


def test_invalid_policy_fails_and_exit_code_is_1(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / ".agentguard.json", json.dumps({"overrides": {"pii.mail": {"action": "block"}}}))
    code, out, _ = run(["doctor"], capsys)
    assert code == 1
    assert "[FAIL] Policy file" in out
    assert "unknown rule id" in out
    assert "fix: agentguard policy validate" in out


def test_explicit_policy_path_missing_fails(tmp_path, capsys):
    missing = tmp_path / "nope.json"
    code, out, _ = run(["doctor", "--policy-path", str(missing)], capsys)
    assert code == 1
    assert "[FAIL] Policy file" in out
    assert "policy file not found" in out


def test_policy_budgets_are_read_from_policy(tmp_path, capsys):
    policy = tmp_path / ".agentguard.json"
    write(policy, json.dumps({"version": 1, "budgets": {"session_usd": 1.5, "daily_usd": 8.0, "warn_at": 0.6}}))
    checks = run_checks(policy_path=policy, cwd=tmp_path, home=tmp_path / "home")
    spend = next(check for check in checks if check.id == "spend_budget")
    assert spend.status == "PASS"
    assert "session $1.50" in spend.detail and "daily $8.00" in spend.detail and "60%" in spend.detail
    assert str(policy) in spend.detail


def test_zero_budget_warns(tmp_path, capsys):
    policy = tmp_path / ".agentguard.json"
    write(policy, json.dumps({"version": 1, "budgets": {"session_usd": 0, "daily_usd": 10.0}}))
    checks = run_checks(policy_path=policy, cwd=tmp_path, home=tmp_path / "home")
    spend = next(check for check in checks if check.id == "spend_budget")
    assert spend.status == "WARN"
    assert "0 means no cap" in spend.detail
    assert spend.fix == "agentguard spend budget --session 2 --daily 10"


def test_unwritable_audit_log_fails(tmp_path, monkeypatch, capsys):
    import agentguard.doctor as doctor_module

    home = tmp_path / "home"
    write(home / "audit.jsonl", '{"ts":"2026-12-21T10:00:00+09:00","event":"scan"}\n')
    real_access = doctor_module.os.access

    def fake_access(path, mode):
        if str(path).endswith("audit.jsonl"):
            return False
        return real_access(path, mode)

    monkeypatch.setattr(doctor_module.os, "access", fake_access)
    checks = run_checks(cwd=tmp_path, home=home, settings_path=tmp_path / "s.json")
    audit = next(check for check in checks if check.id == "audit_log")
    assert audit.status == "FAIL"
    assert "not writable" in audit.detail
    assert audit.fix.startswith("chmod u+w")


def test_unwritable_home_when_audit_log_missing_fails(tmp_path, monkeypatch):
    import agentguard.doctor as doctor_module

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(doctor_module.os, "access", lambda path, mode: False)
    checks = run_checks(cwd=tmp_path, home=home, settings_path=tmp_path / "s.json")
    audit = next(check for check in checks if check.id == "audit_log")
    assert audit.status == "FAIL"
    assert "cannot create" in audit.detail


def test_workflow_warns_when_unpinned_or_older_or_foreign(tmp_path, capsys):
    workflow = tmp_path / "agentguard.yml"

    write(workflow, "steps:\n  - uses: rhrjgkrwk/agentguard@main\n")
    checks = run_checks(workflow_path=workflow, cwd=tmp_path, home=tmp_path / "home")
    flow = next(check for check in checks if check.id == "workflow")
    assert flow.status == "WARN"
    assert "pin a release tag" in flow.detail
    assert f"@{'v' + __version__}" in flow.fix

    write(workflow, "steps:\n  - uses: rhrjgkrwk/agentguard@v0.1.0\n")
    checks = run_checks(workflow_path=workflow, cwd=tmp_path, home=tmp_path / "home")
    flow = next(check for check in checks if check.id == "workflow")
    assert flow.status == "WARN"
    assert "latest is v" + __version__ in flow.detail
    assert "policy validate step: no" in flow.detail

    write(workflow, "name: ci\njobs: {}\n")
    checks = run_checks(workflow_path=workflow, cwd=tmp_path, home=tmp_path / "home")
    flow = next(check for check in checks if check.id == "workflow")
    assert flow.status == "WARN"
    assert "does not reference rhrjgkrwk/agentguard" in flow.detail


def test_workflow_init_then_doctor_reports_pass(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    code, _, _ = run(["init", "--github-action", "--target", "github-action"], capsys)
    assert code == 0
    code, out, _ = run(["doctor"], capsys)
    assert code == 0
    assert "[PASS] GitHub Actions workflow" in out
    assert f"rhrjgkrwk/agentguard@v{__version__}" in out
    assert "policy validate step: yes" in out


def test_summarize_counts():
    checks = run_checks(cwd=Path("/nonexistent-dir-for-doctor-test"), home=Path("/nonexistent-home-for-doctor-test"))
    summary = summarize(checks)
    assert set(summary) == {"pass", "warn", "fail"}
    assert summary["pass"] + summary["warn"] + summary["fail"] == 8


# ---------------------------------------------------------------------------
# pre_commit check
def test_pre_commit_check_pass_warn_and_rev(tmp_path):
    config = tmp_path / ".pre-commit-config.yaml"
    checks = run_checks(cwd=tmp_path, home=tmp_path / "home", pre_commit_path=config)
    pre = next(check for check in checks if check.id == "pre_commit")
    assert pre.status == "WARN"
    assert pre.fix == "agentguard init --pre-commit"

    write(config, "repos:\n  - repo: https://github.com/pre-commit/pre-commit-hooks\n    rev: v4.6.0\n")
    checks = run_checks(cwd=tmp_path, home=tmp_path / "home", pre_commit_path=config)
    pre = next(check for check in checks if check.id == "pre_commit")
    assert pre.status == "WARN"
    assert "no rhrjgkrwk/agentguard hooks" in pre.detail

    write(
        config,
        "repos:\n  - repo: https://github.com/rhrjgkrwk/agentguard\n    rev: v0.6.0\n    hooks:\n"
        "      - id: agentguard-staged\n      - id: agentguard-policy\n",
    )
    checks = run_checks(cwd=tmp_path, home=tmp_path / "home", pre_commit_path=config)
    pre = next(check for check in checks if check.id == "pre_commit")
    assert pre.status == "PASS"
    assert "agentguard-staged, agentguard-policy" in pre.detail
    assert "rev: v0.6.0" in pre.detail


# ---------------------------------------------------------------------------
# doctor --fix
def snapshot_tree(root: Path) -> dict:
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            files[str(path.relative_to(root))] = path.read_bytes()
    return files


def test_fix_dry_run_plans_everything_and_writes_zero_files(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    before = snapshot_tree(tmp_path)

    code, out, _ = run(["doctor", "--fix", "--dry-run"], capsys)
    assert code == 0
    assert "doctor --fix · dry run" in out
    assert "before: 4 pass · 4 warn · 0 fail" in out
    assert "fixes planned (4):" in out
    assert "[plan]   claude_hook:" in out
    assert "[plan]   policy:" in out
    assert "[plan]   workflow:" in out
    assert "[plan]   pre_commit:" in out
    assert "before → after: 4 pass · 4 warn · 0 fail → 4 pass · 4 warn · 0 fail" in out
    assert snapshot_tree(tmp_path) == before
    assert not (tmp_path / ".agentguard.json").exists()
    assert not (tmp_path / ".github").exists()
    assert not (tmp_path / ".pre-commit-config.yaml").exists()
    assert not (tmp_path / "claude-config").exists()


def test_fix_dry_run_json_has_before_after_and_planned_fixes(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    code, out, _ = run(["doctor", "--fix", "--dry-run", "--json"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert payload["dry_run"] is True
    assert payload["before"]["summary"] == {"pass": 4, "warn": 4, "fail": 0}
    assert payload["after"]["summary"] == {"pass": 4, "warn": 4, "fail": 0}
    assert payload["summary"] == payload["after"]["summary"]
    applied = {item["check"]: item for item in payload["fixes_applied"]}
    assert set(applied) == {"claude_hook", "policy", "workflow", "pre_commit"}
    assert all(item["status"] == "would-apply" for item in applied.values())
    assert payload["fixes_skipped"] == []
    assert not (tmp_path / ".agentguard.json").exists()
    assert not (tmp_path / "claude-config").exists()


def test_fix_applies_every_warn_fix_and_reruns_to_all_pass(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))

    code, out, _ = run(["doctor", "--fix"], capsys)
    assert code == 0
    assert "fixes applied (4):" in out
    assert "[ok]   claude_hook:" in out
    assert "[ok]   policy:" in out
    assert "[ok]   workflow:" in out
    assert "[ok]   pre_commit:" in out
    assert "after:" in out
    assert "8 pass · 0 warn · 0 fail — exit 0" in out
    assert "before → after: 4 pass · 4 warn · 0 fail → 8 pass · 0 warn · 0 fail" in out

    settings = json.loads((claude_dir / "settings.json").read_text(encoding="utf-8"))
    assert "agentguard hook claude" in json.dumps(settings)
    policy = json.loads((tmp_path / ".agentguard.json").read_text(encoding="utf-8"))
    assert policy["version"] == 1
    assert "overrides" in policy
    assert policy["budgets"]["session_usd"] == 2.0
    assert "balanced" in policy.get("_comment", "")
    workflow = (tmp_path / ".github" / "workflows" / "agentguard.yml").read_text(encoding="utf-8")
    assert f"uses: rhrjgkrwk/agentguard@v{__version__}" in workflow
    assert "agentguard policy validate .agentguard.json" in workflow
    pre_commit = (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert "agentguard-staged" in pre_commit and "agentguard-policy" in pre_commit

    # A second --fix is a no-op: no fixes applied, every check stays PASS.
    code, out, _ = run(["doctor", "--fix"], capsys)
    assert code == 0
    assert "fixes applied" not in out
    assert "8 pass · 0 warn · 0 fail — exit 0" in out


def test_fix_wraps_cursor_and_repins_main_or_old_workflow_with_backups(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    mcp = tmp_path / ".cursor" / "mcp.json"
    original_mcp = {
        "theme": "dark",
        "mcpServers": {"github": {"command": "npx", "args": ["-y", "srv"], "env": {"A": "b"}}},
    }
    write(mcp, json.dumps(original_mcp))
    workflow = tmp_path / ".github" / "workflows" / "agentguard.yml"
    original_workflow = "name: agentguard\nsteps:\n  - uses: rhrjgkrwk/agentguard@main\n"
    write(workflow, original_workflow)
    write(
        tmp_path / ".pre-commit-config.yaml",
        "repos:\n  - repo: https://github.com/rhrjgkrwk/agentguard\n    rev: v0.6.0\n    hooks:\n      - id: agentguard-staged\n",
    )

    code, out, _ = run(["doctor", "--fix"], capsys)
    assert code == 0
    assert "[ok]   cursor_mcp:" in out
    assert "[ok]   workflow:" in out
    assert f"@{'v' + __version__}" in out

    data = json.loads(mcp.read_text(encoding="utf-8"))
    assert data["theme"] == "dark"
    assert data["mcpServers"]["github"]["command"] == "agentguard"
    assert data["mcpServers"]["github"]["args"] == ["mcp", "--", "npx", "-y", "srv"]
    assert data["mcpServers"]["github"]["env"] == {"A": "b"}
    assert json.loads(mcp.with_suffix(".json.bak").read_text(encoding="utf-8")) == original_mcp

    updated_workflow = workflow.read_text(encoding="utf-8")
    assert f"uses: rhrjgkrwk/agentguard@v{__version__}" in updated_workflow
    assert "@main" not in updated_workflow
    assert workflow.with_suffix(".yml.bak").read_text(encoding="utf-8") == original_workflow

    # an old tag pin is also bumped in place
    workflow.write_text("steps:\n  - uses: rhrjgkrwk/agentguard@v0.4.0\n", encoding="utf-8")
    code, out, _ = run(["doctor", "--fix"], capsys)
    assert code == 0
    assert f"uses: rhrjgkrwk/agentguard@v{__version__}" in workflow.read_text(encoding="utf-8")
    assert "@v0.4.0" not in workflow.read_text(encoding="utf-8")


def test_fix_never_overwrites_broken_json_or_invalid_policy_and_reports_manual_fix(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))
    settings = claude_dir / "settings.json"
    write(settings, "{broken json")
    mcp = tmp_path / ".cursor" / "mcp.json"
    write(mcp, "{broken json")
    invalid_policy = "{\"overrides\": {\"pii.mail\": {\"action\": \"block\"}}}"
    write(tmp_path / ".agentguard.json", invalid_policy)
    before_settings = settings.read_text(encoding="utf-8")
    before_mcp = mcp.read_text(encoding="utf-8")

    code, out, _ = run(["doctor", "--fix"], capsys)
    assert code == 1  # FAILs remain -> exit 1
    assert "fixes skipped" in out
    assert "[skip]  claude_hook:" in out and "FAIL:" in out
    assert "[skip]  cursor_mcp:" in out and "FAIL:" in out
    assert "[skip]  policy:" in out
    assert "manual: fix or move" in out
    # broken files and the invalid policy are untouched
    assert settings.read_text(encoding="utf-8") == before_settings
    assert not settings.with_suffix(".json.bak").exists()
    assert mcp.read_text(encoding="utf-8") == before_mcp
    assert not mcp.with_suffix(".json.bak").exists()
    assert (tmp_path / ".agentguard.json").read_text(encoding="utf-8") == invalid_policy
    # the WARN fixes around them still applied
    assert (tmp_path / ".github" / "workflows" / "agentguard.yml").exists()
    assert (tmp_path / ".pre-commit-config.yaml").exists()

    code, out, _ = run(["doctor", "--fix", "--json"], capsys)
    assert code == 1
    payload = json.loads(out)
    skipped = {item["check"]: item for item in payload["fixes_skipped"]}
    assert skipped["claude_hook"]["status"] == "skipped"
    assert "not touched" in skipped["claude_hook"]["detail"]
    assert skipped["claude_hook"]["manual"]
    assert skipped["cursor_mcp"]["manual"].startswith("fix ")
    assert skipped["policy"]["manual"].startswith("agentguard policy validate")
    assert payload["after"]["summary"]["fail"] == 3
    assert payload["ok"] is False
    assert payload["exit_code"] == 1


def test_fix_skips_workflow_without_agentguard_reference_and_precommit_without_repos(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    workflow = tmp_path / ".github" / "workflows" / "agentguard.yml"
    foreign = "name: ci\njobs: {}\n"
    write(workflow, foreign)
    pre_commit = tmp_path / ".pre-commit-config.yaml"
    pre_commit.write_text("default_stages: [pre-commit]\n", encoding="utf-8")

    code, out, _ = run(["doctor", "--fix"], capsys)
    assert code == 0
    assert workflow.read_text(encoding="utf-8") == foreign
    assert pre_commit.read_text(encoding="utf-8") == "default_stages: [pre-commit]\n"
    assert "manual: agentguard init --pre-commit --force" in out
    assert "does not reference rhrjgkrwk/agentguard — left untouched" in out


def test_fix_json_reports_applied_fixes_and_before_after_states(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    code, out, _ = run(["doctor", "--fix", "--json"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert payload["dry_run"] is False
    assert payload["before"]["summary"] == {"pass": 4, "warn": 4, "fail": 0}
    assert payload["after"]["summary"] == {"pass": 8, "warn": 0, "fail": 0}
    assert payload["summary"] == {"pass": 8, "warn": 0, "fail": 0}
    assert payload["ok"] is True
    assert payload["exit_code"] == 0
    assert [item["check"] for item in payload["fixes_applied"]] == [
        "claude_hook",
        "policy",
        "workflow",
        "pre_commit",
    ]
    assert all(item["status"] == "applied" for item in payload["fixes_applied"])
    assert payload["fixes_skipped"] == []
    assert [check["id"] for check in payload["checks"]] == [
        "version",
        "claude_hook",
        "cursor_mcp",
        "policy",
        "audit_log",
        "workflow",
        "pre_commit",
        "spend_budget",
    ]


def test_fix_leaves_unwritable_audit_log_alone_and_exits_one(tmp_path, monkeypatch, capsys):
    import agentguard.doctor as doctor_module

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    home = tmp_path / "agentguard-home"
    write(home / "audit.jsonl", '{"ts":"2026-12-22T10:00:00+09:00","event":"scan"}\n')
    real_access = doctor_module.os.access

    def fake_access(path, mode):
        if str(path).endswith("audit.jsonl"):
            return False
        return real_access(path, mode)

    monkeypatch.setattr(doctor_module.os, "access", fake_access)
    code, out, _ = run(["doctor", "--fix", "--json"], capsys)
    assert code == 1
    payload = json.loads(out)
    skipped = {item["check"]: item for item in payload["fixes_skipped"]}
    assert "audit_log" in skipped
    assert "FAIL:" in skipped["audit_log"]["detail"]
    assert skipped["audit_log"]["manual"].startswith("chmod u+w")
    assert payload["after"]["summary"]["fail"] == 1
