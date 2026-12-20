"""Tests for the one-command onboarding (``agentguard init``)."""

import json
from pathlib import Path

from agentguard.cli import main
from agentguard.engine import GuardEngine
from agentguard.policy import Policy, project_policy_path


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_dry_run_writes_nothing(tmp_path, monkeypatch, capsys, isolated_home):
    monkeypatch.chdir(tmp_path)
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"model": "opus"}), encoding="utf-8")
    before = settings.read_text(encoding="utf-8")

    code, out, _ = run(
        ["init", "--claude", "--settings-path", str(settings), "--policy", "--dry-run"],
        capsys,
    )

    assert code == 0
    assert "dry run" in out.lower()
    assert "would" in out
    assert "agentguard hook claude" in out
    assert settings.read_text(encoding="utf-8") == before
    assert not settings.with_suffix(".json.bak").exists()
    assert not (tmp_path / ".agentguard.json").exists()
    assert not (isolated_home / "policy.json").exists()


def test_claude_uses_claude_config_dir_when_set(tmp_path, monkeypatch, capsys):
    config_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config_dir))
    code, out, _ = run(["init", "--claude"], capsys)
    assert code == 0
    settings = config_dir / "settings.json"
    assert settings.exists()
    data = json.loads(settings.read_text(encoding="utf-8"))
    hooks = data["hooks"]["PreToolUse"]
    assert len(hooks) == 1
    assert hooks[0]["hooks"][0]["command"] == "agentguard hook claude"
    assert "Bash|Write|Edit" in hooks[0]["matcher"]


def test_claude_preserves_existing_settings_and_hooks(tmp_path, capsys):
    settings = tmp_path / "nested" / "settings.json"
    settings.parent.mkdir(parents=True)
    original = {
        "model": "sonnet",
        "permissions": {"allow": ["Bash(git status)"]},
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "my-own-hook.sh"}]}
            ],
            "PostToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "fmt.sh"}]}],
        },
    }
    settings.write_text(json.dumps(original), encoding="utf-8")

    code, out, _ = run(["init", "--claude", "--settings-path", str(settings)], capsys)
    assert code == 0
    assert "merged" in out
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert data["model"] == "sonnet"
    assert data["permissions"] == original["permissions"]
    assert data["hooks"]["PostToolUse"] == original["hooks"]["PostToolUse"]
    pre = data["hooks"]["PreToolUse"]
    assert len(pre) == 2
    assert pre[0] == original["hooks"]["PreToolUse"][0]
    assert "agentguard hook claude" in json.dumps(pre[1])
    backup = settings.with_suffix(".json.bak")
    assert backup.exists()
    assert json.loads(backup.read_text(encoding="utf-8")) == original

    # Running again is a no-op and does not duplicate the hook.
    snapshot = settings.read_text(encoding="utf-8")
    code, out, _ = run(["init", "--claude", "--settings-path", str(settings)], capsys)
    assert code == 0
    assert "already present" in out
    assert settings.read_text(encoding="utf-8") == snapshot
    assert len(json.loads(snapshot)["hooks"]["PreToolUse"]) == 2


def test_unreadable_settings_are_backed_up_not_destroyed(tmp_path, capsys):
    settings = tmp_path / "settings.json"
    settings.write_text("{not valid json", encoding="utf-8")
    code, out, _ = run(["init", "--claude", "--settings-path", str(settings)], capsys)
    assert code == 0
    assert settings.with_suffix(".json.bak").read_text(encoding="utf-8") == "{not valid json"
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert "agentguard hook claude" in json.dumps(data)


def test_weird_hook_shapes_do_not_crash(tmp_path, capsys):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"hooks": {"PreToolUse": "oops"}}), encoding="utf-8")
    code, _, _ = run(["init", "--claude", "--settings-path", str(settings)], capsys)
    assert code == 0
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert any("agentguard hook claude" in json.dumps(entry) for entry in data["hooks"]["PreToolUse"])


def test_policy_flag_writes_project_policy_and_is_loaded(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["init", "--policy"], capsys)
    assert code == 0
    project = tmp_path / ".agentguard.json"
    assert project.exists()
    data = json.loads(project.read_text(encoding="utf-8"))
    assert data["budgets"]["session_usd"] == 2.0

    # The project policy in the working directory is picked up without --policy.
    data["disabled"] = ["secret.aws_access_key_id"]
    project.write_text(json.dumps(data), encoding="utf-8")
    loaded = Policy.load()
    assert loaded.path == project_path(project)
    engine = GuardEngine(loaded.ruleset())
    scan = engine.scan_text("AWS_KEY=AKIAIOSFODNN7EXAMPLE")
    assert scan.decision != "block"
    assert "secret.aws_access_key_id" not in scan.rule_ids

    # A second init keeps the file; --force overwrites it.
    code, out, _ = run(["init", "--policy"], capsys)
    assert code == 0
    assert "already exists" in out
    assert json.loads(project.read_text(encoding="utf-8"))["disabled"] == ["secret.aws_access_key_id"]
    code, out, _ = run(["init", "--policy", "--force"], capsys)
    assert code == 0
    assert json.loads(project.read_text(encoding="utf-8"))["disabled"] == []


def project_path(path: Path) -> Path:
    assert path == project_policy_path(path.parent)
    return path


def test_legacy_claude_settings_flag_still_works(tmp_path, capsys):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"model": "opus"}), encoding="utf-8")
    code, out, _ = run(["init", "--claude-settings", str(settings)], capsys)
    assert code == 0
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert any("agentguard hook claude" in json.dumps(entry) for entry in data["hooks"]["PreToolUse"])


def test_global_policy_path_is_not_swallowed_by_init_flag(tmp_path, capsys):
    custom = tmp_path / "custom-policy.json"
    code, out, _ = run(["--policy", str(custom), "init"], capsys)
    assert code == 0
    assert custom.exists()
    assert "policy written" in out


# ---------------------------------------------------------------------------
# Cursor MCP config (agentguard init --cursor / --target)
def test_cursor_dry_run_plans_wrap_and_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mcp = tmp_path / ".cursor" / "mcp.json"
    mcp.parent.mkdir(parents=True)
    original = {
        "mcpServers": {
            "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}
        }
    }
    mcp.write_text(json.dumps(original), encoding="utf-8")

    code, out, _ = run(["init", "--cursor", "--dry-run"], capsys)
    assert code == 0
    assert "would update" in out
    assert "wrap 1 server(s)" in out
    assert "agent" + "guard mcp -- <command>" in out
    assert mcp.read_text(encoding="utf-8") == json.dumps(original)
    assert not mcp.with_suffix(".json.bak").exists()


def test_cursor_wraps_servers_preserves_env_and_backup(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mcp = tmp_path / ".cursor" / "mcp.json"
    mcp.parent.mkdir(parents=True)
    original = {
        "theme": "dark",
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"},
            },
            "postgres": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/app"],
                "cwd": "/tmp",
            },
            "remote": {"url": "https://example.com/mcp"},
        },
    }
    mcp.write_text(json.dumps(original), encoding="utf-8")

    code, out, _ = run(["init", "--cursor"], capsys)
    assert code == 0
    assert "Cursor MCP config updated" in out
    assert "wrapped: github, postgres" in out

    data = json.loads(mcp.read_text(encoding="utf-8"))
    assert data["theme"] == "dark"
    github = data["mcpServers"]["github"]
    assert github["command"] == "agentguard"
    assert github["args"] == ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    assert github["env"] == {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"}
    postgres = data["mcpServers"]["postgres"]
    assert postgres["command"] == "agentguard"
    assert postgres["args"] == [
        "mcp",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-postgres",
        "postgresql://localhost/app",
    ]
    assert postgres["cwd"] == "/tmp"
    assert data["mcpServers"]["remote"] == {"url": "https://example.com/mcp"}

    backup = mcp.with_suffix(".json.bak")
    assert backup.exists()
    assert json.loads(backup.read_text(encoding="utf-8")) == original

    # A second run is a no-op and never nests agentguard mcp -- inside itself.
    snapshot = mcp.read_text(encoding="utf-8")
    code, out, _ = run(["init", "--cursor"], capsys)
    assert code == 0
    assert "already guarded" in out
    assert mcp.read_text(encoding="utf-8") == snapshot


def test_cursor_unreadable_json_is_backed_up_and_replaced(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mcp = tmp_path / ".cursor" / "mcp.json"
    mcp.parent.mkdir(parents=True)
    mcp.write_text("{not valid json", encoding="utf-8")

    code, out, _ = run(["init", "--cursor"], capsys)
    assert code == 0
    assert "backed up and replaced" in out
    assert mcp.with_suffix(".json.bak").read_text(encoding="utf-8") == "{not valid json"
    data = json.loads(mcp.read_text(encoding="utf-8"))
    assert data == {"mcpServers": {}}


def test_cursor_weird_shapes_do_not_crash(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mcp = tmp_path / ".cursor" / "mcp.json"
    mcp.parent.mkdir(parents=True)
    mcp.write_text(
        json.dumps({"mcpServers": {"broken": "oops", "nocommand": {"url": "x"}, "ok": {"command": "uvx", "args": ["tool"]}}}),
        encoding="utf-8",
    )
    code, out, _ = run(["init", "--cursor"], capsys)
    assert code == 0
    data = json.loads(mcp.read_text(encoding="utf-8"))
    assert data["mcpServers"]["broken"] == "oops"
    assert data["mcpServers"]["nocommand"] == {"url": "x"}
    assert data["mcpServers"]["ok"]["command"] == "agentguard"
    assert data["mcpServers"]["ok"]["args"] == ["mcp", "--", "uvx", "tool"]


def test_cursor_creates_template_when_missing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mcp = tmp_path / ".cursor" / "mcp.json"
    code, out, _ = run(["init", "--cursor"], capsys)
    assert code == 0
    assert "created" in out
    assert "agentguard mcp -- <command>" in out
    data = json.loads(mcp.read_text(encoding="utf-8"))
    assert data == {"mcpServers": {}}


def test_cursor_path_flag_implies_cursor(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "custom" / "mcp.json"
    custom.parent.mkdir(parents=True)
    custom.write_text(json.dumps({"mcpServers": {"s": {"command": "node", "args": ["srv.js"]}}}), encoding="utf-8")
    code, out, _ = run(["init", "--cursor-path", str(custom)], capsys)
    assert code == 0
    data = json.loads(custom.read_text(encoding="utf-8"))
    assert data["mcpServers"]["s"]["args"] == ["mcp", "--", "node", "srv.js"]
    assert not (tmp_path / ".cursor").exists()


def test_init_target_all_configures_claude_and_cursor(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))
    mcp = tmp_path / ".cursor" / "mcp.json"
    mcp.parent.mkdir(parents=True)
    mcp.write_text(json.dumps({"mcpServers": {"s": {"command": "node", "args": ["srv.js"]}}}), encoding="utf-8")

    code, out, _ = run(["init", "--target", "all"], capsys)
    assert code == 0
    claude_data = json.loads((claude_dir / "settings.json").read_text(encoding="utf-8"))
    assert "agentguard hook claude" in json.dumps(claude_data["hooks"]["PreToolUse"])
    cursor_data = json.loads(mcp.read_text(encoding="utf-8"))
    assert cursor_data["mcpServers"]["s"]["command"] == "agentguard"


def test_init_target_cursor_only_does_not_touch_claude(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))
    code, out, _ = run(["init", "--target", "cursor", "--dry-run"], capsys)
    assert code == 0
    assert not claude_dir.exists()
    assert not (tmp_path / ".cursor").exists()


def test_plain_init_still_does_not_create_cursor_config(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["init"], capsys)
    assert code == 0
    assert not (tmp_path / ".cursor").exists()


def test_cursor_detects_already_wrapped_variants(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mcp = tmp_path / ".cursor" / "mcp.json"
    mcp.parent.mkdir(parents=True)
    original = {
        "mcpServers": {
            "a": {"command": "/usr/local/bin/agentguard", "args": ["mcp", "--", "npx", "-y", "x"]},
            "b": {"command": "npx", "args": ["-y", "agentguard", "mcp", "--", "node", "s.js"]},
        }
    }
    mcp.write_text(json.dumps(original), encoding="utf-8")
    code, out, _ = run(["init", "--cursor"], capsys)
    assert code == 0
    assert "already guarded" in out
    assert json.loads(mcp.read_text(encoding="utf-8")) == original
    assert not mcp.with_suffix(".json.bak").exists()


# ---------------------------------------------------------------------------
# GitHub Actions workflow (agentguard init --github-action / --target github-action)
def test_github_action_writes_workflow_with_scan_and_summary(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["init", "--github-action"], capsys)
    assert code == 0
    workflow = tmp_path / ".github" / "workflows" / "agentguard.yml"
    assert workflow.exists()
    text = workflow.read_text(encoding="utf-8")
    assert "uses: rhrjgkrwk/agentguard@main" in text
    assert "pull_request:" in text and "push:" in text
    assert "mode: scan" in text
    assert "summary: 'true'" in text
    assert "baseline: .agentguard-baseline.json" in text
    assert "fetch-depth: 0" in text
    assert "workflow created" in out
    assert "mode: scan" in out
    assert not workflow.with_suffix(".yml.bak").exists()
    # nothing else is touched
    assert not (tmp_path / ".cursor").exists()
    assert not (tmp_path / ".agentguard.json").exists()


def test_github_action_is_idempotent_and_keeps_customised_workflow(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    run(["init", "--github-action"], capsys)
    workflow = tmp_path / ".github" / "workflows" / "agentguard.yml"
    snapshot = workflow.read_text(encoding="utf-8")

    code, out, _ = run(["init", "--github-action"], capsys)
    assert code == 0
    assert "already present" in out
    assert workflow.read_text(encoding="utf-8") == snapshot

    custom = snapshot + "# my custom step\n"
    workflow.write_text(custom, encoding="utf-8")
    code, out, _ = run(["init", "--github-action"], capsys)
    assert code == 0
    assert "left untouched" in out or "already present" in out
    assert workflow.read_text(encoding="utf-8") == custom


def test_github_action_dry_run_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["init", "--github-action", "--dry-run"], capsys)
    assert code == 0
    assert "dry run" in out.lower()
    assert "would create" in out
    assert "rhrjgkrwk/agentguard@main" in out
    assert "summary: 'true'" in out
    assert not (tmp_path / ".github").exists()


def test_github_action_keeps_foreign_workflow_and_force_backs_up(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "agentguard.yml"
    workflow.parent.mkdir(parents=True)
    original = "name: ci\n# my own workflow\n"
    workflow.write_text(original, encoding="utf-8")

    code, out, _ = run(["init", "--github-action"], capsys)
    assert code == 0
    assert "kept" in out
    assert workflow.read_text(encoding="utf-8") == original
    assert not workflow.with_suffix(".yml.bak").exists()

    code, out, _ = run(["init", "--github-action", "--force"], capsys)
    assert code == 0
    assert "overwritten" in out
    backup = workflow.with_suffix(".yml.bak")
    assert backup.exists()
    assert backup.read_text(encoding="utf-8") == original
    assert "uses: rhrjgkrwk/agentguard@main" in workflow.read_text(encoding="utf-8")


def test_workflow_path_flag_implies_github_action(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "ci" / "guard.yml"
    code, out, _ = run(["init", "--workflow-path", str(custom)], capsys)
    assert code == 0
    assert custom.exists()
    assert "uses: rhrjgkrwk/agentguard@main" in custom.read_text(encoding="utf-8")
    assert not (tmp_path / ".github").exists()


def test_target_github_action_only_does_not_touch_claude_or_cursor(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))
    code, out, _ = run(["init", "--target", "github-action"], capsys)
    assert code == 0
    assert (tmp_path / ".github" / "workflows" / "agentguard.yml").exists()
    assert not claude_dir.exists()
    assert not (tmp_path / ".cursor").exists()


def test_target_all_includes_github_action(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))
    mcp = tmp_path / ".cursor" / "mcp.json"
    mcp.parent.mkdir(parents=True)
    mcp.write_text(json.dumps({"mcpServers": {"s": {"command": "node", "args": ["srv.js"]}}}), encoding="utf-8")

    code, out, _ = run(["init", "--target", "all"], capsys)
    assert code == 0
    assert "agentguard hook claude" in json.dumps(json.loads((claude_dir / "settings.json").read_text(encoding="utf-8")))
    assert json.loads(mcp.read_text(encoding="utf-8"))["mcpServers"]["s"]["command"] == "agentguard"
    workflow = tmp_path / ".github" / "workflows" / "agentguard.yml"
    assert workflow.exists()
    assert "summary: 'true'" in workflow.read_text(encoding="utf-8")


def test_init_policy_with_preset_writes_preset_policy(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["init", "--policy", "--preset", "fintech-kr"], capsys)
    assert code == 0
    assert "preset: fintech-kr" in out
    data = json.loads((tmp_path / ".agentguard.json").read_text(encoding="utf-8"))
    assert "pii.kr_bank_account" in [raw["id"] for raw in data["extra_detectors"]]
    assert data["overrides"]["pii.kr_rrn"]["action"] == "block"

