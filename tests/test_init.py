"""Tests for the one-command onboarding (``agentguard init``)."""

import json
from pathlib import Path

import pytest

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
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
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
    assert "uses: rhrjgkrwk/agentguard@v0.7.0" in text
    assert "uses: rhrjgkrwk/agentguard@main" not in text  # pinned to the release tag, not @main
    assert "agentguard policy validate .agentguard.json" in text
    assert "if [ -f .agentguard.json ]" in text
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
    assert "rhrjgkrwk/agentguard@v0.7.0" in out
    assert "agentguard policy validate .agentguard.json" in out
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
    assert "uses: rhrjgkrwk/agentguard@v0.7.0" in workflow.read_text(encoding="utf-8")


def test_workflow_path_flag_implies_github_action(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "ci" / "guard.yml"
    code, out, _ = run(["init", "--workflow-path", str(custom)], capsys)
    assert code == 0
    assert custom.exists()
    assert "uses: rhrjgkrwk/agentguard@v0.7.0" in custom.read_text(encoding="utf-8")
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
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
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



# ---------------------------------------------------------------------------
# pre-commit hooks (.pre-commit-config.yaml + repo .pre-commit-hooks.yaml)
def test_pre_commit_creates_config_with_hooks(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["init", "--pre-commit"], capsys)
    assert code == 0
    config = tmp_path / ".pre-commit-config.yaml"
    assert config.exists()
    text = config.read_text(encoding="utf-8")
    assert "repo: https://github.com/rhrjgkrwk/agentguard" in text
    assert "rev: v0.7.0" in text
    assert "- id: agentguard-staged" in text
    assert "- id: agentguard-policy" in text
    assert "pre-commit config created" in out
    assert "agentguard-staged, agentguard-policy" in out
    assert not config.with_suffix(".yaml.bak").exists()


def test_pre_commit_merges_into_existing_repos_keeps_backup_and_is_idempotent(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".pre-commit-config.yaml"
    original = (
        "repos:\n"
        "  - repo: https://github.com/pre-commit/pre-commit-hooks\n"
        "    rev: v4.6.0\n"
        "    hooks:\n"
        "      - id: trailing-whitespace\n"
        "\n"
        "default_language_version:\n"
        "  python: python3.12\n"
    )
    config.write_text(original, encoding="utf-8")

    code, out, _ = run(["init", "--pre-commit"], capsys)
    assert code == 0
    assert "pre-commit config updated" in out
    text = config.read_text(encoding="utf-8")
    # existing repos and top-level keys survive untouched
    assert "https://github.com/pre-commit/pre-commit-hooks" in text
    assert "trailing-whitespace" in text
    assert "default_language_version:\n  python: python3.12\n" in text
    # the AgentGuard block sits inside repos:, before the next top-level key
    assert text.index("agentguard-staged") < text.index("default_language_version")
    assert "rev: v0.7.0" in text
    backup = config.with_suffix(".yaml.bak")
    assert backup.exists()
    assert backup.read_text(encoding="utf-8") == original

    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(text)
    repos = [entry["repo"] for entry in doc["repos"]]
    assert repos == ["https://github.com/pre-commit/pre-commit-hooks", "https://github.com/rhrjgkrwk/agentguard"]
    hooks = doc["repos"][-1]["hooks"]
    assert [hook["id"] for hook in hooks] == ["agentguard-staged", "agentguard-policy"]

    # running again is a no-op and never adds a duplicate block
    snapshot = config.read_text(encoding="utf-8")
    code, out, _ = run(["init", "--pre-commit"], capsys)
    assert code == 0
    assert "already references rhrjgkrwk/agentguard" in out
    assert config.read_text(encoding="utf-8") == snapshot
    assert snapshot.count("rhrjgkrwk/agentguard") == 1


def test_pre_commit_dry_run_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".pre-commit-config.yaml"
    code, out, _ = run(["init", "--pre-commit", "--dry-run"], capsys)
    assert code == 0
    assert "would create" in out
    assert "agentguard-staged, agentguard-policy" in out
    assert "rev: v0.7.0" in out
    assert not config.exists()
    assert not (tmp_path / ".agentguard.json").exists()

    original = "repos:\n  - repo: local\n    hooks:\n      - id: x\n"
    config.write_text(original, encoding="utf-8")
    code, out, _ = run(["init", "--pre-commit", "--dry-run"], capsys)
    assert code == 0
    assert "would update" in out
    assert config.read_text(encoding="utf-8") == original
    assert not config.with_suffix(".yaml.bak").exists()


def test_pre_commit_empty_repos_list_is_filled(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".pre-commit-config.yaml"
    config.write_text("repos: []\n", encoding="utf-8")
    code, out, _ = run(["init", "--pre-commit"], capsys)
    assert code == 0
    text = config.read_text(encoding="utf-8")
    assert text.startswith("repos:\n")
    assert "agentguard-staged" in text
    assert "repos: []" not in text


def test_pre_commit_foreign_config_without_repos_is_kept_unless_forced(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".pre-commit-config.yaml"
    original = "default_stages: [pre-commit]\n"
    config.write_text(original, encoding="utf-8")

    code, out, _ = run(["init", "--pre-commit"], capsys)
    assert code == 0
    assert "kept as is" in out
    assert config.read_text(encoding="utf-8") == original
    assert not config.with_suffix(".yaml.bak").exists()

    code, out, _ = run(["init", "--pre-commit", "--force"], capsys)
    assert code == 0
    assert "pre-commit config updated" in out
    assert config.with_suffix(".yaml.bak").read_text(encoding="utf-8") == original
    assert "agentguard-staged" in config.read_text(encoding="utf-8")


def test_pre_commit_path_flag_implies_pre_commit(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "tools" / "pre-commit.yaml"
    code, out, _ = run(["init", "--pre-commit-path", str(custom)], capsys)
    assert code == 0
    assert custom.exists()
    assert "agentguard-policy" in custom.read_text(encoding="utf-8")
    assert not (tmp_path / ".pre-commit-config.yaml").exists()


def test_target_pre_commit_only_does_not_touch_other_targets(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    claude_dir = tmp_path / "claude-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_dir))
    code, out, _ = run(["init", "--target", "pre-commit"], capsys)
    assert code == 0
    assert (tmp_path / ".pre-commit-config.yaml").exists()
    assert not claude_dir.exists()
    assert not (tmp_path / ".cursor").exists()
    assert not (tmp_path / ".github").exists()


def test_target_all_includes_pre_commit(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    code, out, _ = run(["init", "--target", "all"], capsys)
    assert code == 0
    assert (tmp_path / ".pre-commit-config.yaml").exists()
    assert (tmp_path / ".github" / "workflows" / "agentguard.yml").exists()
    assert (tmp_path / ".cursor" / "mcp.json").exists()
    assert "agentguard-staged" in (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8")


def test_repo_ships_pre_commit_hooks_definition():
    hooks = Path(__file__).resolve().parents[1] / ".pre-commit-hooks.yaml"
    assert hooks.exists()
    text = hooks.read_text(encoding="utf-8")
    assert "- id: agentguard-staged" in text
    assert "entry: agentguard scan-diff --staged" in text
    assert "pass_filenames: false" in text
    assert "always_run: true" in text
    assert "- id: agentguard-policy" in text
    assert "entry: agentguard policy validate" in text
    assert "language: python" in text
    assert text.count("language: python") == 2
    assert r"files: '^\.agentguard\.json$'" in text

    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(text)
    by_id = {entry["id"]: entry for entry in doc}
    assert by_id["agentguard-staged"]["entry"] == "agentguard scan-diff --staged"
    assert by_id["agentguard-staged"]["pass_filenames"] is False
    assert by_id["agentguard-staged"]["always_run"] is True
    assert by_id["agentguard-staged"]["language"] == "python"
    assert by_id["agentguard-policy"]["entry"] == "agentguard policy validate"
    assert by_id["agentguard-policy"]["language"] == "python"
    assert by_id["agentguard-policy"]["files"] == r"^\.agentguard\.json$"


# ---------------------------------------------------------------------------
# Windsurf / Gemini CLI / Codex CLI onboarding
def test_windsurf_wraps_servers_preserves_env_backup_and_is_idempotent(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "windsurf" / "mcp_config.json"
    config.parent.mkdir(parents=True)
    original = {
        "theme": "dark",
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"},
            },
            "remote": {"url": "https://example.com/mcp"},
        },
    }
    config.write_text(json.dumps(original), encoding="utf-8")

    code, out, _ = run(["init", "--windsurf-path", str(config)], capsys)
    assert code == 0
    assert "Windsurf MCP config updated" in out
    assert "wrapped: github" in out
    assert "agentguard mcp -- <command>" in out
    data = json.loads(config.read_text(encoding="utf-8"))
    assert data["theme"] == "dark"
    assert data["mcpServers"]["github"]["command"] == "agentguard"
    assert data["mcpServers"]["github"]["args"] == [
        "mcp",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-github",
    ]
    assert data["mcpServers"]["github"]["env"] == {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"}
    assert data["mcpServers"]["remote"] == {"url": "https://example.com/mcp"}
    backup = config.with_suffix(".json.bak")
    assert json.loads(backup.read_text(encoding="utf-8")) == original

    snapshot = config.read_text(encoding="utf-8")
    code, out, _ = run(["init", "--windsurf-path", str(config)], capsys)
    assert code == 0
    assert "already guarded" in out
    assert config.read_text(encoding="utf-8") == snapshot


def test_windsurf_default_path_uses_codeium_home(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    default = home / ".codeium" / "windsurf" / "mcp_config.json"
    default.parent.mkdir(parents=True)
    default.write_text(json.dumps({"mcpServers": {"s": {"command": "node", "args": ["srv.js"]}}}), encoding="utf-8")
    code, out, _ = run(["init", "--windsurf"], capsys)
    assert code == 0
    data = json.loads(default.read_text(encoding="utf-8"))
    assert data["mcpServers"]["s"]["command"] == "agentguard"
    assert data["mcpServers"]["s"]["args"] == ["mcp", "--", "node", "srv.js"]


def test_gemini_wraps_servers_preserves_settings_and_dry_run_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    settings = tmp_path / "gemini" / "settings.json"
    settings.parent.mkdir(parents=True)
    original = {
        "theme": "Dracula",
        "selectedAuthType": "oauth-personal",
        "mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"], "cwd": "/tmp"}},
    }
    settings.write_text(json.dumps(original), encoding="utf-8")

    code, out, _ = run(["init", "--gemini-path", str(settings), "--dry-run"], capsys)
    assert code == 0
    assert "would update" in out
    assert "wrap 1 server(s)" in out
    assert settings.read_text(encoding="utf-8") == json.dumps(original)
    assert not settings.with_suffix(".json.bak").exists()

    code, out, _ = run(["init", "--gemini-path", str(settings)], capsys)
    assert code == 0
    assert "Gemini CLI MCP config updated" in out
    data = json.loads(settings.read_text(encoding="utf-8"))
    assert data["theme"] == "Dracula"
    assert data["selectedAuthType"] == "oauth-personal"
    assert data["mcpServers"]["fs"]["command"] == "agentguard"
    assert data["mcpServers"]["fs"]["args"] == [
        "mcp",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/tmp",
    ]
    assert data["mcpServers"]["fs"]["cwd"] == "/tmp"
    assert json.loads(settings.with_suffix(".json.bak").read_text(encoding="utf-8")) == original

    snapshot = settings.read_text(encoding="utf-8")
    code, out, _ = run(["init", "--gemini-path", str(settings)], capsys)
    assert code == 0
    assert "already guarded" in out
    assert settings.read_text(encoding="utf-8") == snapshot


def test_gemini_default_path_uses_dot_gemini_settings(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    default = home / ".gemini" / "settings.json"
    default.parent.mkdir(parents=True)
    default.write_text(json.dumps({"theme": "GitHub", "mcpServers": {"s": {"command": "uvx", "args": ["tool"]}}}), encoding="utf-8")
    code, out, _ = run(["init", "--gemini"], capsys)
    assert code == 0
    data = json.loads(default.read_text(encoding="utf-8"))
    assert data["theme"] == "GitHub"
    assert data["mcpServers"]["s"]["command"] == "agentguard"


CODEX_FIXTURE = '''# Codex CLI config
model = "gpt-5-codex"

[mcp_servers.github]
command = "npx"
args = [
  "-y",
  "@modelcontextprotocol/server-github",
]

[mcp_servers.github.env]
GITHUB_TOKEN = "env"

[mcp_servers.files]
command = "agentguard"
args = ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"]

[mcp_servers.remote]
url = "https://example.com/mcp"

[profiles.default]
model = "gpt-5-codex"
'''


def test_codex_scan_reports_unwrapped_servers_and_prints_snippets_without_touching_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "codex" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(CODEX_FIXTURE, encoding="utf-8")

    code, out, _ = run(["init", "--codex-path", str(config)], capsys)
    assert code == 0
    assert "1 wrapped · 1 stdio server(s) not wrapped: github" in out
    assert 'command = "agentguard"' in out
    assert 'args = ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]' in out
    assert "[mcp_servers.github]" in out
    assert "no files were modified" in out
    assert config.read_text(encoding="utf-8") == CODEX_FIXTURE
    assert not config.with_suffix(".toml.bak").exists()


def test_codex_scan_dry_run_writes_nothing_and_all_wrapped_is_keep(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "codex" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(CODEX_FIXTURE, encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config), "--dry-run"], capsys)
    assert code == 0
    assert "dry run" in out.lower()
    assert config.read_text(encoding="utf-8") == CODEX_FIXTURE

    wrapped_only = (
        "[mcp_servers.files]\n"
        'command = "agentguard"\n'
        'args = ["mcp", "--", "npx", "-y", "srv"]\n'
    )
    config.write_text(wrapped_only, encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config)], capsys)
    assert code == 0
    assert "Codex CLI config already guarded" in out
    assert config.read_text(encoding="utf-8") == wrapped_only


def test_codex_missing_config_prints_example_snippet_and_creates_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    code, out, _ = run(["init", "--codex"], capsys)
    assert code == 0
    assert "no Codex CLI config" in out
    assert '[mcp_servers.<name>]' in out
    assert 'args = ["mcp", "--", "<server-command>", "<args...>"]' in out
    assert not (home / ".codex").exists()


def test_codex_scanner_and_tomllib_agree(tmp_path):
    from agentguard.onboarding import scan_codex_config

    config = tmp_path / "config.toml"
    config.write_text(CODEX_FIXTURE, encoding="utf-8")
    scanned = scan_codex_config(config, force_scanner=True)
    assert scanned.exists and scanned.parse_error is None
    by_name = {server.name: server for server in scanned.servers}
    assert set(by_name) == {"github", "files", "remote"}
    assert by_name["github"].command == "npx"
    assert by_name["github"].args == ["-y", "@modelcontextprotocol/server-github"]
    assert by_name["github"].wrapped is False
    assert by_name["files"].wrapped is True
    assert by_name["remote"].is_stdio is False
    assert [server.name for server in scanned.unwrapped] == ["github"]

    default = scan_codex_config(config)
    assert [(s.name, s.command, s.args, s.wrapped) for s in default.servers] == [
        (s.name, s.command, s.args, s.wrapped) for s in scanned.servers
    ]


def test_codex_invalid_toml_is_reported_and_left_untouched(tmp_path, monkeypatch, capsys):
    import agentguard.onboarding as onboarding

    if onboarding._tomllib is None:
        pytest.skip("tomllib is only present on Python 3.11+")
    config = tmp_path / "config.toml"
    config.write_text("[mcp_servers.github\ncommand = ", encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config)], capsys)
    assert code == 0
    assert "was not parsed" in out
    assert "left untouched" in out
    assert config.read_text(encoding="utf-8") == "[mcp_servers.github\ncommand = "


def test_target_all_includes_windsurf_gemini_and_codex(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    windsurf = home / ".codeium" / "windsurf" / "mcp_config.json"
    windsurf.parent.mkdir(parents=True)
    windsurf.write_text(json.dumps({"mcpServers": {"w": {"command": "node", "args": ["w.js"]}}}), encoding="utf-8")
    gemini = home / ".gemini" / "settings.json"
    gemini.parent.mkdir(parents=True)
    gemini.write_text(json.dumps({"theme": "x", "mcpServers": {"g": {"command": "node", "args": ["g.js"]}}}), encoding="utf-8")
    codex = home / ".codex" / "config.toml"
    codex.parent.mkdir(parents=True)
    codex.write_text(CODEX_FIXTURE, encoding="utf-8")

    code, out, _ = run(["init", "--target", "all"], capsys)
    assert code == 0
    assert json.loads(windsurf.read_text(encoding="utf-8"))["mcpServers"]["w"]["command"] == "agentguard"
    assert json.loads(gemini.read_text(encoding="utf-8"))["mcpServers"]["g"]["command"] == "agentguard"
    assert json.loads(gemini.read_text(encoding="utf-8"))["theme"] == "x"
    assert "not wrapped: github" in out
    assert codex.read_text(encoding="utf-8") == CODEX_FIXTURE


# ---------------------------------------------------------------------------
# Codex CLI safe in-place wrapping (init --codex --codex-write)
CODEX_WRITE_FIXTURE = '''# Codex CLI config
model = "gpt-5-codex"

[mcp_servers.github]
command = "npx"   # the github server
args = ["-y", "@modelcontextprotocol/server-github"]  # keep this

[mcp_servers.github.env]
GITHUB_TOKEN = "env"

[mcp_servers.files]
command = "agentguard"
args = ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"]

[mcp_servers.remote]
url = "https://example.com/mcp"

[profiles.default]
model = "gpt-5-codex"
'''


def test_codex_write_wraps_single_line_server_preserves_everything_and_is_idempotent(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "codex" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(CODEX_WRITE_FIXTURE, encoding="utf-8")

    code, out, _ = run(["init", "--codex-path", str(config), "--codex-write"], capsys)
    assert code == 0
    assert "[ok]    Codex CLI config: wrapped 1 server(s)" in out
    assert "github" in out and "1 already wrapped" in out
    assert "backup: " + str(config.with_suffix(".toml.bak")) in out
    text = config.read_text(encoding="utf-8")
    assert 'command = "agentguard"   # the github server' in text
    assert 'args = ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]  # keep this' in text
    assert "# Codex CLI config" in text
    assert 'model = "gpt-5-codex"' in text
    assert "[mcp_servers.github.env]\nGITHUB_TOKEN = \"env\"" in text
    assert "[mcp_servers.files]\ncommand = \"agentguard\"\nargs = [\"mcp\", \"--\", \"npx\", \"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp\"]" in text
    assert "[mcp_servers.remote]\nurl = \"https://example.com/mcp\"" in text
    assert "[profiles.default]\nmodel = \"gpt-5-codex\"" in text
    assert config.with_suffix(".toml.bak").read_text(encoding="utf-8") == CODEX_WRITE_FIXTURE

    # second run: already guarded, no change
    snapshot = config.read_text(encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config), "--codex-write"], capsys)
    assert code == 0
    assert "Codex CLI config already guarded" in out
    assert config.read_text(encoding="utf-8") == snapshot


def test_codex_write_dry_run_prints_diff_and_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "codex" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(CODEX_WRITE_FIXTURE, encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config), "--codex-write", "--dry-run"], capsys)
    assert code == 0
    assert "[plan]    Codex CLI config: would wrap 1 server(s)" in out
    assert "diff:" in out
    assert '-command = "npx"' in out
    assert '+command = "agentguard"' in out
    assert "--dry-run: Codex config was not modified" in out
    assert config.read_text(encoding="utf-8") == CODEX_WRITE_FIXTURE
    assert not config.with_suffix(".toml.bak").exists()


def test_codex_write_inserts_args_when_absent(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "config.toml"
    original = '[mcp_servers.a]\ncommand = "node"\n\n[mcp_servers.a.env]\nX = "1"\n'
    config.write_text(original, encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config), "--codex-write"], capsys)
    assert code == 0
    text = config.read_text(encoding="utf-8")
    assert 'command = "agentguard"\nargs = ["mcp", "--", "node"]\n\n[mcp_servers.a.env]\nX = "1"' in text


def test_codex_write_skips_multiline_and_inline_tables_with_snippets(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "config.toml"
    config.write_text(CODEX_FIXTURE, encoding="utf-8")  # github has a multi-line args array
    code, out, _ = run(["init", "--codex-path", str(config), "--codex-write"], capsys)
    assert code == 0
    assert "could not be rewritten safely" in out
    assert "github: args is not a flat single-line string array" in out
    assert 'args = ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]' in out
    assert config.read_text(encoding="utf-8") == CODEX_FIXTURE
    assert not config.with_suffix(".toml.bak").exists()

    inline = (
        'mcp_servers = { foo = { command = "npx", args = ["-y", "srv"] } }\n'
        'model = "gpt-5-codex"\n'
    )
    import agentguard.onboarding as onboarding
    if onboarding._tomllib is not None:
        # see and skip an inline-table server (the line scanner only sees [mcp_servers.*] tables)
        config.write_text(inline, encoding="utf-8")
        code, out, _ = run(["init", "--codex-path", str(config), "--codex-write"], capsys)
        assert code == 0
        assert "defined outside a [mcp_servers.<name>] table" in out
        assert config.read_text(encoding="utf-8") == inline
        assert not config.with_suffix(".toml.bak").exists()

    # one safe server + one multi-line server: the safe one is wrapped, the other stays byte-for-byte
    mixed = (
        '[mcp_servers.safe]\n'
        'command = "node"\n'
        'args = ["s.js"]\n'
        '\n'
        '[mcp_servers.pretty]\n'
        'command = "npx"\n'
        'args = [\n'
        '  "-y",\n'
        '  "srv",\n'
        ']\n'
    )
    config.write_text(mixed, encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config), "--codex-write"], capsys)
    assert code == 0
    assert "wrapped 1 server(s)" in out
    assert "pretty: args is not a flat single-line string array" in out
    text = config.read_text(encoding="utf-8")
    assert 'command = "agentguard"\nargs = ["mcp", "--", "node", "s.js"]' in text
    assert '[mcp_servers.pretty]\ncommand = "npx"\nargs = [\n  "-y",\n  "srv",\n]' in text


def test_codex_write_invalid_toml_is_left_untouched(tmp_path, monkeypatch, capsys):
    import agentguard.onboarding as onboarding

    if onboarding._tomllib is None:
        pytest.skip("tomllib is only present on Python 3.11+")
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "config.toml"
    broken = "[mcp_servers.github\ncommand = "
    config.write_text(broken, encoding="utf-8")
    code, out, _ = run(["init", "--codex-path", str(config), "--codex-write"], capsys)
    assert code == 0
    assert "was not parsed" in out and "left untouched" in out
    assert config.read_text(encoding="utf-8") == broken
    assert not config.with_suffix(".toml.bak").exists()


def test_codex_write_scanner_fallback_agrees_with_tomllib(tmp_path):
    from agentguard.onboarding import wrap_codex_config

    config = tmp_path / "config.toml"
    config.write_text(CODEX_WRITE_FIXTURE, encoding="utf-8")
    scanned = wrap_codex_config(config, dry_run=True, force_scanner=True)
    assert scanned.action == "would-update"
    assert scanned.wrapped == ["github"]
    assert scanned.already_wrapped == ["files"]
    assert scanned.remote == ["remote"]
    assert not config.with_suffix(".toml.bak").exists()

    real = wrap_codex_config(config, dry_run=False, force_scanner=True)
    assert real.action == "updated"
    text = config.read_text(encoding="utf-8")
    assert 'command = "agentguard"   # the github server' in text
    assert 'args = ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]  # keep this' in text


def test_codex_write_missing_config_creates_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    code, out, _ = run(["init", "--codex", "--codex-write"], capsys)
    assert code == 0
    assert "no Codex CLI config" in out
    assert not (home / ".codex").exists()
