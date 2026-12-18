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
