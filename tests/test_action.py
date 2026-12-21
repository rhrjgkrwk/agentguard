"""The GitHub Action definition shipped at the repository root (action.yml)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
EXAMPLE = ROOT / "examples" / "agentguard-action.yml"


def test_action_file_exists_and_is_composite():
    text = ACTION.read_text(encoding="utf-8")
    assert "using: 'composite'" in text or 'using: "composite"' in text or "using: composite" in text
    assert "agentguard scan-diff" in text
    assert "actions/setup-python" in text
    assert "github.action_path" in text
    assert "exit-code" in text


def test_action_yaml_parses_and_has_expected_io():
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    assert doc["runs"]["using"] == "composite"
    assert "base" in doc["inputs"]
    assert "strict-warn" in doc["inputs"]
    assert "exit-code" in doc["outputs"]
    steps = doc["runs"]["steps"]
    assert any("setup-python" in str(step.get("uses", "")) for step in steps)
    scan = [step for step in steps if step.get("id") == "scan"]
    assert scan and "scan-diff" in scan[0]["run"]
    # No reference to files that do not exist in the repository root.
    for name in ("pyproject.toml", "src/agentguard/cli.py"):
        assert (ROOT / name).exists()


def test_example_workflow_uses_the_published_action():
    text = EXAMPLE.read_text(encoding="utf-8")
    assert "uses: rhrjgkrwk/agentguard@v0.5.0" in text
    assert "agentguard policy validate .agentguard.json" in text
    assert "fetch-depth" in text
    # The copy-ready workflow stays under examples/; the repository's own CI workflow
    # (tests) must not invoke the action on itself.
    workflows = ROOT / ".github" / "workflows"
    if workflows.exists():
        for path in workflows.glob("*.y*ml"):
            assert "rhrjgkrwk/agentguard@" not in path.read_text(encoding="utf-8"), path.name


def test_action_shell_script_pipes_initial_commit_through_stdin():
    text = ACTION.read_text(encoding="utf-8")
    assert "git show" in text
    assert "--stdin" in text


def test_action_v040_new_inputs_and_defaults():
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    inputs = doc["inputs"]
    expected = {
        "mode": "diff",
        "scan-path": ".",
        "format": "text",
        "baseline": "",
        "fail-on": "block",
        "sarif-output": "",
        "summary": "true",
    }
    for key, default in expected.items():
        assert key in inputs, key
        assert str(inputs[key]["default"]) == default, key
    # 0.2.0 inputs are still present with their defaults (backward compatible)
    assert inputs["base"]["default"] == ""
    assert str(inputs["strict-warn"]["default"]) == "false"
    assert inputs["args"]["default"] == ""
    assert str(inputs["python-version"]["default"]) == "3.11"


def test_action_v040_script_mentions_summary_scan_baseline_sarif():
    text = ACTION.read_text(encoding="utf-8")
    assert "GITHUB_STEP_SUMMARY" in text
    assert "--format md" in text
    assert "--format sarif" in text
    assert "--baseline" in text
    assert "$GITHUB_STEP_SUMMARY" in text
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(text)
    scan = [step for step in doc["runs"]["steps"] if step.get("id") == "scan"][0]
    run = scan["run"]
    assert "MODE" in run and "SUMMARY" in run and "SARIF_OUTPUT" in run
    assert "agentguard scan" in run  # scan mode
    assert "agentguard scan-diff" in run  # diff mode


def _scan_step_script() -> str:
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    step = [item for item in doc["runs"]["steps"] if item.get("id") == "scan"][0]
    return step["run"]


def _action_env(tmp_path: Path, repo: Path, **overrides) -> dict:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    shim = bin_dir / "agentguard"
    shim.write_text(
        f'#!/usr/bin/env bash\nexec "{sys.executable}" -m agentguard "$@"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)
    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{bin_dir}:{env.get('PATH', '')}",
            "PYTHONPATH": str(ROOT / "src"),
            "AGENTGUARD_HOME": str(tmp_path / "agentguard-home"),
            "NO_COLOR": "1",
            "GITHUB_OUTPUT": str(tmp_path / "github_output.txt"),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "step_summary.md"),
            "BASE": "",
            "STRICT_WARN": "false",
            "EXTRA_ARGS": "",
            "MODE": "diff",
            "SCAN_PATH": ".",
            "FORMAT": "text",
            "BASELINE": "",
            "FAIL_ON": "block",
            "SARIF_OUTPUT": "",
            "SUMMARY": "true",
        }
    )
    env.pop("AGENTGUARD_SESSION_ID", None)
    env.update({key: str(value) for key, value in overrides.items()})
    return env


def _run_action_script(tmp_path: Path, repo: Path, script: str, **overrides):
    script_file = tmp_path / "scan_step.sh"
    script_file.write_text(script, encoding="utf-8")
    for name in ("github_output.txt", "step_summary.md"):
        path = tmp_path / name
        if path.exists():
            path.unlink()
    result = subprocess.run(
        ["bash", str(script_file)],
        cwd=str(repo),
        env=_action_env(tmp_path, repo, **overrides),
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.skipif(sys.platform == "win32", reason="the composite action runs in bash")
def test_action_script_diff_mode_blocks_and_writes_summary_and_sarif(tmp_path):
    pytest.importorskip("yaml")
    if subprocess.run(["bash", "--version"], capture_output=True).returncode != 0:
        pytest.skip("bash is not available")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "ci@example.com")
    _git(repo, "config", "user.name", "CI")
    (repo / "README.md").write_text("clean\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    (repo / "config.py").write_text("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "leak")

    sarif = tmp_path / "out" / "agentguard.sarif"
    result = _run_action_script(
        tmp_path,
        repo,
        _scan_step_script(),
        BASE="HEAD~1",
        MODE="diff",
        SARIF_OUTPUT=str(sarif),
    )
    assert result.returncode == 2, result.stdout + result.stderr
    assert "::group::AgentGuard output (mode: diff)" in result.stdout
    assert "BLOCK" in result.stdout
    assert "exit-code=2" in (tmp_path / "github_output.txt").read_text(encoding="utf-8")
    summary = (tmp_path / "step_summary.md").read_text(encoding="utf-8")
    assert "AgentGuard security audit" in summary
    assert "Grade" in summary
    assert "secret.aws_access_key_id" in summary
    assert sarif.exists()
    document = json.loads(sarif.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert document["runs"][0]["results"]


def test_action_script_scan_mode_baseline_fail_on_and_summary(tmp_path):
    pytest.importorskip("yaml")
    if subprocess.run(["bash", "--version"], capture_output=True).returncode != 0:
        pytest.skip("bash is not available")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config.py").write_text("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    script = _scan_step_script()

    # 1) whole-repo scan blocks, writes SARIF and the Step Summary card
    summary = tmp_path / "step_summary.md"
    sarif = tmp_path / "agentguard.sarif"
    result = _run_action_script(
        tmp_path,
        repo,
        script,
        MODE="scan",
        SCAN_PATH=".",
        FORMAT="text",
        FAIL_ON="block",
        SARIF_OUTPUT=str(sarif),
    )
    assert result.returncode == 2, result.stdout + result.stderr
    assert "GRADE" in result.stdout
    assert "exit-code=2" in (tmp_path / "github_output.txt").read_text(encoding="utf-8")
    card = summary.read_text(encoding="utf-8")
    assert "AgentGuard security audit" in card
    assert "Grade" in card
    assert "## Findings" in card
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # 2) fail-on none reports without failing
    result = _run_action_script(
        tmp_path,
        repo,
        script,
        MODE="scan",
        SCAN_PATH=".",
        FAIL_ON="none",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "exit-code=0" in (tmp_path / "github_output.txt").read_text(encoding="utf-8")

    # 3) a baseline accepting the legacy finding makes the gate pass
    baseline = tmp_path / "baseline.json"
    env = _action_env(tmp_path, repo)
    subprocess.run(
        [sys.executable, "-m", "agentguard", "scan", str(repo), "--write-baseline", str(baseline)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    result = _run_action_script(
        tmp_path,
        repo,
        script,
        MODE="scan",
        SCAN_PATH=".",
        FAIL_ON="block",
        BASELINE=str(baseline),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "exit-code=0" in (tmp_path / "github_output.txt").read_text(encoding="utf-8")
    card = summary.read_text(encoding="utf-8")
    assert "Grade A" in card  # all findings suppressed by the baseline


@pytest.mark.skipif(sys.platform == "win32", reason="the composite action runs in bash")
def test_action_script_summary_can_be_disabled(tmp_path):
    pytest.importorskip("yaml")
    if subprocess.run(["bash", "--version"], capture_output=True).returncode != 0:
        pytest.skip("bash is not available")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "clean.txt").write_text("nothing to see\n", encoding="utf-8")
    summary = tmp_path / "step_summary.md"
    result = _run_action_script(tmp_path, repo, _scan_step_script(), MODE="scan", SUMMARY="false")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not summary.exists() or summary.read_text(encoding="utf-8") == ""
    # with summary on, a passing run still gets a card
    result = _run_action_script(tmp_path, repo, _scan_step_script(), MODE="scan", SUMMARY="true")
    assert result.returncode == 0
    assert "Grade A" in summary.read_text(encoding="utf-8")

