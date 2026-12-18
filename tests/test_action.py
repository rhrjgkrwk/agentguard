"""The GitHub Action definition shipped at the repository root (action.yml)."""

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
    assert "uses: rhrjgkrwk/agentguard@main" in text
    assert "fetch-depth" in text
    # The copy-ready workflow stays under examples/; the repository's own CI workflow
    # (tests) must not invoke the action on itself.
    workflows = ROOT / ".github" / "workflows"
    if workflows.exists():
        for path in workflows.glob("*.y*ml"):
            assert "rhrjgkrwk/agentguard@main" not in path.read_text(encoding="utf-8"), path.name


def test_action_shell_script_pipes_initial_commit_through_stdin():
    text = ACTION.read_text(encoding="utf-8")
    assert "git show" in text
    assert "--stdin" in text
