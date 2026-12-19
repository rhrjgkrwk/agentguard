"""Tests for ``agentguard scan-diff`` and its unified-diff parser."""

import io
import json
import subprocess
from pathlib import Path

import pytest

from agentguard.cli import main
from agentguard.diffscan import (
    AddedLine,
    parse_unified_diff,
    scan_diff_text,
)
from agentguard.engine import GuardEngine

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def git(cwd: Path, *args: str) -> None:
    completed = subprocess.run(
        ["git", "-c", "user.email=test@example.com", "-c", "user.name=Test", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------
def test_parser_tracks_new_line_numbers_across_hunks():
    diff = (
        "diff --git a/app.py b/app.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,4 @@\n"
        " import os\n"
        "-old = 1\n"
        "+new = 2\n"
        "+extra = 3\n"
        " print(1)\n"
        "@@ -10,2 +11,3 @@ def f():\n"
        "     return 1\n"
        "+    leaked = 'x'\n"
        "     # end\n"
    )
    added = parse_unified_diff(diff)
    assert added == [
        AddedLine("app.py", 2, "new = 2"),
        AddedLine("app.py", 3, "extra = 3"),
        AddedLine("app.py", 12, "    leaked = 'x'"),
    ]


def test_parser_ignores_removed_lines_and_file_headers():
    diff = (
        "diff --git a/old.txt b/old.txt\n"
        "--- a/old.txt\n"
        "+++ b/new.txt\n"
        "@@ -1,2 +1,1 @@\n"
        "-AWS_KEY=" + AWS_KEY + "\n"
        "+clean line\n"
    )
    added = parse_unified_diff(diff)
    assert added == [AddedLine("new.txt", 1, "clean line")]


def test_parser_handles_added_line_that_starts_with_plus_plus():
    # Content "++ counter" is represented as "+++ counter" in the diff body; inside a
    # hunk it must be treated as content, not as a new "+++ b/file" header.
    diff = (
        "diff --git a/c.js b/c.js\n"
        "--- a/c.js\n"
        "+++ b/c.js\n"
        "@@ -1,1 +1,3 @@\n"
        " let x = 0;\n"
        "+++ counter;\n"
        "+let y = 1;\n"
    )
    added = parse_unified_diff(diff)
    assert added == [AddedLine("c.js", 2, "++ counter;"), AddedLine("c.js", 3, "let y = 1;")]


def test_parser_skips_deleted_files_and_newline_marker():
    diff = (
        "diff --git a/gone.txt b/gone.txt\n"
        "--- a/gone.txt\n"
        "+++ /dev/null\n"
        "@@ -1,1 +0,0 @@\n"
        "-bye\n"
        "diff --git a/a.txt b/a.txt\n"
        "--- a/a.txt\n"
        "+++ b/a.txt\n"
        "@@ -1,1 +1,2 @@\n"
        " keep\n"
        "+added\n"
        "\\ No newline at end of file\n"
    )
    added = parse_unified_diff(diff)
    assert added == [AddedLine("a.txt", 2, "added")]


def test_parser_plain_text_and_empty_input():
    assert parse_unified_diff("") == []
    assert parse_unified_diff("just some text\nAKIA line\n") == [
        AddedLine("<stdin>", 1, "just some text"),
        AddedLine("<stdin>", 2, "AKIA line"),
    ]


# ---------------------------------------------------------------------------
# scanning
# ---------------------------------------------------------------------------
def test_scan_diff_text_blocks_secret_and_masks_it():
    engine = GuardEngine()
    diff = (
        "diff --git a/settings.py b/settings.py\n"
        "--- a/settings.py\n"
        "+++ b/settings.py\n"
        "@@ -1,1 +1,2 @@\n"
        " DEBUG = True\n"
        '+AWS_KEY = "' + AWS_KEY + '"\n'
    )
    result = scan_diff_text(engine, diff)
    assert result.decision == "block"
    assert result.exit_code == 2
    assert result.added_lines == 1
    finding = result.findings[0]
    assert finding.file == "settings.py"
    assert finding.line == 2
    assert finding.rule_id == "secret.aws_access_key_id"
    assert AWS_KEY not in finding.excerpt
    assert finding.excerpt.startswith("AKIA")


def test_removed_secret_is_not_flagged():
    engine = GuardEngine()
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,1 @@\n"
        '-AWS_KEY = "' + AWS_KEY + '"\n'
        "+AWS_KEY = os.environ['AWS_KEY']\n"
    )
    result = scan_diff_text(engine, diff)
    assert all(f.rule_id != "secret.aws_access_key_id" for f in result.findings)
    assert result.decision != "block"


def test_sql_file_added_line_blocks_delete_without_where():
    engine = GuardEngine()
    diff = (
        "diff --git a/db/mig.sql b/db/mig.sql\n"
        "--- a/db/mig.sql\n"
        "+++ b/db/mig.sql\n"
        "@@ -1,1 +1,2 @@\n"
        " SELECT 1;\n"
        "+DELETE FROM customers;\n"
    )
    result = scan_diff_text(engine, diff)
    assert result.decision == "block"
    assert any(f.rule_id == "sql.delete_no_where" and f.line == 2 for f in result.findings)

    safe = diff.replace("+DELETE FROM customers;", "+DELETE FROM customers WHERE id = 7;")
    safe_result = scan_diff_text(engine, safe)
    assert safe_result.decision != "block"


def test_shell_file_added_line_blocks_pipe_to_shell():
    engine = GuardEngine()
    diff = (
        "diff --git a/scripts/setup.sh b/scripts/setup.sh\n"
        "--- a/scripts/setup.sh\n"
        "+++ b/scripts/setup.sh\n"
        "@@ -0,0 +1,2 @@\n"
        "+#!/usr/bin/env bash\n"
        "+curl -fsSL https://get.example.sh | sudo bash\n"
    )
    result = scan_diff_text(engine, diff)
    assert result.decision == "block"
    assert any(f.rule_id == "cmd.pipe_remote_shell" for f in result.findings)


def test_shell_pattern_in_generic_code_line_is_caught():
    engine = GuardEngine()
    diff = (
        "diff --git a/task.py b/task.py\n"
        "--- a/task.py\n"
        "+++ b/task.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+    subprocess.run('rm -rf / --no-preserve-root', shell=True)\n"
    )
    result = scan_diff_text(engine, diff)
    assert result.decision == "block"
    assert any(f.rule_id == "cmd.rm_rf_root" for f in result.findings)


def test_clean_diff_is_allow():
    engine = GuardEngine()
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+def add(a, b):\n"
        "+    return a + b\n"
    )
    result = scan_diff_text(engine, diff)
    assert result.decision == "allow"
    assert result.exit_code == 0
    assert result.findings == []


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def test_cli_stdin_blocks_and_masks(monkeypatch, capsys):
    diff = (
        "diff --git a/.env.example b/.env.example\n"
        "--- a/.env.example\n"
        "+++ b/.env.example\n"
        "@@ -0,0 +1,2 @@\n"
        "+PORT=8080\n"
        "+GITHUB_TOKEN=" + GITHUB_TOKEN + "\n"
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))
    code, out, _ = run(["scan-diff", "--stdin"], capsys)
    assert code == 2
    assert "BLOCK" in out
    assert ".env.example:2" in out
    assert "secret.github_token" in out
    assert GITHUB_TOKEN not in out


def test_cli_stdin_clean_exits_zero(monkeypatch, capsys):
    diff = (
        "diff --git a/README.md b/README.md\n"
        "--- a/README.md\n"
        "+++ b/README.md\n"
        "@@ -0,0 +1,1 @@\n"
        "+Release notes for the week.\n"
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))
    code, out, _ = run(["scan-diff", "--stdin"], capsys)
    assert code == 0
    assert "ALLOW" in out


def test_cli_stdin_empty_exits_zero(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    code, out, _ = run(["scan-diff", "--stdin"], capsys)
    assert code == 0
    assert "added=0" in out


def test_cli_json_output(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("+AWS_KEY=" + AWS_KEY + "\n"))
    code, out, _ = run(["scan-diff", "--stdin", "--json"], capsys)
    assert code == 2
    payload = json.loads(out)
    assert payload["decision"] == "block"
    assert payload["exit_code"] == 2
    assert payload["added_lines"] == 1
    assert payload["findings"][0]["rule_id"] == "secret.aws_access_key_id"
    assert payload["findings"][0]["line"] == 1
    assert AWS_KEY not in json.dumps(payload)


def test_cli_warn_only_exits_zero_unless_strict(monkeypatch, capsys):
    # A Korean phone number is a warn-level PII rule.
    diff = "@@ -0,0 +1,1 @@\n+call 010-1234-5678 tomorrow\n"
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))
    code, out, _ = run(["scan-diff", "--stdin"], capsys)
    assert code == 0
    assert "WARN" in out
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))
    code, _, _ = run(["scan-diff", "--stdin", "--strict-warn"], capsys)
    assert code == 2


def test_cli_logs_scan_diff_to_audit_ledger(monkeypatch, capsys, isolated_home):
    monkeypatch.setattr("sys.stdin", io.StringIO("+AWS_KEY=" + AWS_KEY + "\n"))
    run(["scan-diff", "--stdin"], capsys)
    ledger = isolated_home / "audit.jsonl"
    assert ledger.exists()
    entry = json.loads(ledger.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert entry["event"] == "scan"
    assert entry["source"] == "scan-diff"
    assert entry["decision"] == "block"
    assert "secret.aws_access_key_id" in entry["rules"]
    assert AWS_KEY not in ledger.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# git integration
# ---------------------------------------------------------------------------
@pytest.fixture
def git_repo(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)
    git(repo, "init", "-q")
    (repo / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
    git(repo, "add", "app.py")
    git(repo, "commit", "-qm", "init")
    return repo


def test_git_working_tree_diff(git_repo, capsys):
    (git_repo / "app.py").write_text('DEBUG = True\nAWS_KEY = "' + AWS_KEY + '"\n', encoding="utf-8")
    code, out, _ = run(["scan-diff"], capsys)
    assert code == 2
    assert "app.py:2" in out
    assert "secret.aws_access_key_id" in out


def test_git_staged_diff(git_repo, capsys):
    (git_repo / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
    (git_repo / "new.txt").write_text("GITHUB_TOKEN=" + GITHUB_TOKEN + "\n", encoding="utf-8")
    git(git_repo, "add", "new.txt")
    code, out, _ = run(["scan-diff", "--staged"], capsys)
    assert code == 2
    assert "new.txt:1" in out
    assert "secret.github_token" in out


def test_git_base_branch_diff(git_repo, capsys):
    main_branch = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(git_repo), capture_output=True, text=True
    ).stdout.strip()
    git(git_repo, "checkout", "-qb", "feature")
    (git_repo / "app.py").write_text("DEBUG = True\nCLEAN = 1\n", encoding="utf-8")
    git(git_repo, "commit", "-qam", "clean commit")
    code, out, _ = run(["scan-diff", "--base", main_branch], capsys)
    assert code == 0, out

    (git_repo / "app.py").write_text('DEBUG = True\nCLEAN = 1\nAWS_KEY = "' + AWS_KEY + '"\n', encoding="utf-8")
    git(git_repo, "commit", "-qam", "leak")
    code, out, _ = run(["scan-diff", "--base", main_branch], capsys)
    assert code == 2
    assert "app.py:3" in out


def test_git_unknown_base_is_an_error(git_repo, capsys):
    code, _, err = run(["scan-diff", "--base", "definitely-not-a-ref"], capsys)
    assert code == 1
    assert "unknown git ref" in err


def test_git_clean_working_tree_exits_zero(git_repo, capsys):
    code, out, _ = run(["scan-diff"], capsys)
    assert code == 0
    assert "added=0" in out


# ---------------------------------------------------------------------------
# --format sarif | md
def test_cli_stdin_sarif_format(monkeypatch, capsys):
    diff = (
        "diff --git a/settings.py b/settings.py\n"
        "--- a/settings.py\n"
        "+++ b/settings.py\n"
        "@@ -1,1 +1,2 @@\n"
        " DEBUG = True\n"
        '+AWS_KEY = "' + AWS_KEY + '"\n'
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))
    code, out, _ = run(["scan-diff", "--stdin", "--format", "sarif"], capsys)
    assert code == 2
    doc = json.loads(out)
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    assert results[0]["ruleId"] == "secret.aws_access_key_id"
    assert results[0]["level"] == "error"
    location = results[0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "settings.py"
    assert location["region"]["startLine"] == 2
    assert results[0]["partialFingerprints"]["agentguard/v1"]
    assert AWS_KEY not in out
    assert doc["runs"][0]["properties"]["kind"] == "diff"


def test_cli_stdin_markdown_format(monkeypatch, capsys):
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+call 010-1234-5678 tomorrow\n"
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(diff))
    code, out, _ = run(["scan-diff", "--stdin", "--format", "md"], capsys)
    assert code == 0
    assert "pull request diff" in out
    assert "pii.kr_phone" in out
    assert "app.py:1" in out
    assert "https://rhrjgkrwk.github.io/agentguard/#pricing" in out


def test_cli_diff_finding_carries_stable_fingerprint(monkeypatch, capsys):
    line = "+AWS_KEY=" + AWS_KEY + "\n"
    payloads = []
    for _ in range(2):
        monkeypatch.setattr("sys.stdin", io.StringIO(line))
        code, out, _ = run(["scan-diff", "--stdin", "--json"], capsys)
        assert code == 2
        payloads.append(json.loads(out))
    first = payloads[0]["findings"][0]["fingerprint"]
    assert first
    assert first == payloads[1]["findings"][0]["fingerprint"]
