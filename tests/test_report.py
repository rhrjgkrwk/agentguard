"""Tests for the audit / compliance report (``agentguard report``)."""

import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from agentguard.cli import main
from agentguard.report import build_report, parse_since, render_report

RAW_KEY = "AKIAIOSFODNN7EXAMPLE"
FULL_HASH = "sha256:" + "a" * 32


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def iso(days_ago=0, hours_ago=0):
    stamp = datetime.now().astimezone() - timedelta(days=days_ago, hours=hours_ago)
    return stamp.isoformat(timespec="seconds")


def write_log(path: Path, entries):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(entry) for entry in entries) + "\n", encoding="utf-8")


def sample_entries():
    return [
        {
            "ts": iso(days_ago=3, hours_ago=2),
            "v": 1,
            "event": "scan",
            "source": "hook",
            "tool": "Bash",
            "context": "command",
            "decision": "block",
            "severity": "critical",
            "rules": [
                {"rule_id": "secret.aws_access_key_id", "severity": "critical", "action": "block"},
                {"rule_id": "pii.kr_rrn", "severity": "critical", "action": "block"},
            ],
            "findings": 2,
            "payload": FULL_HASH,
        },
        {
            "ts": iso(days_ago=2),
            "v": 1,
            "event": "scan",
            "source": "scan",
            "context": "repo",
            "decision": "warn",
            "severity": "low",
            "rules": ["pii.email"],
            "findings": 1,
            "files": 12,
            "grade": "B",
        },
        {
            "ts": iso(days_ago=5),
            "v": 1,
            "event": "scan",
            "source": "cli",
            "context": "text",
            "decision": "allow",
            "severity": "none",
            "rules": [],
            "findings": 0,
        },
        {
            "ts": iso(days_ago=1, hours_ago=1),
            "v": 1,
            "event": "scan",
            "source": "hook",
            "tool": "Write",
            "context": "text",
            "decision": "block",
            "severity": "critical",
            "rules": [{"rule_id": "secret.aws_access_key_id", "severity": "critical", "action": "block"}],
            "findings": 1,
            "payload": FULL_HASH,
            "excerpt": f"AWS_KEY={RAW_KEY}",
        },
        {
            "ts": iso(days_ago=20),
            "v": 1,
            "event": "scan",
            "source": "cli",
            "context": "sql",
            "decision": "block",
            "severity": "critical",
            "rules": ["sql.drop"],
            "findings": 1,
        },
        {
            "ts": iso(days_ago=2, hours_ago=1),
            "v": 1,
            "event": "spend",
            "source": "cli",
            "session": "s-1",
            "model": "claude-sonnet-4-5",
            "input_tokens": 100000,
            "output_tokens": 2000,
            "cache_read": 1000,
            "cache_write": 500,
            "cost_usd": 0.1,
            "session_total": 0.1,
            "day_total": 0.1,
            "decision": "allow",
        },
        {
            "ts": iso(days_ago=1, hours_ago=3),
            "v": 1,
            "event": "spend",
            "source": "cli",
            "session": "s-1",
            "model": "claude-sonnet-4-5",
            "input_tokens": 200000,
            "output_tokens": 4000,
            "cache_read": 0,
            "cache_write": 0,
            "cost_usd": 0.2,
            "session_total": 0.3,
            "day_total": 0.3,
            "decision": "allow",
        },
        {
            "ts": iso(days_ago=1, hours_ago=2),
            "v": 1,
            "event": "budget_block",
            "source": "cli",
            "session": "s-1",
            "model": "claude-sonnet-4-5",
            "input_tokens": 50000,
            "output_tokens": 0,
            "cost_usd": 0.0,
            "attempted_usd": 0.05,
            "session_total": 0.3,
            "day_total": 0.3,
            "decision": "block",
            "limit": "session",
        },
    ]


# ---------------------------------------------------------------------------
# empty state
def test_missing_log_is_clean_empty_state_for_every_format(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.jsonl"
    for fmt in ("text", "md", "html", "json"):
        code, out, err = run(["report", "--log", str(missing), "--format", fmt], capsys)
        assert code == 0, (fmt, err)
        assert out.strip(), fmt
        assert "Traceback" not in err
        if fmt == "json":
            payload = json.loads(out)
            assert payload["empty"] is True
            assert payload["events"]["total"] == 0
            assert payload["log_exists"] is False
        if fmt == "html":
            assert "<!DOCTYPE html>" in out
            assert "No audit events" in out
            assert "#pricing" in out
        if fmt == "md":
            assert "No audit events" in out


def test_empty_log_file_does_not_crash(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")
    code, out, _ = run(["report", "--log", str(log), "--format", "json"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert payload["empty"] is True
    assert payload["log_exists"] is True


def test_malformed_lines_are_skipped(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    log.write_text("{not json\n" + json.dumps({"ts": iso(), "event": "scan", "decision": "allow"}) + "\n", encoding="utf-8")
    code, out, _ = run(["report", "--log", str(log), "--format", "json", "--since", "all"], capsys)
    assert code == 0
    assert json.loads(out)["events"]["total"] == 1


def test_report_reads_default_home_ledger(tmp_path, capsys, isolated_home):
    write_log(isolated_home / "audit.jsonl", sample_entries())
    code, out, _ = run(["report", "--format", "json", "--since", "7d"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert payload["log"] == str(isolated_home / "audit.jsonl")
    assert payload["log_exists"] is True
    assert payload["events"]["total"] > 0


# ---------------------------------------------------------------------------
# aggregation
def test_window_and_counts(tmp_path):
    entries = sample_entries()
    now = datetime.now().astimezone()
    report = build_report(entries, log_path=tmp_path / "audit.jsonl", log_exists=True, since="7d", now=now)
    # 7d window: 4 scan entries + 2 spend + 1 budget_block; the 20-day sql.drop is out
    assert report["events"]["total"] == 7
    assert report["decisions"]["block"] == 3  # 2 scan blocks + 1 budget block
    assert report["decisions"]["warn"] == 1
    assert report["decisions"]["allow"] == 3  # 1 cleanup scan + 2 spend calls
    assert report["events"]["by_event"] == {"budget_block": 1, "scan": 4, "spend": 2}
    assert report["events"]["by_source"]["hook"] == 2
    # 20-day entry only appears with --since all
    everything = build_report(entries, log_path=tmp_path / "audit.jsonl", log_exists=True, since="all", now=now)
    assert everything["events"]["total"] == 8
    assert everything["decisions"]["block"] == 4


def test_top_rules_are_ranked_with_rule_metadata(tmp_path):
    now = datetime.now().astimezone()
    report = build_report(sample_entries(), log_exists=True, since="7d", now=now)
    top = report["top_rules"]
    assert top[0]["rule_id"] == "secret.aws_access_key_id"
    assert top[0]["count"] == 2
    assert top[0]["category"] == "secret"
    assert top[0]["severity"] == "critical"
    assert top[0]["action"] == "block"
    assert any(row["rule_id"] == "pii.email" for row in top)
    for row in top:
        assert row["rule_id"] in {item["rule_id"] for item in top}


def test_recent_blocks_are_newest_first_and_never_expose_raw_secrets(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    write_log(log, sample_entries())
    code, out, _ = run(["report", "--log", str(log), "--format", "json", "--since", "7d"], capsys)
    assert code == 0
    payload = json.loads(out)
    blocks = payload["recent_blocks"]
    assert len(blocks) == 3
    assert blocks[0]["ts"] >= blocks[1]["ts"] >= blocks[2]["ts"]
    assert blocks[0]["source"] == "hook"
    assert blocks[0]["payload"].startswith("sha256:")
    assert any(item["event"] == "budget_block" and item["limit"] == "session" for item in blocks)
    assert FULL_HASH not in out
    # the excerpt from the ledger is re-redacted by the engine before rendering
    assert RAW_KEY not in out
    assert "AKIA\u2026MPLE" in blocks[0]["excerpt"]


def test_spendguard_totals_and_budget_burn(tmp_path):
    now = datetime.now().astimezone()
    report = build_report(sample_entries(), log_exists=True, since="7d", now=now)
    spend = report["spend"]
    assert spend is not None
    assert spend["calls"] == 2
    assert spend["cost_usd"] == 0.3
    assert spend["tokens"]["input"] == 300000
    assert spend["tokens"]["output"] == 6000
    assert spend["tokens"]["cache_read"] == 1000
    assert spend["tokens"]["cache_write"] == 500
    assert spend["tokens"]["total"] == 307500
    assert spend["blocked_attempts"] == 1
    assert spend["blocked_usd"] == 0.05
    assert spend["session_total_usd"] == 0.3
    assert spend["budgets"]["session_usd"] == 2.0
    assert spend["session_burn_pct"] == 15.0
    assert spend["day_burn_pct"] == 3.0
    assert spend["models"][0]["model"] == "claude-sonnet-4-5"
    assert spend["models"][0]["calls"] == 2


def test_no_spend_events_means_no_spend_section():
    now = datetime.now().astimezone()
    entries = [entry for entry in sample_entries() if entry["event"] == "scan"]
    report = build_report(entries, log_exists=True, since="7d", now=now)
    assert report["spend"] is None
    text = render_report(report, "text")
    assert "SpendGuard: no spend events" in text


# ---------------------------------------------------------------------------
# --since parsing
def test_parse_since_variants():
    now = datetime(2026, 12, 20, 22, 0, tzinfo=datetime.now().astimezone().tzinfo)
    cutoff, label = parse_since("7d", now)
    assert (now - cutoff) == timedelta(days=7)
    assert label == "last 7d"
    cutoff, label = parse_since("30d", now)
    assert (now - cutoff) == timedelta(days=30)
    cutoff, _ = parse_since("2026-12-01", now)
    assert cutoff.year == 2026 and cutoff.month == 12 and cutoff.day == 1
    cutoff, label = parse_since("all", now)
    assert cutoff is None and label == "all"


def test_invalid_since_exits_1(tmp_path, capsys):
    code, _, err = run(["report", "--log", str(tmp_path / "x.jsonl"), "--since", "yesterday"], capsys)
    assert code == 1
    assert "invalid --since" in err


# ---------------------------------------------------------------------------
# --scan-json merge
def test_scan_json_merges_repo_grade(tmp_path, capsys, isolated_home):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config.py").write_text(f"AWS_KEY={RAW_KEY}\n", encoding="utf-8")
    (repo / "mig.sql").write_text("DELETE FROM customers;\n", encoding="utf-8")
    scan_json = tmp_path / "scan.json"
    scan_code, scan_out, _ = run(["scan", str(repo), "--format", "json"], capsys)
    assert scan_code == 2
    scan_json.write_text(scan_out, encoding="utf-8")

    log = tmp_path / "audit.jsonl"
    write_log(log, sample_entries()[:4])
    code, out, _ = run(
        ["report", "--log", str(log), "--format", "json", "--since", "7d", "--scan-json", str(scan_json)],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    scan = payload["scan"]
    assert scan["grade"] in {"A", "B", "C", "D", "F"}
    assert scan["counts"]["block"] >= 2
    assert scan["findings"], "masked findings should be carried into the report"
    assert RAW_KEY not in out, "scan excerpts must stay masked"

    html_code, html_out, _ = run(
        ["report", "--log", str(log), "--format", "html", "--since", "7d", "--scan-json", str(scan_json)],
        capsys,
    )
    assert html_code == 0
    assert "Repository audit" in html_out
    assert f"Grade {scan['grade']}" in html_out
    assert RAW_KEY not in html_out


def test_missing_scan_json_exits_1(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")
    code, _, err = run(["report", "--log", str(log), "--scan-json", str(tmp_path / "nope.json")], capsys)
    assert code == 1
    assert "not found" in err


# ---------------------------------------------------------------------------
# formats
def test_html_is_single_file_dark_mode_with_cta_and_no_cdn(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    write_log(log, sample_entries())
    code, out, _ = run(["report", "--log", str(log), "--format", "html", "--since", "7d"], capsys)
    assert code == 0
    lowered = out.lower()
    assert lowered.startswith("<!doctype html>")
    assert "<script" not in lowered
    assert "<link" not in lowered
    assert not re.search(r'src="https?://', lowered)
    assert "http" not in re.findall(r'<img[^>]*src="([^"]+)"', lowered)
    assert "#070a0f" in out  # dark background token
    assert "Total events" in out
    assert "Recent blocked cases" in out
    assert "SpendGuard" in out
    assert "bar-row" in out and "width:" in out
    assert "#pricing" in out
    assert "Pro $19/dev/mo" in out and "Team $79/team/mo" in out
    assert RAW_KEY not in out
    assert FULL_HASH not in out


def test_markdown_is_paste_ready(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    write_log(log, sample_entries())
    code, out, _ = run(["report", "--log", str(log), "--format", "md", "--since", "7d"], capsys)
    assert code == 0
    assert out.startswith("# \U0001f6e1\ufe0f AgentGuard audit report")
    assert "## Top rules" in out
    assert "## Recent blocks (masked)" in out
    assert "## SpendGuard" in out
    assert "| `secret.aws_access_key_id` | 2 |" in out
    assert "#pricing" in out
    assert RAW_KEY not in out


def test_text_format_summarises_everything(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    write_log(log, sample_entries())
    code, out, _ = run(["report", "--log", str(log), "--since", "7d"], capsys)
    assert code == 0
    assert "audit report" in out
    assert "block 3" in out and "warn 1" in out and "allow 3" in out
    assert "Top rules:" in out
    assert "SpendGuard: 2 call(s)" in out
    assert "session $0.3000/$2.0000 (15.0%)" in out
    assert RAW_KEY not in out


def test_out_writes_file_and_keeps_stdout_clean(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    write_log(log, sample_entries())
    target = tmp_path / "reports" / "audit.html"
    code, out, err = run(
        ["report", "--log", str(log), "--format", "html", "--since", "7d", "--out", str(target)],
        capsys,
    )
    assert code == 0
    assert out == ""
    assert "wrote html report" in err
    assert target.exists()
    content = target.read_text(encoding="utf-8")
    assert content.startswith("<!DOCTYPE html>")
    assert "Total events" in content
