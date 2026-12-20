"""Audit and compliance report (``agentguard report``).

Reads the local append-only ledger (``~/.agentguard/audit.jsonl`` or ``--log PATH``) and
turns it into a report a team can paste into a PR, a Slack thread, a weekly review or an
audit binder:

* total events and block / warn / allow counts for a window (``7d``, ``30d``, a date, ``all``),
* rule ids ranked by how often they fired,
* the most recent blocked cases — masked excerpts and truncated payload hashes only, the
  raw secret is never stored in the ledger and is never rendered here,
* SpendGuard token / cost totals and budget burn when spend events exist,
* optionally a whole-repository audit grade merged from ``agentguard scan --format json``.

``--format html`` produces one self-contained dark-mode HTML file (no CDN, no JS), so it
opens from disk or as a CI artifact. A missing or empty log is a clean empty-state report
with exit code 0, never a crash.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import __version__
from .ledger import AuditLedger
from .policy import Policy
from .rules import SEVERITY_ORDER, RuleSet, load_rules_data

SITE_URL = "https://rhrjgkrwk.github.io/agentguard/"
PRICING_URL = "https://rhrjgkrwk.github.io/agentguard/#pricing"
DEFAULT_SINCE = "30d"
DEFAULT_TOP_RULES = 8
DEFAULT_RECENT_BLOCKS = 10
MAX_SCAN_FINDINGS = 10

VALID_DECISIONS = ("block", "warn", "allow")
VALID_SEVERITIES = ("critical", "high", "medium", "low")


# ---------------------------------------------------------------------------
# time window
def parse_since(value: Optional[str], now: Optional[datetime] = None) -> Tuple[Optional[datetime], str]:
    """Turn ``7d`` / ``30d`` / ``YYYY-MM-DD`` / ``all`` into a cutoff timestamp.

    Returns ``(cutoff, label)``. ``cutoff`` is ``None`` for ``all``. Raises ``ValueError``
    for anything else so the CLI exits 1 with a readable message.
    """
    label = DEFAULT_SINCE if value is None else str(value).strip()
    text = label.lower()
    if text in ("all", "any", "*"):
        return None, "all"
    reference = now or datetime.now().astimezone()
    match = re.fullmatch(r"(\d+)\s*([dwh])", text)
    if match:
        amount = int(match.group(1))
        if amount <= 0:
            raise ValueError(f"invalid --since value: {value!r} (use 7d, 30d, YYYY-MM-DD or all)")
        unit = match.group(2)
        delta = timedelta(days=amount) if unit == "d" else timedelta(weeks=amount) if unit == "w" else timedelta(hours=amount)
        return reference - delta, f"last {label}"
    try:
        parsed = datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise ValueError(f"invalid --since value: {value!r} (use 7d, 30d, YYYY-MM-DD or all)") from None
    local_tz = reference.tzinfo
    cutoff = parsed.replace(tzinfo=local_tz) if local_tz else parsed.astimezone()
    return cutoff, f"since {label}"


def _parse_ts(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.astimezone()
    return parsed


def _iso(value: datetime) -> str:
    return value.astimezone().isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# helpers
_ENGINE: Any = None


def _redact_excerpt(text: str) -> str:
    """Run any free-form log excerpt through the rule engine so a secret never leaks out.

    AgentGuard's own ledger never stores raw secrets (masked excerpt + payload hash), but
    ``report`` may read a ledger produced by an older build or a custom collector, so any
    excerpt that does exist is redacted again before it can reach a report.
    """
    global _ENGINE
    if _ENGINE is None:
        from .engine import GuardEngine

        _ENGINE = GuardEngine()
    result = _ENGINE.scan(str(text), "auto")
    redacted = result.redacted_text or str(text)
    flat = " ".join(redacted.split())
    return flat if len(flat) <= 160 else flat[:159] + "\u2026"


def _mask_hash(value: Any) -> Optional[str]:
    if not value:
        return None
    text = str(value)
    if text.startswith("sha256:"):
        body = text[len("sha256:"):]
        if len(body) <= 16:
            return "sha256:" + body
        return f"sha256:{body[:8]}\u2026{body[-4:]}"
    return text[:8] + "\u2026" if len(text) > 12 else text


def _entry_rules(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normalise the different ``rules`` shapes written by the CLI, hook and proxy."""
    raw = entry.get("rules")
    out: List[Dict[str, Any]] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str) and item:
                out.append({"rule_id": item})
            elif isinstance(item, dict):
                rule_id = item.get("rule_id") or item.get("id")
                if rule_id:
                    out.append(
                        {
                            "rule_id": str(rule_id),
                            "severity": item.get("severity"),
                            "action": item.get("action"),
                        }
                    )
    return out


def _rule_metadata(rules_data: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    data = rules_data or load_rules_data()
    meta: Dict[str, Dict[str, Any]] = {}
    for raw in data.get("detectors") or []:
        if isinstance(raw, dict) and raw.get("id"):
            meta[str(raw["id"])] = {
                "name": raw.get("name", ""),
                "category": raw.get("category", ""),
                "severity": raw.get("severity", ""),
                "action": raw.get("action", ""),
            }
    entropy = data.get("entropy") or {}
    if entropy.get("id"):
        meta[str(entropy["id"])] = {
            "name": entropy.get("name", "High-entropy token"),
            "category": entropy.get("category", "secret"),
            "severity": entropy.get("severity", "medium"),
            "action": entropy.get("action", "warn"),
        }
    return meta


def _spend_summary(entries: Sequence[Dict[str, Any]], policy: Optional[Policy]) -> Optional[Dict[str, Any]]:
    spend_events = [entry for entry in entries if entry.get("event") in ("spend", "budget_block")]
    if not spend_events:
        return None
    calls = [entry for entry in spend_events if entry.get("event") == "spend"]
    blocks = [entry for entry in spend_events if entry.get("event") == "budget_block"]

    def _int(entry: Dict[str, Any], key: str) -> int:
        try:
            return int(entry.get(key) or 0)
        except (TypeError, ValueError):
            return 0

    def _float(entry: Dict[str, Any], key: str) -> float:
        try:
            return float(entry.get(key) or 0.0)
        except (TypeError, ValueError):
            return 0.0

    input_tokens = sum(_int(entry, "input_tokens") for entry in calls)
    output_tokens = sum(_int(entry, "output_tokens") for entry in calls)
    cache_read = sum(_int(entry, "cache_read") for entry in calls)
    cache_write = sum(_int(entry, "cache_write") for entry in calls)
    cost_usd = round(sum(_float(entry, "cost_usd") for entry in calls), 6)
    blocked_usd = round(sum(_float(entry, "attempted_usd") for entry in blocks), 6)

    models: Dict[str, Dict[str, Any]] = {}
    for entry in calls:
        name = str(entry.get("model") or "unknown")
        bucket = models.setdefault(name, {"model": name, "calls": 0, "cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0})
        bucket["calls"] += 1
        bucket["cost_usd"] = round(bucket["cost_usd"] + _float(entry, "cost_usd"), 6)
        bucket["input_tokens"] += _int(entry, "input_tokens")
        bucket["output_tokens"] += _int(entry, "output_tokens")
    model_rows = sorted(models.values(), key=lambda row: (-row["cost_usd"], row["model"]))

    ordered = sorted(spend_events, key=lambda entry: (_parse_ts(entry.get("ts")) or datetime.min.astimezone(),))
    latest = ordered[-1]
    session_total = round(_float(latest, "session_total"), 6)
    day_total = round(_float(latest, "day_total"), 6)
    # Fall back to the sum when a custom ledger omitted the running totals.
    if session_total == 0.0 and cost_usd:
        session_total = cost_usd
    if day_total == 0.0 and cost_usd:
        day_total = cost_usd

    budgets = dict((policy.budgets() if policy else {}) or {})
    defaults = load_rules_data().get("budgets", {}) or {}
    session_budget = float(budgets.get("session_usd", defaults.get("session_usd", 2.0)) or 0.0)
    daily_budget = float(budgets.get("daily_usd", defaults.get("daily_usd", 10.0)) or 0.0)
    warn_at = float(budgets.get("warn_at", defaults.get("warn_at", 0.75)) or 0.0)

    def _pct(total: float, budget: float) -> Optional[float]:
        if budget <= 0:
            return None
        return round(total / budget * 100, 1)

    return {
        "calls": len(calls),
        "blocked_attempts": len(blocks),
        "cost_usd": cost_usd,
        "blocked_usd": blocked_usd,
        "tokens": {
            "input": input_tokens,
            "output": output_tokens,
            "cache_read": cache_read,
            "cache_write": cache_write,
            "total": input_tokens + output_tokens + cache_read + cache_write,
        },
        "models": model_rows,
        "session_total_usd": session_total,
        "day_total_usd": day_total,
        "budgets": {
            "session_usd": session_budget,
            "daily_usd": daily_budget,
            "warn_at": warn_at,
        },
        "session_burn_pct": _pct(session_total, session_budget),
        "day_burn_pct": _pct(day_total, daily_budget),
    }


def load_scan_json(path: Path) -> Dict[str, Any]:
    """Load ``agentguard scan --format json`` output for the repository-audit section."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"scan JSON file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"scan JSON is not readable: {path} ({exc})") from exc
    if not isinstance(data, dict):
        raise ValueError(f"scan JSON must be a JSON object: {path}")
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    findings: List[Dict[str, Any]] = []
    raw_findings = data.get("findings") if isinstance(data.get("findings"), list) else []
    for item in raw_findings[:MAX_SCAN_FINDINGS]:
        if not isinstance(item, dict):
            continue
        excerpt = item.get("excerpt")
        findings.append(
            {
                "file": str(item.get("file", "")),
                "line": item.get("line", 0),
                "rule_id": str(item.get("rule_id", "")),
                "name": str(item.get("name", "")),
                "category": str(item.get("category", "")),
                "severity": str(item.get("severity", "")),
                "action": str(item.get("action", "")),
                "excerpt": _redact_excerpt(str(excerpt)) if excerpt else "",
                "message": str(item.get("message", "")),
            }
        )
    return {
        "root": data.get("root"),
        "kind": data.get("kind", "repo"),
        "grade": data.get("grade"),
        "score": data.get("score"),
        "decision": data.get("decision"),
        "files_scanned": data.get("files_scanned"),
        "lines_scanned": data.get("lines_scanned"),
        "counts": {
            "total": counts.get("total", len(raw_findings)),
            "block": counts.get("block", 0),
            "warn": counts.get("warn", 0),
            "critical": counts.get("critical", 0),
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
        },
        "version": data.get("version"),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# aggregation
def build_report(
    entries: Iterable[Dict[str, Any]],
    *,
    log_path: Optional[Path] = None,
    log_exists: bool = False,
    since: str = DEFAULT_SINCE,
    now: Optional[datetime] = None,
    scan: Optional[Dict[str, Any]] = None,
    policy: Optional[Policy] = None,
    rules_data: Optional[Dict[str, Any]] = None,
    top_rules: int = DEFAULT_TOP_RULES,
    recent_blocks: int = DEFAULT_RECENT_BLOCKS,
) -> Dict[str, Any]:
    reference = now or datetime.now().astimezone()
    cutoff, label = parse_since(since, reference)
    rule_meta = _rule_metadata(rules_data)

    all_entries = [entry for entry in entries if isinstance(entry, dict)]
    window: List[Dict[str, Any]] = []
    for entry in all_entries:
        if cutoff is None:
            window.append(entry)
            continue
        stamp = _parse_ts(entry.get("ts"))
        if stamp is not None and stamp >= cutoff:
            window.append(entry)

    by_event: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    decisions = {key: 0 for key in VALID_DECISIONS}
    severity = {key: 0 for key in VALID_SEVERITIES}
    rule_counts: Dict[str, int] = {}
    rule_hints: Dict[str, Dict[str, Any]] = {}

    for entry in window:
        event = str(entry.get("event") or "unknown")
        by_event[event] = by_event.get(event, 0) + 1
        source = str(entry.get("source") or "unknown")
        by_source[source] = by_source.get(source, 0) + 1
        decision = str(entry.get("decision") or "").lower()
        if decision in decisions:
            decisions[decision] += 1
        sev = str(entry.get("severity") or "").lower()
        if sev in severity:
            severity[sev] += 1
        for item in _entry_rules(entry):
            rule_id = item["rule_id"]
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
            hint = rule_hints.setdefault(rule_id, {})
            if item.get("severity") and not hint.get("severity"):
                hint["severity"] = item["severity"]
            if item.get("action") and not hint.get("action"):
                hint["action"] = item["action"]

    top_rows: List[Dict[str, Any]] = []
    for rule_id, count in sorted(rule_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:top_rules]:
        meta = rule_meta.get(rule_id, {})
        hint = rule_hints.get(rule_id, {})
        top_rows.append(
            {
                "rule_id": rule_id,
                "count": count,
                "name": meta.get("name", ""),
                "category": meta.get("category", "custom"),
                "severity": meta.get("severity") or hint.get("severity") or "",
                "action": meta.get("action") or hint.get("action") or "",
            }
        )

    block_entries = [entry for entry in window if str(entry.get("decision") or "").lower() == "block"]
    block_entries.sort(key=lambda entry: _parse_ts(entry.get("ts")) or datetime.min.astimezone(), reverse=True)
    recent: List[Dict[str, Any]] = []
    for entry in block_entries[:recent_blocks]:
        rules = [item["rule_id"] for item in _entry_rules(entry)]
        excerpt_raw = entry.get("excerpt") or entry.get("message")
        recent.append(
            {
                "ts": entry.get("ts"),
                "event": entry.get("event") or "scan",
                "source": entry.get("source") or "unknown",
                "tool": entry.get("tool"),
                "context": entry.get("context"),
                "severity": entry.get("severity"),
                "rules": rules,
                "payload": _mask_hash(entry.get("payload")),
                "limit": entry.get("limit"),
                "excerpt": _redact_excerpt(str(excerpt_raw)) if excerpt_raw else None,
            }
        )

    report: Dict[str, Any] = {
        "tool": "agentguard",
        "version": __version__,
        "generated_at": _iso(reference),
        "log": str(log_path) if log_path else None,
        "log_exists": bool(log_exists),
        "since": label,
        "window_start": _iso(cutoff) if cutoff is not None else None,
        "events": {
            "total": len(window),
            "by_event": dict(sorted(by_event.items())),
            "by_source": dict(sorted(by_source.items())),
        },
        "decisions": decisions,
        "severity": severity,
        "top_rules": top_rows,
        "recent_blocks": recent,
        "spend": _spend_summary(window, policy),
        "scan": scan,
        "empty": len(window) == 0,
    }
    return report


# ---------------------------------------------------------------------------
# renderers: text
def _fmt_usd(value: Optional[float]) -> str:
    if value is None:
        return "n/a"
    return f"${value:,.4f}"


def _short_rules(rules: Sequence[str], limit: int = 6) -> Tuple[List[str], int]:
    cleaned = [str(rule) for rule in rules if rule]
    if len(cleaned) <= limit:
        return cleaned, 0
    return cleaned[:limit], len(cleaned) - limit


def render_text(report: Dict[str, Any]) -> str:
    events = report["events"]
    decisions = report["decisions"]
    severity = report["severity"]
    lines: List[str] = [f"AgentGuard {report['version']} \u00b7 audit report"]
    window = f"window: {report['since']}"
    if report.get("window_start"):
        window += f" (from {report['window_start'][:10]})"
    log_line = report.get("log") or "(no log path)"
    if not report.get("log_exists"):
        log_line += " [not found]"
    lines.append(f"log: {log_line} \u00b7 {window} \u00b7 generated {report['generated_at']}")
    lines.append(
        f"events {events['total']} \u00b7 block {decisions['block']} \u00b7 warn {decisions['warn']} \u00b7 allow {decisions['allow']}"
    )
    if report["empty"]:
        lines.append("")
        lines.append("No audit events in this window. Nothing to report \u2014 run `agentguard init` or `agentguard scan .` first.")
    else:
        if report["top_rules"]:
            lines.append("")
            lines.append("Top rules:")
            for row in report["top_rules"]:
                meta = "/".join(part for part in (row["category"], row["severity"], row["action"]) if part)
                lines.append(f"  {row['count']:>4}  {row['rule_id']:<32} {meta:<26} {row['name']}")
        sev_line = " \u00b7 ".join(f"{key} {severity[key]}" for key in VALID_SEVERITIES)
        lines.append("")
        lines.append(f"Severity: {sev_line}")
        if report["recent_blocks"]:
            lines.append("")
            lines.append("Recent blocks (masked):")
            for item in report["recent_blocks"]:
                where = item.get("tool") or item.get("context") or item.get("source")
                shown, extra = _short_rules(item["rules"])
                rules = ", ".join(shown) or ("budget:" + str(item["limit"]) if item.get("limit") else "policy")
                if extra:
                    rules += f" (+{extra} more)"
                payload = item.get("payload") or "-"
                lines.append(f"  {item.get('ts') or '?'}  {item.get('source')} / {where}  {item.get('severity') or '-'}  {rules}  payload {payload}")
    spend = report.get("spend")
    if spend:
        lines.append("")
        burn = []
        if spend.get("session_burn_pct") is not None:
            burn.append(f"session {_fmt_usd(spend['session_total_usd'])}/{_fmt_usd(spend['budgets']['session_usd'])} ({spend['session_burn_pct']}%)")
        if spend.get("day_burn_pct") is not None:
            burn.append(f"day {_fmt_usd(spend['day_total_usd'])}/{_fmt_usd(spend['budgets']['daily_usd'])} ({spend['day_burn_pct']}%)")
        lines.append(
            f"SpendGuard: {spend['calls']} call(s) \u00b7 {_fmt_usd(spend['cost_usd'])} \u00b7 "
            f"tokens {spend['tokens']['total']:,} (in {spend['tokens']['input']:,} / out {spend['tokens']['output']:,}) \u00b7 "
            f"{spend['blocked_attempts']} budget block(s)"
        )
        if burn:
            lines.append("  " + " \u00b7 ".join(burn))
    elif not report["empty"]:
        lines.append("")
        lines.append("SpendGuard: no spend events in this window")
    scan = report.get("scan")
    if scan:
        counts = scan.get("counts") or {}
        lines.append("")
        lines.append(
            f"Repo audit: {scan.get('root')} \u00b7 GRADE {scan.get('grade')} ({scan.get('score')}/100) \u00b7 "
            f"{str(scan.get('decision', '')).upper()} \u00b7 {counts.get('total', 0)} finding(s) "
            f"({counts.get('block', 0)} block, {counts.get('warn', 0)} warn) \u00b7 {scan.get('files_scanned', 0)} files"
        )
    lines.append("")
    lines.append("Next: agentguard report --format html --out audit-report.html \u00b7 --format md \u00b7 --format json")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# renderers: markdown
def _md(value: Any) -> str:
    return " ".join(str(value if value is not None else "").split()).replace("|", "\\|")


def render_markdown(report: Dict[str, Any]) -> str:
    events = report["events"]
    decisions = report["decisions"]
    severity = report["severity"]
    lines: List[str] = [
        f"# \U0001f6e1\ufe0f AgentGuard audit report \u2014 {report['since']}",
        "",
        f"**{decisions['block']} block** \u00b7 **{decisions['warn']} warn** \u00b7 **{decisions['allow']} allow** \u00b7 "
        f"{events['total']} event(s) \u00b7 AgentGuard {report['version']} \u00b7 {report['generated_at'][:10]}",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Audit log | {_md(report.get('log') or 'n/a')}{'' if report.get('log_exists') else ' (not found)'} |",
        f"| Window | {_md(report['since'])} |",
        f"| Total events | {events['total']} |",
        f"| Decisions | {decisions['block']} block \u00b7 {decisions['warn']} warn \u00b7 {decisions['allow']} allow |",
    ]
    if report["empty"]:
        lines.extend(["", "No audit events in this window. Nothing to report \u2014 run `agentguard init` or `agentguard scan .` first."])
    else:
        lines.extend(
            [
                "",
                "## Severity distribution",
                "",
                "| Critical | High | Medium | Low |",
                "| ---: | ---: | ---: | ---: |",
                f"| {severity['critical']} | {severity['high']} | {severity['medium']} | {severity['low']} |",
            ]
        )
        lines.extend(["", "## Top rules", ""])
        if report["top_rules"]:
            lines.extend(["| Rule | Count | Category | Severity | Action | What it catches |", "| --- | ---: | --- | --- | --- | --- |"])
            for row in report["top_rules"]:
                lines.append(
                    f"| `{_md(row['rule_id'])}` | {row['count']} | {_md(row['category'])} | "
                    f"{_md(row['severity'])} | {_md(row['action'])} | {_md(row['name'])} |"
                )
        else:
            lines.append("No rule-based findings in this window.")
        lines.extend(["", "## Recent blocks (masked)", ""])
        if report["recent_blocks"]:
            lines.extend(
                [
                    "| When | Source | Tool / context | Severity | Rules | Payload |",
                    "| --- | --- | --- | --- | --- | --- |",
                ]
            )
            for item in report["recent_blocks"]:
                where = item.get("tool") or item.get("context") or "-"
                shown, extra = _short_rules(item["rules"])
                rules = ", ".join(f"`{_md(rule)}`" for rule in shown) or (
                    f"budget:{_md(item['limit'])}" if item.get("limit") else "policy"
                )
                if extra:
                    rules += f" (+{extra} more)"
                lines.append(
                    f"| {_md(item.get('ts') or '?')} | {_md(item.get('source'))} | {_md(where)} | "
                    f"{_md(item.get('severity') or '-')} | {rules} | `{_md(item.get('payload') or '-')}` |"
                )
            lines.append("")
            lines.append("> Raw secrets are never written to the ledger: each row shows masked rule ids and a truncated SHA-256 payload hash.")
        else:
            lines.append("No blocked decisions in this window.")
    spend = report.get("spend")
    if spend:
        lines.extend(
            [
                "",
                "## SpendGuard",
                "",
                "| Metric | Value |",
                "| --- | --- |",
                f"| Model calls | {spend['calls']} |",
                f"| Cost | {_fmt_usd(spend['cost_usd'])} |",
                f"| Tokens | {spend['tokens']['total']:,} (in {spend['tokens']['input']:,} \u00b7 out {spend['tokens']['output']:,} \u00b7 cache {spend['tokens']['cache_read'] + spend['tokens']['cache_write']:,}) |",
                f"| Session budget | {_fmt_usd(spend['session_total_usd'])} / {_fmt_usd(spend['budgets']['session_usd'])}"
                + (f" ({spend['session_burn_pct']}%)" if spend.get("session_burn_pct") is not None else "")
                + " |",
                f"| Daily budget | {_fmt_usd(spend['day_total_usd'])} / {_fmt_usd(spend['budgets']['daily_usd'])}"
                + (f" ({spend['day_burn_pct']}%)" if spend.get("day_burn_pct") is not None else "")
                + " |",
                f"| Budget blocks | {spend['blocked_attempts']} ({_fmt_usd(spend['blocked_usd'])} refused) |",
            ]
        )
    elif not report["empty"]:
        lines.extend(["", "## SpendGuard", "", "No spend events in this window."])
    scan = report.get("scan")
    if scan:
        counts = scan.get("counts") or {}
        lines.extend(
            [
                "",
                "## Repository audit",
                "",
                f"**Grade {_md(scan.get('grade'))}** ({_md(scan.get('score'))}/100) \u00b7 **{_md(str(scan.get('decision', '')).upper())}** \u00b7 "
                f"`{_md(scan.get('root'))}` \u00b7 {_md(scan.get('files_scanned'))} files \u00b7 "
                f"{counts.get('total', 0)} finding(s) ({counts.get('block', 0)} block \u00b7 {counts.get('warn', 0)} warn)",
                "",
            ]
        )
        if scan.get("findings"):
            lines.extend(["| Action | Severity | Rule | Location | What matched (masked) |", "| --- | --- | --- | --- | --- |"])
            for item in scan["findings"]:
                location = f"{item['file']}:{item['line']}"
                lines.append(
                    f"| {_md(str(item['action']).upper())} | {_md(item['severity'])} | `{_md(item['rule_id'])}` | "
                    f"`{_md(location)}` | `{_md(item.get('excerpt') or '')}` |"
                )
    lines.extend(
        [
            "",
            "---",
            f"<sub>Generated locally by [AgentGuard]({SITE_URL}) {report['version']} \u2014 MIT, zero dependencies, "
            "nothing uploaded. Need a hosted audit trail, Slack/Telegram alerts and central policy? "
            f"[Pro $19/dev/mo \u00b7 Team $79/team/mo early access]({PRICING_URL}).</sub>",
            "",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# renderers: html (single self-contained dark-mode document)
def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


_HTML_CSS = """
:root { --bg:#070a0f; --panel:#111823; --panel-2:#151d29; --line:#1f2a38; --line-soft:#182231;
  --text:#e7eef7; --muted:#8b9bb0; --muted-2:#64748b; --green:#35e08a; --amber:#ffc453;
  --red:#ff5f5f; --blue:#63b3ff; --violet:#a78bfa;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Arial, sans-serif; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font-family:var(--sans); font-size:15px; line-height:1.55; }
body::before { content:""; position:fixed; inset:0; pointer-events:none;
  background: radial-gradient(900px 500px at 12% -10%, rgba(53,224,138,.14), transparent 60%),
              radial-gradient(700px 420px at 88% 0%, rgba(99,179,255,.10), transparent 60%); }
.wrap { max-width:1080px; margin:0 auto; padding:36px 22px 56px; position:relative; }
header { display:flex; flex-wrap:wrap; gap:14px; align-items:flex-end; justify-content:space-between;
  border-bottom:1px solid var(--line-soft); padding-bottom:20px; margin-bottom:24px; }
.brand { display:flex; align-items:center; gap:10px; font-weight:750; font-size:20px; letter-spacing:-.01em; }
.mark { width:30px; height:30px; border-radius:9px; display:grid; place-items:center;
  background:linear-gradient(140deg, var(--green), #1c9e6a 60%, #0f6b47); color:#04130b; font-weight:800; }
h1 { font-size:clamp(24px,3.2vw,34px); margin:0; letter-spacing:-.02em; }
h2 { font-size:18px; margin:0 0 14px; letter-spacing:-.01em; }
h3 { font-size:15px; margin:0 0 10px; }
.sub { color:var(--muted); font-size:13px; margin-top:4px; }
.sub code, .mono { font-family:var(--mono); font-size:12px; color:#b9c9da; }
.kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:22px; }
.kpi { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:18px 18px 16px; }
.kpi .label { font-family:var(--mono); font-size:11px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted-2); }
.kpi .value { font-size:32px; font-weight:760; letter-spacing:-.03em; margin-top:4px; line-height:1.1; }
.kpi .hint { color:var(--muted); font-size:12px; margin-top:4px; }
.kpi.block { border-color:rgba(255,95,95,.35); } .kpi.block .value { color:var(--red); }
.kpi.warn { border-color:rgba(255,196,83,.3); } .kpi.warn .value { color:var(--amber); }
.kpi.allow { border-color:rgba(53,224,138,.3); } .kpi.allow .value { color:var(--green); }
.kpi.grade .value { color:var(--green); }
.grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-bottom:18px; }
.panel { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:20px; }
.bar-row { display:grid; grid-template-columns:170px 1fr 48px; gap:10px; align-items:center; margin:8px 0; font-family:var(--mono); font-size:12px; }
.bar-row .name { color:#cfe0f0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.bar-row .count { text-align:right; color:var(--muted); }
.bar { height:9px; border-radius:6px; background:#0a0f16; border:1px solid var(--line-soft); overflow:hidden; }
.bar > i { display:block; height:100%; border-radius:6px; background:linear-gradient(90deg, var(--green), #7ef0b4); }
.bar.critical > i { background:linear-gradient(90deg, #ff8a5c, var(--red)); }
.bar.high > i { background:linear-gradient(90deg, #ffb27a, #ff8a5c); }
.bar.medium > i { background:linear-gradient(90deg, var(--amber), #ffb27a); }
.bar.low > i { background:linear-gradient(90deg, var(--blue), #9fd0ff); }
table { width:100%; border-collapse:collapse; font-size:13px; }
th { text-align:left; font-family:var(--mono); font-size:10.5px; letter-spacing:.07em; text-transform:uppercase;
  color:var(--muted-2); padding:8px 10px; border-bottom:1px solid var(--line); }
td { padding:8px 10px; border-bottom:1px solid var(--line-soft); color:var(--muted); vertical-align:top; }
td.mono { color:#cfe0f0; white-space:nowrap; }
.badge { display:inline-block; font-family:var(--mono); font-size:10.5px; padding:1px 6px; border-radius:5px; text-transform:uppercase; letter-spacing:.04em; }
.badge.block, .badge.critical { background:rgba(255,95,95,.16); color:#ff9c9c; }
.badge.warn, .badge.medium { background:rgba(255,196,83,.16); color:var(--amber); }
.badge.allow, .badge.low { background:rgba(99,179,255,.16); color:var(--blue); }
.badge.high { background:rgba(255,140,66,.16); color:#ffb27a; }
.meter { height:10px; border-radius:6px; background:#0a0f16; border:1px solid var(--line-soft); overflow:hidden; margin:6px 0 12px; }
.meter > i { display:block; height:100%; background:linear-gradient(90deg, var(--green), #7ef0b4); }
.meter.over > i, .meter.hot > i { background:linear-gradient(90deg, #ff8a5c, var(--red)); }
.spend-line { display:flex; justify-content:space-between; font-family:var(--mono); font-size:12px; color:var(--muted); margin:4px 0; }
.spend-line b { color:var(--text); }
.empty { text-align:center; padding:44px 20px; color:var(--muted); background:var(--panel); border:1px solid var(--line); border-radius:14px; }
.empty b { display:block; color:var(--text); font-size:17px; margin-bottom:6px; }
.scan-head { display:flex; align-items:center; gap:16px; flex-wrap:wrap; margin-bottom:12px; }
.grade-badge { width:58px; height:58px; border-radius:14px; display:grid; place-items:center; font-size:28px; font-weight:800;
  background:rgba(53,224,138,.12); border:1px solid rgba(53,224,138,.35); color:var(--green); }
.grade-badge.C, .grade-badge.D { background:rgba(255,196,83,.12); border-color:rgba(255,196,83,.35); color:var(--amber); }
.grade-badge.F { background:rgba(255,95,95,.12); border-color:rgba(255,95,95,.35); color:var(--red); }
.tip { color:var(--muted); font-size:12.5px; margin-top:10px; }
.cta { margin-top:26px; background:linear-gradient(180deg, rgba(53,224,138,.09), rgba(53,224,138,.02));
  border:1px solid rgba(53,224,138,.3); border-radius:16px; padding:22px; display:flex; flex-wrap:wrap; gap:16px; align-items:center; justify-content:space-between; }
.cta p { margin:0; color:var(--muted); font-size:13.5px; max-width:640px; }
.cta a { display:inline-block; background:var(--green); color:#04130b; font-weight:700; text-decoration:none;
  padding:10px 16px; border-radius:10px; font-size:14px; }
.cta a.ghost { background:transparent; color:var(--text); border:1px solid var(--line); margin-left:8px; }
footer { margin-top:24px; color:var(--muted-2); font-size:12px; }
@media (max-width: 820px) { .kpis { grid-template-columns:1fr 1fr; } .grid { grid-template-columns:1fr; } .bar-row { grid-template-columns:120px 1fr 40px; } }
"""


def _bar_row(name: str, count: int, maximum: int, cls: str = "", title: str = "") -> str:
    width = 0 if maximum <= 0 else max(2, round(count / maximum * 100)) if count > 0 else 0
    title_attr = f' title="{_e(title)}"' if title else ""
    return (
        f'<div class="bar-row"{title_attr}><span class="name monospace">{_e(name)}</span>'
        f'<span class="bar {_e(cls)}"><i style="width:{width}%"></i></span>'
        f'<span class="count">{count}</span></div>'
    )


def render_html(report: Dict[str, Any]) -> str:
    events = report["events"]
    decisions = report["decisions"]
    severity = report["severity"]
    spend = report.get("spend")
    scan = report.get("scan")
    title = f"AgentGuard audit report \u2014 {report['since']}"
    parts: List[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8" />',
        '<meta name="viewport" content="width=device-width, initial-scale=1" />',
        f"<title>{_e(title)}</title>",
        f"<style>{_HTML_CSS}</style>",
        "</head>",
        "<body>",
        '<main class="wrap">',
    ]
    log_line = report.get("log") or "no log path"
    if not report.get("log_exists"):
        log_line += " (not found)"
    window = report["since"] + (f" \u00b7 from {report['window_start'][:10]}" if report.get("window_start") else "")
    parts.append(
        "<header>"
        '<div><div class="brand"><span class="mark">AG</span> AgentGuard <span class="mono" style="font-weight:400;color:var(--muted-2)">v' + _e(report["version"]) + "</span></div>"
        f'<h1>Audit &amp; compliance report</h1>'
        f'<div class="sub">log <code>{_e(log_line)}</code> \u00b7 window <code>{_e(window)}</code> \u00b7 generated <code>{_e(report["generated_at"])}</code></div></div>'
        f'<div class="sub">Agent decisions from the local ledger \u2014 secrets masked, nothing uploaded.</div>'
        "</header>"
    )

    # KPI cards
    top_rule = report["top_rules"][0]["rule_id"] if report["top_rules"] else "\u2014"
    kpis: List[str] = [
        f'<div class="kpi"><div class="label">Total events</div><div class="value">{events["total"]}</div>'
        f'<div class="hint">{_e(report["since"])} window</div></div>',
        f'<div class="kpi block"><div class="label">Blocked</div><div class="value">{decisions["block"]}</div>'
        f'<div class="hint">exit 2 decisions stopped</div></div>',
        f'<div class="kpi warn"><div class="label">Warnings</div><div class="value">{decisions["warn"]}</div>'
        f'<div class="hint">ask / flagged for review</div></div>',
        f'<div class="kpi allow"><div class="label">Allowed</div><div class="value">{decisions["allow"]}</div>'
        f'<div class="hint">top rule: {_e(top_rule)}</div></div>',
    ]
    if scan:
        grade = str(scan.get("grade") or "?")
        kpis.append(
            f'<div class="kpi grade"><div class="label">Repo grade</div><div class="value">{_e(grade)}</div>'
            f'<div class="hint">{_e(scan.get("score"))}/100 \u00b7 {_e(scan.get("files_scanned"))} files</div></div>'
        )
    if spend:
        kpis.append(
            f'<div class="kpi"><div class="label">Spend</div><div class="value">${spend["cost_usd"]:.4f}</div>'
            f'<div class="hint">{spend["calls"]} call(s) \u00b7 {spend["blocked_attempts"]} budget block(s)</div></div>'
        )
    parts.append('<section class="kpis">' + "".join(kpis) + "</section>")

    if report["empty"]:
        parts.append(
            '<div class="empty"><b>No audit events in this window</b>'
            "Run <code>agentguard init --claude</code> or <code>agentguard scan .</code> to produce decisions, "
            "then generate this report again.</div>"
        )

    # Severity + top rules
    if not report["empty"]:
        max_sev = max(severity.values()) if severity else 0
        sev_rows = []
        for key in VALID_SEVERITIES:
            sev_rows.append(
                f'<div class="bar-row"><span class="name">{key}</span>'
                f'<span class="bar {key}"><i style="width:{0 if max_sev <= 0 else round(severity[key] / max_sev * 100)}%"></i></span>'
                f'<span class="count">{severity[key]}</span></div>'
            )
        max_rule = max((row["count"] for row in report["top_rules"]), default=0)
        rule_rows = [
            _bar_row(row["rule_id"], row["count"], max_rule, row.get("action") or "", title=row.get("name") or row["rule_id"])
            for row in report["top_rules"]
        ] or ['<div class="tip">No rule-based findings in this window.</div>']
        parts.append(
            '<div class="grid">'
            f'<div class="panel"><h2>Severity distribution</h2>{"".join(sev_rows)}</div>'
            f'<div class="panel"><h2>Top rules</h2>{"".join(rule_rows)}</div>'
            "</div>"
        )

        # Recent blocks table
        if report["recent_blocks"]:
            rows = []
            for item in report["recent_blocks"]:
                where = item.get("tool") or item.get("context") or "-"
                shown, extra = _short_rules(item["rules"])
                rules = ", ".join(f"<code>{_e(rule)}</code>" for rule in shown) or (
                    f"<code>budget:{_e(item['limit'])}</code>" if item.get("limit") else "policy"
                )
                if extra:
                    rules += f' <span class="sub">+{extra} more</span>'
                sev = str(item.get("severity") or "")
                rows.append(
                    "<tr>"
                    f'<td class="mono">{_e(item.get("ts") or "?")}</td>'
                    f'<td class="mono">{_e(item.get("source"))}</td>'
                    f'<td class="mono">{_e(where)}</td>'
                    f'<td><span class="badge {_e(sev)}">{_e(sev or "-")}</span></td>'
                    f"<td>{rules}</td>"
                    f'<td class="mono">{_e(item.get("payload") or "-")}</td>'
                    "</tr>"
                )
            parts.append(
                '<div class="panel" style="margin-bottom:18px"><h2>Recent blocked cases (masked)</h2>'
                "<table><thead><tr><th>When</th><th>Source</th><th>Tool / context</th><th>Severity</th><th>Rules</th><th>Payload</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table>"
                '<div class="tip">The ledger never stores raw secrets: each row keeps rule ids and a truncated SHA-256 payload hash only.</div>'
                "</div>"
            )

        # SpendGuard
        if spend:
            def _meter(label: str, total: float, budget: float, pct: Optional[float], key: str) -> str:
                width = min(100, max(0, pct or 0))
                cls = "over" if (pct or 0) >= 100 else "hot" if (pct or 0) >= 75 else ""
                pct_text = f"{pct}%" if pct is not None else "n/a"
                return (
                    f'<div class="spend-line"><span>{_e(label)}</span><b>${total:,.4f} / ${budget:,.2f} ({pct_text})</b></div>'
                    f'<div class="meter {cls}"><i style="width:{width}%"></i></div>'
                )

            tokens = spend["tokens"]
            model_rows = "".join(
                f"<tr><td class=\"mono\">{_e(row['model'])}</td><td>{row['calls']}</td>"
                f"<td>{row['input_tokens']:,}</td><td>{row['output_tokens']:,}</td><td>${row['cost_usd']:.4f}</td></tr>"
                for row in spend["models"]
            )
            spend_html = (
                '<div class="panel" style="margin-bottom:18px"><h2>SpendGuard \u2014 token &amp; budget burn</h2>'
                + _meter("Session budget", spend["session_total_usd"], spend["budgets"]["session_usd"], spend["session_burn_pct"], "session")
                + _meter("Daily budget", spend["day_total_usd"], spend["budgets"]["daily_usd"], spend["day_burn_pct"], "day")
                + f'<div class="spend-line"><span>Total cost \u00b7 {spend["calls"]} call(s)</span><b>${spend["cost_usd"]:,.4f}</b></div>'
                + f'<div class="spend-line"><span>Tokens</span><b>{tokens["total"]:,} (in {tokens["input"]:,} \u00b7 out {tokens["output"]:,} \u00b7 cache {tokens["cache_read"] + tokens["cache_write"]:,})</b></div>'
                + f'<div class="spend-line"><span>Budget blocks</span><b>{spend["blocked_attempts"]} refused (${spend["blocked_usd"]:,.4f} attempted)</b></div>'
            )
            if model_rows:
                spend_html += (
                    "<table style=\"margin-top:12px\"><thead><tr><th>Model</th><th>Calls</th><th>Input tokens</th><th>Output tokens</th><th>Cost</th></tr></thead>"
                    f"<tbody>{model_rows}</tbody></table>"
                )
            spend_html += "</div>"
            parts.append(spend_html)

    # Repository audit (--scan-json)
    if scan:
        counts = scan.get("counts") or {}
        grade = str(scan.get("grade") or "?")
        findings_html = ""
        if scan.get("findings"):
            rows = []
            for item in scan["findings"]:
                rows.append(
                    "<tr>"
                    f'<td><span class="badge {_e(item["action"])}">{_e(str(item["action"]).upper())}</span></td>'
                    f'<td><span class="badge {_e(item["severity"])}">{_e(item["severity"])}</span></td>'
                    f"<td class=\"mono\">{_e(item['rule_id'])}</td>"
                    f"<td class=\"mono\">{_e(item['file'])}:{_e(item['line'])}</td>"
                    f"<td class=\"mono\">{_e(item.get('excerpt') or '')}</td>"
                    "</tr>"
                )
            findings_html = (
                "<table><thead><tr><th>Action</th><th>Severity</th><th>Rule</th><th>Location</th><th>What matched (masked)</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table>"
            )
        parts.append(
            '<div class="panel" style="margin-bottom:18px"><h2>Repository audit</h2>'
            '<div class="scan-head">'
            f'<div class="grade-badge {_e(grade)}">{_e(grade)}</div>'
            f'<div><div><b>Grade {_e(grade)}</b> ({_e(scan.get("score"))}/100) \u00b7 '
            f'<span class="badge {_e(str(scan.get("decision") or "allow"))}">{_e(str(scan.get("decision") or "").upper())}</span></div>'
            f'<div class="sub">root <code>{_e(scan.get("root"))}</code> \u00b7 {_e(scan.get("files_scanned"))} files \u00b7 '
            f'{_e(scan.get("lines_scanned"))} lines \u00b7 {counts.get("total", 0)} findings '
            f'({counts.get("block", 0)} block \u00b7 {counts.get("warn", 0)} warn)</div></div>'
            "</div>"
            f"{findings_html}</div>"
        )

    # Upgrade CTA
    parts.append(
        '<div class="cta"><p><b>Need a hosted audit trail, Slack / Telegram anomaly alerts and central policy push?</b> '
        "The CLI, every rule and this report are MIT and free forever. Pro and Team add the team layer.</p>"
        f'<div><a href="{PRICING_URL}">Pro $19/dev/mo \u00b7 Team $79/team/mo</a>'
        f'<a class="ghost" href="{SITE_URL}#pricing">#pricing</a></div></div>'
        f'<footer>AgentGuard {_e(report["version"])} \u00b7 MIT \u00b7 zero dependencies \u00b7 '
        f'generated locally from <code>{_e(log_line)}</code> \u00b7 {_e(report["generated_at"])}</footer>'
        "</main></body></html>"
    )
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# entry point used by the CLI
def render_report(report: Dict[str, Any], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(report, ensure_ascii=False, indent=2)
    if fmt == "md":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    return render_text(report)


def load_entries(log_path: Path) -> Tuple[List[Dict[str, Any]], bool]:
    """Read a JSONL ledger; a missing file is an empty ledger, malformed lines are skipped."""
    log_path = Path(log_path)
    if not log_path.exists():
        return [], False
    ledger = AuditLedger(path=log_path)
    return list(ledger.entries()), True


def generate(
    *,
    log_path: Path,
    since: str = DEFAULT_SINCE,
    scan_json: Optional[Path] = None,
    policy: Optional[Policy] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    entries, exists = load_entries(log_path)
    scan = load_scan_json(scan_json) if scan_json else None
    return build_report(
        entries,
        log_path=log_path,
        log_exists=exists,
        since=since,
        now=now,
        scan=scan,
        policy=policy,
    )
