"""Environment diagnostics behind ``agentguard doctor``.

One command checks the parts of an AgentGuard installation people actually get stuck on:

1. the AgentGuard / rules.json / Python versions,
2. the Claude Code ``PreToolUse`` hook in ``~/.claude/settings.json``,
3. Cursor ``.cursor/mcp.json`` wrapping (when the file exists),
4. the active policy (``./.agentguard.json`` or ``~/.agentguard/policy.json``) and its
   ``agentguard policy validate`` result,
5. the audit log ``~/.agentguard/audit.jsonl`` (writable? how many events?),
6. the GitHub Actions workflow ``.github/workflows/agentguard.yml`` and its action pin,
7. the SpendGuard budgets (``session_usd`` / ``daily_usd``).

Every check is ``PASS``, ``WARN`` or ``FAIL`` and carries a concrete fix command. The
command exits 1 when any check FAILs, so it can gate an onboarding script or a CI step.
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .ledger import AuditLedger
from .onboarding import (
    HOOK_MARKER,
    default_claude_settings_path,
    default_cursor_mcp_path,
    default_workflow_path,
    is_agentguard_wrapped,
)
from .policy import Policy, default_home
from .presets import find_default_policy, validate_policy_file
from .rules import load_rules_data

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"

_ACTION_REF_RE = re.compile(r"rhrjgkrwk/agentguard@([A-Za-z0-9._/\-]+)")
_PINNED_TAG_RE = re.compile(r"^v\d")


@dataclass
class Check:
    id: str
    title: str
    status: str  # PASS | WARN | FAIL
    detail: str
    fix: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "fix": self.fix,
        }


def summarize(checks: List[Check]) -> Dict[str, int]:
    return {
        "pass": sum(1 for check in checks if check.status == PASS),
        "warn": sum(1 for check in checks if check.status == WARN),
        "fail": sum(1 for check in checks if check.status == FAIL),
    }


# ---------------------------------------------------------------------------
# individual checks
def _check_version() -> Check:
    title = "AgentGuard & Python"
    python_version = platform.python_version()
    rules_version = str(load_rules_data().get("version", "?"))
    detail = f"AgentGuard {__version__} · rules.json {rules_version} · Python {python_version}"
    if sys.version_info < (3, 9):
        return Check("version", title, FAIL, detail, "Python 3.9 or newer is required: install it and reinstall agentguard")
    if rules_version != __version__:
        return Check(
            "version",
            title,
            WARN,
            f"{detail} — package and rules.json versions differ",
            "reinstall agentguard: pip install --force-reinstall agentguard",
        )
    return Check("version", title, PASS, detail)


def _check_claude_hook(path: Path) -> Check:
    title = "Claude Code hook"
    if not path.exists():
        return Check("claude_hook", title, WARN, f"no settings file at {path}", "agentguard init --claude")
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "{}")
    except (OSError, json.JSONDecodeError) as exc:
        return Check(
            "claude_hook",
            title,
            FAIL,
            f"{path} is not readable JSON ({exc})",
            f"fix or move {path}, then run: agentguard init --claude",
        )
    if not isinstance(data, dict):
        return Check(
            "claude_hook",
            title,
            FAIL,
            f"{path} root is not a JSON object",
            f"fix or move {path}, then run: agentguard init --claude",
        )
    hooks = data.get("hooks")
    pre = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    entries = pre if isinstance(pre, list) else []
    installed = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for hook in entry.get("hooks") or []:
            if isinstance(hook, dict) and HOOK_MARKER in str(hook.get("command", "")):
                installed += 1
    if installed:
        return Check(
            "claude_hook",
            title,
            PASS,
            f"PreToolUse hook installed in {path} ({installed} AgentGuard entry, {len(entries)} PreToolUse entries)",
        )
    others = len(entries)
    suffix = f" ({others} other PreToolUse entr{'y' if others == 1 else 'ies'} kept)" if others else ""
    return Check(
        "claude_hook",
        title,
        WARN,
        f"no AgentGuard PreToolUse hook in {path}{suffix}",
        "agentguard init --claude",
    )


def _check_cursor(path: Path) -> Check:
    title = "Cursor MCP config"
    if not path.exists():
        return Check("cursor_mcp", title, PASS, f"no {path} in this project — nothing to wrap")
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "{}")
    except (OSError, json.JSONDecodeError) as exc:
        return Check(
            "cursor_mcp",
            title,
            FAIL,
            f"{path} is not readable JSON ({exc})",
            f"fix {path}, then run: agentguard init --cursor",
        )
    if not isinstance(data, dict):
        return Check(
            "cursor_mcp",
            title,
            FAIL,
            f"{path} root is not a JSON object",
            f"fix {path}, then run: agentguard init --cursor",
        )
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        return Check("cursor_mcp", title, PASS, f"{path} has no MCP servers")
    wrapped: List[str] = []
    unwrapped: List[str] = []
    remote: List[str] = []
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        if is_agentguard_wrapped(entry):
            wrapped.append(str(name))
            continue
        command = entry.get("command")
        if isinstance(command, str) and command.strip():
            unwrapped.append(str(name))
        else:
            remote.append(str(name))
    if unwrapped:
        return Check(
            "cursor_mcp",
            title,
            WARN,
            f"{path}: {len(wrapped)} wrapped · {len(unwrapped)} stdio server(s) not wrapped: {', '.join(unwrapped)}",
            "agentguard init --cursor",
        )
    if wrapped:
        detail = f"{path}: {len(wrapped)} stdio server(s) wrapped through agentguard mcp"
        if remote:
            detail += f" · {len(remote)} remote/url-only server(s) kept"
        return Check("cursor_mcp", title, PASS, detail)
    return Check(
        "cursor_mcp",
        title,
        PASS,
        f"{path}: only remote/url-only server(s) ({', '.join(remote)}); the stdio proxy does not apply",
    )


def _check_policy(explicit: Optional[Path], cwd: Path, home: Path) -> Check:
    title = "Policy file"
    target = explicit if explicit is not None else find_default_policy(base=cwd, home=home)
    if target is None:
        return Check(
            "policy",
            title,
            WARN,
            "no ./.agentguard.json or ~/.agentguard/policy.json — shipped defaults in use",
            "agentguard policy init --preset balanced   (or: agentguard init --policy)",
        )
    errors, data = validate_policy_file(target)
    if errors:
        shown = "; ".join(errors[:3]) + ("; ..." if len(errors) > 3 else "")
        return Check(
            "policy",
            title,
            FAIL,
            f"{target}: {len(errors)} validation error(s): {shown}",
            f"agentguard policy validate {target}",
        )
    payload = data or {}
    return Check(
        "policy",
        title,
        PASS,
        f"{target} valid ({len(payload.get('overrides') or {})} override(s), "
        f"{len(payload.get('disabled') or [])} disabled, "
        f"{len(payload.get('extra_detectors') or [])} extra detector(s))",
    )


def _check_audit_log(home: Path) -> Check:
    title = "Audit log"
    path = home / "audit.jsonl"
    if path.exists():
        if path.is_dir():
            return Check("audit_log", title, FAIL, f"{path} is a directory, not a file", f"move it away: mv {path} {path}.bak")
        try:
            events = AuditLedger(path=path).count()
        except OSError as exc:
            return Check("audit_log", title, FAIL, f"cannot read {path}: {exc}", f"chmod u+r {path}")
        if not os.access(path, os.W_OK):
            return Check(
                "audit_log",
                title,
                FAIL,
                f"{path} is not writable ({events} event(s))",
                f"chmod u+w {path}",
            )
        return Check("audit_log", title, PASS, f"{path} writable · {events} event(s)")
    probe = home
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if not probe.exists() or not probe.is_dir() or not os.access(probe, os.W_OK | os.X_OK):
        return Check(
            "audit_log",
            title,
            FAIL,
            f"cannot create {path}: {probe} is not writable",
            f"fix permissions, e.g. mkdir -p {home} && chmod u+rwx {home}",
        )
    return Check(
        "audit_log",
        title,
        PASS,
        f"{path} not created yet · 0 events (the first scan or hook call creates it)",
    )


def _check_workflow(path: Path) -> Check:
    title = "GitHub Actions workflow"
    if not path.exists():
        return Check("workflow", title, WARN, f"no workflow at {path}", "agentguard init --github-action")
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return Check("workflow", title, FAIL, f"cannot read {path}: {exc}", f"chmod u+r {path}")
    match = _ACTION_REF_RE.search(raw)
    latest = f"v{__version__}"
    if not match:
        return Check(
            "workflow",
            title,
            WARN,
            f"{path} exists but does not reference rhrjgkrwk/agentguard",
            "agentguard init --github-action prints the template (keep your own gate if intentional)",
        )
    ref = match.group(1)
    validate_note = "policy validate step: yes" if "agentguard policy validate" in raw else "policy validate step: no"
    if _PINNED_TAG_RE.match(ref):
        if ref != latest:
            return Check(
                "workflow",
                title,
                WARN,
                f"{path} pins rhrjgkrwk/agentguard@{ref} · latest is {latest} · {validate_note}",
                f"bump uses: to rhrjgkrwk/agentguard@{latest}",
            )
        return Check("workflow", title, PASS, f"{path} pins rhrjgkrwk/agentguard@{ref} · {validate_note}")
    return Check(
        "workflow",
        title,
        WARN,
        f"{path} uses rhrjgkrwk/agentguard@{ref} — pin a release tag for reproducible CI · {validate_note}",
        f"replace @{ref} with @{latest} (uses: rhrjgkrwk/agentguard@{latest})",
    )


def _check_budgets(policy: Policy) -> Check:
    title = "SpendGuard budgets"
    budgets = dict(load_rules_data().get("budgets") or {})
    budgets.update(policy.budgets())
    session = budgets.get("session_usd")
    daily = budgets.get("daily_usd")
    warn_at = budgets.get("warn_at", 0.75)
    source = str(policy.path) if policy.path else "shipped defaults"

    def _is_number(value: Any) -> bool:
        return isinstance(value, (int, float)) and not isinstance(value, bool)

    if not _is_number(session) or not _is_number(daily):
        return Check(
            "spend_budget",
            title,
            WARN,
            f"budgets incomplete (session_usd={session!r}, daily_usd={daily!r})",
            "agentguard spend budget --session 2 --daily 10",
        )
    if float(session) <= 0 or float(daily) <= 0:
        return Check(
            "spend_budget",
            title,
            WARN,
            f"session ${float(session):.2f} / day ${float(daily):.2f} — 0 means no cap ({source})",
            "agentguard spend budget --session 2 --daily 10",
        )
    rate = float(warn_at) * 100 if _is_number(warn_at) else 75.0
    return Check(
        "spend_budget",
        title,
        PASS,
        f"session ${float(session):.2f} · daily ${float(daily):.2f} · warn at {rate:.0f}% ({source})",
    )


# ---------------------------------------------------------------------------
# runner
def run_checks(
    policy_path: Optional[Path] = None,
    settings_path: Optional[Path] = None,
    cursor_path: Optional[Path] = None,
    workflow_path: Optional[Path] = None,
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
) -> List[Check]:
    base = Path(cwd) if cwd is not None else Path.cwd()
    agentguard_home = Path(home) if home is not None else default_home()

    resolved_settings = Path(settings_path).expanduser() if settings_path is not None else default_claude_settings_path()
    resolved_cursor = Path(cursor_path).expanduser() if cursor_path is not None else default_cursor_mcp_path(base)
    resolved_workflow = Path(workflow_path).expanduser() if workflow_path is not None else default_workflow_path(base)

    try:
        policy = Policy.load(Path(policy_path).expanduser() if policy_path is not None else None, home=agentguard_home)
    except (OSError, ValueError, json.JSONDecodeError):
        policy = Policy(home=agentguard_home)

    return [
        _check_version(),
        _check_claude_hook(resolved_settings),
        _check_cursor(resolved_cursor),
        _check_policy(Path(policy_path).expanduser() if policy_path is not None else None, base, agentguard_home),
        _check_audit_log(agentguard_home),
        _check_workflow(resolved_workflow),
        _check_budgets(policy),
    ]


def doctor_payload(checks: List[Check]) -> Dict[str, Any]:
    summary = summarize(checks)
    exit_code = 1 if summary["fail"] else 0
    return {
        "tool": "agentguard",
        "version": __version__,
        "python": platform.python_version(),
        "ok": summary["fail"] == 0,
        "exit_code": exit_code,
        "summary": summary,
        "checks": [check.to_dict() for check in checks],
    }


def render_doctor(checks: List[Check], as_json: bool = False) -> str:
    if as_json:
        return json.dumps(doctor_payload(checks), ensure_ascii=False, indent=2)
    lines: List[str] = [f"AgentGuard {__version__} · doctor"]
    for check in checks:
        lines.append(f"  [{check.status}] {check.title} — {check.detail}")
        if check.fix and check.status != PASS:
            lines.append(f"         fix: {check.fix}")
    summary = summarize(checks)
    exit_code = 1 if summary["fail"] else 0
    lines.append("")
    lines.append(f"{summary['pass']} pass · {summary['warn']} warn · {summary['fail']} fail — exit {exit_code}")
    return "\n".join(lines)
