"""Environment diagnostics behind ``agentguard doctor``.

One command checks the parts of an AgentGuard installation people actually get stuck on:

1. the AgentGuard / rules.json / Python versions,
2. the Claude Code ``PreToolUse`` hook in ``~/.claude/settings.json``,
3. Cursor ``.cursor/mcp.json`` wrapping (when the file exists),
4. Windsurf ``~/.codeium/windsurf/mcp_config.json`` wrapping,
5. Gemini CLI ``~/.gemini/settings.json`` wrapping,
6. Codex CLI ``~/.codex/config.toml`` ``[mcp_servers.*]`` wrapping,
7. the active policy (``./.agentguard.json`` or ``~/.agentguard/policy.json``) and its
   ``agentguard policy validate`` result,
8. the audit log ``~/.agentguard/audit.jsonl`` (writable? how many events?), 
9. the GitHub Actions workflow ``.github/workflows/agentguard.yml`` and its action pin,
10. the pre-commit config ``.pre-commit-config.yaml`` and its AgentGuard hooks,
11. the SpendGuard budgets (``session_usd`` / ``daily_usd``).

Every check is ``PASS``, ``WARN`` or ``FAIL`` and carries a concrete fix command. The
command exits 1 when any check FAILs, so it can gate an onboarding script or a CI step.

``agentguard doctor --fix [--dry-run]`` applies the narrow, reversible fixes for WARN
checks — Claude hook merge, Cursor/Windsurf/Gemini MCP wrapping, ``balanced`` policy file,
workflow tag pin or template, pre-commit merge — each with a ``.bak`` backup and never
touching a FAIL (broken JSON/TOML, invalid policy, unwritable log), then re-runs the
checks and reports the before → after summary. ``--dry-run`` plans the fixes and writes
zero files. Codex TOML is skipped with a manual ``init --codex --codex-write`` command
unless ``--codex-write`` is passed to ``doctor --fix`` as well.
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__
from .ledger import AuditLedger
from .onboarding import (
    HOOK_MARKER,
    PRE_COMMIT_HOOK_IDS,
    PRE_COMMIT_MARKER,
    default_claude_settings_path,
    default_codex_config_path,
    default_cursor_mcp_path,
    default_gemini_settings_path,
    default_pre_commit_path,
    default_windsurf_mcp_path,
    default_workflow_path,
    is_agentguard_wrapped,
    merge_claude_hook,
    merge_cursor_mcp,
    merge_pre_commit_config,
    scan_codex_config,
    wrap_codex_config,
    write_github_workflow,
)
from .policy import Policy, default_home
from .presets import find_default_policy, preset_policy, validate_policy_file
from .rules import load_rules_data

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"

_ACTION_REF_RE = re.compile(r"rhrjgkrwk/agentguard@([A-Za-z0-9._/\-]+)")
_PINNED_TAG_RE = re.compile(r"^v\d")
_PRE_COMMIT_REV_RE = re.compile(r"rev\s*:\s*['\"]?(v[\w.\-]+)['\"]?")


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


def _check_mcp_json(check_id: str, title: str, path: Path, init_cmd: str) -> Check:
    """Shared Windsurf / Gemini ``mcpServers`` check (same rules as Cursor).

    Missing file → PASS (not installed / no config); url-only servers → PASS; a guarded
    stdio server → PASS; an unwrapped stdio server → WARN with the init command; broken
    JSON → FAIL (never overwritten by --fix).
    """
    if not path.exists():
        return Check(check_id, title, PASS, f"no {path} — not installed / no config")
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "{}")
    except (OSError, json.JSONDecodeError) as exc:
        return Check(
            check_id,
            title,
            FAIL,
            f"{path} is not readable JSON ({exc})",
            f"fix {path}, then run: {init_cmd}",
        )
    if not isinstance(data, dict):
        return Check(
            check_id,
            title,
            FAIL,
            f"{path} root is not a JSON object",
            f"fix {path}, then run: {init_cmd}",
        )
    servers = data.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        return Check(check_id, title, PASS, f"{path} has no MCP servers")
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
            check_id,
            title,
            WARN,
            f"{path}: {len(wrapped)} wrapped · {len(unwrapped)} stdio server(s) not wrapped: {', '.join(unwrapped)}",
            init_cmd,
        )
    if wrapped:
        detail = f"{path}: {len(wrapped)} stdio server(s) wrapped through agentguard mcp"
        if remote:
            detail += f" · {len(remote)} remote/url-only server(s) kept"
        return Check(check_id, title, PASS, detail)
    return Check(
        check_id,
        title,
        PASS,
        f"{path}: only remote/url-only server(s) ({', '.join(remote)}); the stdio proxy does not apply",
    )


def _check_windsurf(path: Path) -> Check:
    return _check_mcp_json("windsurf_mcp", "Windsurf MCP config", path, "agentguard init --windsurf")


def _check_gemini(path: Path) -> Check:
    return _check_mcp_json("gemini_mcp", "Gemini CLI MCP config", path, "agentguard init --gemini")


def _check_codex(path: Path) -> Check:
    title = "Codex CLI config (TOML)"
    if not path.exists():
        return Check("codex_mcp", title, PASS, f"no {path} — not installed / no config")
    scan = scan_codex_config(path)
    if scan.parse_error:
        return Check(
            "codex_mcp",
            title,
            FAIL,
            f"{path} is not readable TOML ({scan.parse_error})",
            f"fix {path}, then run: agentguard init --codex --codex-write",
        )
    servers = scan.servers
    if not servers:
        return Check("codex_mcp", title, PASS, f"{path} has no MCP servers")
    wrapped = [server.name for server in scan.wrapped]
    unwrapped = [server.name for server in scan.unwrapped]
    remote = [server.name for server in scan.remote]
    if unwrapped:
        return Check(
            "codex_mcp",
            title,
            WARN,
            f"{path}: {len(wrapped)} wrapped · {len(unwrapped)} stdio server(s) not wrapped: {', '.join(unwrapped)}",
            "agentguard init --codex --codex-write",
        )
    if wrapped:
        detail = f"{path}: {len(wrapped)} stdio server(s) wrapped through agentguard mcp"
        if remote:
            detail += f" · {len(remote)} remote/url-only server(s) kept"
        return Check("codex_mcp", title, PASS, detail)
    return Check(
        "codex_mcp",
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


def _check_pre_commit(path: Path) -> Check:
    title = "pre-commit config"
    if not path.exists():
        return Check("pre_commit", title, WARN, f"no pre-commit config at {path}", "agentguard init --pre-commit")
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return Check("pre_commit", title, FAIL, f"cannot read {path}: {exc}", f"chmod u+r {path}")
    if PRE_COMMIT_MARKER in raw:
        found = [hook_id for hook_id in PRE_COMMIT_HOOK_IDS if hook_id in raw]
        hooks_note = f"hooks: {', '.join(found)}" if found else "hook ids not listed"
        rev_match = _PRE_COMMIT_REV_RE.search(raw)
        rev_note = f" · rev: {rev_match.group(1)}" if rev_match else ""
        return Check(
            "pre_commit",
            title,
            PASS,
            f"{path} references rhrjgkrwk/agentguard ({hooks_note}{rev_note})",
        )
    return Check(
        "pre_commit",
        title,
        WARN,
        f"{path} has no rhrjgkrwk/agentguard hooks",
        "agentguard init --pre-commit",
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
@dataclass
class DoctorPaths:
    base: Path
    home: Path
    policy: Optional[Path]
    settings: Path
    cursor: Path
    windsurf: Path
    gemini: Path
    codex: Path
    workflow: Path
    pre_commit: Path


def resolve_paths(
    policy_path: Optional[Path] = None,
    settings_path: Optional[Path] = None,
    cursor_path: Optional[Path] = None,
    windsurf_path: Optional[Path] = None,
    gemini_path: Optional[Path] = None,
    codex_path: Optional[Path] = None,
    workflow_path: Optional[Path] = None,
    pre_commit_path: Optional[Path] = None,
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
) -> DoctorPaths:
    base = Path(cwd) if cwd is not None else Path.cwd()
    agentguard_home = Path(home) if home is not None else default_home()
    return DoctorPaths(
        base=base,
        home=agentguard_home,
        policy=Path(policy_path).expanduser() if policy_path is not None else None,
        settings=Path(settings_path).expanduser() if settings_path is not None else default_claude_settings_path(),
        cursor=Path(cursor_path).expanduser() if cursor_path is not None else default_cursor_mcp_path(base),
        windsurf=Path(windsurf_path).expanduser() if windsurf_path is not None else default_windsurf_mcp_path(),
        gemini=Path(gemini_path).expanduser() if gemini_path is not None else default_gemini_settings_path(),
        codex=Path(codex_path).expanduser() if codex_path is not None else default_codex_config_path(),
        workflow=Path(workflow_path).expanduser() if workflow_path is not None else default_workflow_path(base),
        pre_commit=Path(pre_commit_path).expanduser() if pre_commit_path is not None else default_pre_commit_path(base),
    )


def run_checks(
    policy_path: Optional[Path] = None,
    settings_path: Optional[Path] = None,
    cursor_path: Optional[Path] = None,
    windsurf_path: Optional[Path] = None,
    gemini_path: Optional[Path] = None,
    codex_path: Optional[Path] = None,
    workflow_path: Optional[Path] = None,
    pre_commit_path: Optional[Path] = None,
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
) -> List[Check]:
    paths = resolve_paths(
        policy_path=policy_path,
        settings_path=settings_path,
        cursor_path=cursor_path,
        windsurf_path=windsurf_path,
        gemini_path=gemini_path,
        codex_path=codex_path,
        workflow_path=workflow_path,
        pre_commit_path=pre_commit_path,
        cwd=cwd,
        home=home,
    )

    try:
        policy = Policy.load(paths.policy, home=paths.home)
    except (OSError, ValueError, json.JSONDecodeError):
        policy = Policy(home=paths.home)

    return [
        _check_version(),
        _check_claude_hook(paths.settings),
        _check_cursor(paths.cursor),
        _check_windsurf(paths.windsurf),
        _check_gemini(paths.gemini),
        _check_codex(paths.codex),
        _check_policy(paths.policy, paths.base, paths.home),
        _check_audit_log(paths.home),
        _check_workflow(paths.workflow),
        _check_pre_commit(paths.pre_commit),
        _check_budgets(policy),
    ]


# ---------------------------------------------------------------------------
# --fix
def _skip(check: Check, reason: str, manual: str = "") -> "Fix":
    return Fix(
        check=check.id,
        status="skipped",
        detail=reason,
        manual=manual if manual else check.fix,
    )


def _applied(check: Check, dry_run: bool, action: str, path: Path, detail: str, backup: Optional[Path] = None) -> "Fix":
    return Fix(
        check=check.id,
        status="would-apply" if dry_run else "applied",
        action=action,
        path=str(path),
        backup=str(backup) if backup else "",
        detail=detail,
    )


def _fix_claude_hook(check: Check, path: Path, dry_run: bool) -> "Fix":
    report = merge_claude_hook(path, dry_run=dry_run)
    if not report.changed:
        return _skip(check, f"hook already present in {report.path}")
    verb = "would merge" if dry_run else "merged"
    detail = f"{verb} PreToolUse hook into {report.path} (1 added · {report.kept_entries} existing entries kept)"
    if report.notes:
        detail += " · " + "; ".join(report.notes)
    return _applied(check, dry_run, report.action, report.path, detail, report.backup)


def _fix_cursor(check: Check, path: Path, dry_run: bool) -> "Fix":
    return _fix_mcp_json(check, path, dry_run, "Cursor")


def _fix_mcp_json(check: Check, path: Path, dry_run: bool, label: str) -> "Fix":
    report = merge_cursor_mcp(path, dry_run=dry_run, label=label)
    if not report.changed:
        return _skip(check, f"no unwrapped stdio server in {report.path}")
    wrapped_names = ", ".join(report.wrapped) if report.wrapped else "none"
    verb = "would wrap" if dry_run else "wrapped"
    detail = (
        f"{verb} {len(report.wrapped)} server(s) in {report.path} ({wrapped_names}) · "
        f"{len(report.already_wrapped)} already wrapped · {report.kept_entries} kept"
    )
    if report.notes:
        detail += " · " + "; ".join(report.notes)
    return _applied(check, dry_run, report.action, report.path, detail, report.backup)


def _fix_codex(check: Check, path: Path, dry_run: bool, codex_write: bool) -> "Fix":
    if not codex_write:
        return _skip(
            check,
            "Codex TOML is not rewritten by doctor --fix unless --codex-write is passed — left untouched",
            manual="agentguard init --codex --codex-write",
        )
    report = wrap_codex_config(path, dry_run=dry_run)
    if report.parse_error:
        return _skip(check, f"FAIL: {report.parse_error} — not touched")
    if report.changed:
        names = ", ".join(report.wrapped) if report.wrapped else "none"
        verb = "would wrap" if dry_run else "wrapped"
        detail = (
            f"{verb} {len(report.wrapped)} server(s) in {report.path} ({names}) · "
            f"{len(report.already_wrapped)} already wrapped · {report.total_servers} server(s) kept"
        )
        if report.unsupported:
            detail += " · skipped: " + "; ".join(report.unsupported)
        if report.notes:
            detail += " · " + "; ".join(report.notes)
        return _applied(check, dry_run, report.action, report.path, detail, report.backup)
    if report.unsupported:
        return _skip(
            check,
            "could not rewrite safely: " + "; ".join(report.unsupported),
            manual="agentguard init --codex --codex-write",
        )
    return _skip(check, f"no unwrapped stdio server in {report.path}")


def _fix_policy(check: Check, paths: DoctorPaths, dry_run: bool) -> "Fix":
    if paths.policy is not None:
        return _skip(check, f"explicit policy file {paths.policy} is missing or invalid — not overwritten")
    target = paths.base / ".agentguard.json"
    if target.exists():
        return _skip(check, f"{target} already exists — left untouched")
    data = preset_policy("balanced")
    if dry_run:
        return _applied(check, True, "would-create", target, f"would write balanced preset policy to {target}")
    try:
        target.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            target.chmod(0o600)
        except OSError:  # pragma: no cover
            pass
    except OSError as exc:
        return _skip(check, f"could not write {target}: {exc}")
    return _applied(check, False, "created", target, f"wrote balanced preset policy to {target}")


def _fix_workflow(check: Check, path: Path, dry_run: bool) -> "Fix":
    latest = f"v{__version__}"
    if not path.exists():
        report = write_github_workflow(path, dry_run=dry_run, force=False)
        if not report.changed:
            return _skip(check, "; ".join(report.notes) or f"{path} was not written")
        detail = f"{'would write' if dry_run else 'wrote'} workflow {report.path} (uses: rhrjgkrwk/agentguard@{latest} · mode: scan · summary: true)"
        return _applied(check, dry_run, report.action, report.path, detail, report.backup)
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _skip(check, f"cannot read {path}: {exc}")
    match = _ACTION_REF_RE.search(raw)
    if not match:
        return _skip(check, f"{path} does not reference rhrjgkrwk/agentguard — left untouched")
    ref = match.group(1)
    new_raw = _ACTION_REF_RE.sub(f"rhrjgkrwk/agentguard@{latest}", raw)
    if new_raw == raw:
        return _skip(check, f"{path} already pins @{latest}")
    backup = path.with_suffix(path.suffix + ".bak")
    if dry_run:
        return _applied(
            check,
            True,
            "would-update",
            path,
            f"would update rhrjgkrwk/agentguard@{ref} → @{latest} in {path}",
            backup,
        )
    try:
        backup.write_text(raw, encoding="utf-8")
        path.write_text(new_raw, encoding="utf-8")
    except OSError as exc:
        return _skip(check, f"could not update {path}: {exc}")
    return _applied(check, False, "updated", path, f"updated rhrjgkrwk/agentguard@{ref} → @{latest} in {path}", backup)


def _fix_pre_commit(check: Check, path: Path, dry_run: bool) -> "Fix":
    report = merge_pre_commit_config(path, dry_run=dry_run, force=False)
    if report.changed:
        verb = "would merge" if dry_run else "merged"
        detail = f"{verb} agentguard-staged + agentguard-policy hooks into {report.path}"
        if report.notes:
            detail += " · " + "; ".join(report.notes)
        return _applied(check, dry_run, report.action, report.path, detail, report.backup)
    if report.action == "kept":
        reason = "; ".join(report.notes) or f"{report.path} has no top-level 'repos:' list — left untouched"
        return _skip(check, reason, manual="agentguard init --pre-commit --force")
    return _skip(check, f"pre-commit config {report.path} already references rhrjgkrwk/agentguard")


@dataclass
class Fix:
    check: str
    status: str  # applied | would-apply | skipped
    action: str = ""
    path: str = ""
    backup: str = ""
    detail: str = ""
    manual: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check": self.check,
            "status": self.status,
            "action": self.action,
            "path": self.path,
            "backup": self.backup,
            "detail": self.detail,
            "manual": self.manual,
        }


def apply_fixes(
    checks: List[Check],
    policy_path: Optional[Path] = None,
    settings_path: Optional[Path] = None,
    cursor_path: Optional[Path] = None,
    windsurf_path: Optional[Path] = None,
    gemini_path: Optional[Path] = None,
    codex_path: Optional[Path] = None,
    codex_write: bool = False,
    workflow_path: Optional[Path] = None,
    pre_commit_path: Optional[Path] = None,
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
    dry_run: bool = False,
) -> Tuple[List[Fix], List[Fix]]:
    """Apply reversible fixes for WARN checks; never touch a FAIL.

    Returns ``(fixes_applied, fixes_skipped)``. In ``dry_run`` every applicable fix is
    reported with status ``would-apply`` and no file is written.
    """
    paths = resolve_paths(
        policy_path=policy_path,
        settings_path=settings_path,
        cursor_path=cursor_path,
        windsurf_path=windsurf_path,
        gemini_path=gemini_path,
        codex_path=codex_path,
        workflow_path=workflow_path,
        pre_commit_path=pre_commit_path,
        cwd=cwd,
        home=home,
    )
    handlers: Dict[str, Callable[[Check], Fix]] = {
        "claude_hook": lambda check: _fix_claude_hook(check, paths.settings, dry_run),
        "cursor_mcp": lambda check: _fix_cursor(check, paths.cursor, dry_run),
        "windsurf_mcp": lambda check: _fix_mcp_json(check, paths.windsurf, dry_run, "Windsurf"),
        "gemini_mcp": lambda check: _fix_mcp_json(check, paths.gemini, dry_run, "Gemini"),
        "codex_mcp": lambda check: _fix_codex(check, paths.codex, dry_run, codex_write),
        "policy": lambda check: _fix_policy(check, paths, dry_run),
        "workflow": lambda check: _fix_workflow(check, paths.workflow, dry_run),
        "pre_commit": lambda check: _fix_pre_commit(check, paths.pre_commit, dry_run),
    }
    applied: List[Fix] = []
    skipped: List[Fix] = []
    for check in checks:
        if check.status == PASS:
            continue
        if check.status == FAIL:
            skipped.append(_skip(check, f"FAIL: {check.detail} — not touched"))
            continue
        handler = handlers.get(check.id)
        if handler is None:
            skipped.append(_skip(check, f"no automatic fix for {check.id}"))
            continue
        try:
            fix = handler(check)
        except OSError as exc:
            fix = _skip(check, f"could not apply fix: {exc}")
        if fix.status in ("applied", "would-apply"):
            applied.append(fix)
        else:
            skipped.append(fix)
    return applied, skipped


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


def _summary_text(checks: List[Check]) -> str:
    summary = summarize(checks)
    return f"{summary['pass']} pass · {summary['warn']} warn · {summary['fail']} fail"


def _state_payload(checks: List[Check]) -> Dict[str, Any]:
    summary = summarize(checks)
    return {
        "summary": summary,
        "exit_code": 1 if summary["fail"] else 0,
        "checks": [check.to_dict() for check in checks],
    }


def doctor_fix_payload(
    before: List[Check],
    after: List[Check],
    fixes_applied: List[Fix],
    fixes_skipped: List[Fix],
    dry_run: bool = False,
) -> Dict[str, Any]:
    after_state = _state_payload(after)
    return {
        "tool": "agentguard",
        "version": __version__,
        "python": platform.python_version(),
        "ok": after_state["summary"]["fail"] == 0,
        "exit_code": after_state["exit_code"],
        "dry_run": bool(dry_run),
        "summary": after_state["summary"],
        "checks": after_state["checks"],
        "before": _state_payload(before),
        "after": after_state,
        "fixes_applied": [fix.to_dict() for fix in fixes_applied],
        "fixes_skipped": [fix.to_dict() for fix in fixes_skipped],
    }


def render_doctor_fix(
    before: List[Check],
    after: List[Check],
    fixes_applied: List[Fix],
    fixes_skipped: List[Fix],
    dry_run: bool = False,
    as_json: bool = False,
) -> str:
    if as_json:
        return json.dumps(
            doctor_fix_payload(before, after, fixes_applied, fixes_skipped, dry_run=dry_run),
            ensure_ascii=False,
            indent=2,
        )
    header = f"AgentGuard {__version__} · doctor --fix"
    header += " · dry run (no files will be changed)" if dry_run else ""
    lines: List[str] = [header, f"before: {_summary_text(before)}"]
    if fixes_applied:
        label = "fixes planned" if dry_run else "fixes applied"
        lines.append(f"{label} ({len(fixes_applied)}):")
        for fix in fixes_applied:
            tag = "plan" if fix.status == "would-apply" else "ok"
            backup = f" · backup: {fix.backup}" if fix.backup else ""
            lines.append(f"  [{tag}]   {fix.check}: {fix.detail}{backup}")
    if fixes_skipped:
        lines.append(f"fixes skipped ({len(fixes_skipped)}):")
        for fix in fixes_skipped:
            manual = f" · manual: {fix.manual}" if fix.manual else ""
            lines.append(f"  [skip]  {fix.check}: {fix.detail}{manual}")
    lines.append("after:")
    for check in after:
        lines.append(f"  [{check.status}] {check.title} — {check.detail}")
        if check.fix and check.status != PASS:
            lines.append(f"         fix: {check.fix}")
    summary = summarize(after)
    exit_code = 1 if summary["fail"] else 0
    lines.append("")
    lines.append(f"{summary['pass']} pass · {summary['warn']} warn · {summary['fail']} fail — exit {exit_code}")
    lines.append(f"before → after: {_summary_text(before)} → {_summary_text(after)}")
    return "\n".join(lines)
