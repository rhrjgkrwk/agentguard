"""One-command onboarding helpers behind ``agentguard init``.

Merging the Claude Code ``PreToolUse`` hook into an existing ``settings.json`` is the only
step that touches a file the user already owns, so it is done conservatively:

* every other key and every existing hook entry is preserved,
* the file is backed up to ``settings.json.bak`` before it is changed,
* registering the same hook twice is a no-op,
* invalid JSON is backed up instead of being overwritten,
* ``dry_run=True`` computes the exact change and writes nothing.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

HOOK_COMMAND = "agentguard hook claude"
HOOK_MARKER = "agentguard hook claude"
HOOK_MATCHER = "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*"

PROJECT_POLICY_NAME = ".agentguard.json"
CURSOR_MCP_RELATIVE = Path(".cursor") / "mcp.json"


def claude_hook_entry() -> Dict[str, Any]:
    """The PreToolUse entry that calls AgentGuard before Claude Code runs a tool."""
    return {
        "matcher": HOOK_MATCHER,
        "hooks": [{"type": "command", "command": HOOK_COMMAND}],
    }


def claude_hook_snippet() -> Dict[str, Any]:
    return {"hooks": {"PreToolUse": [claude_hook_entry()]}}


def default_claude_settings_path() -> Path:
    """``$CLAUDE_CONFIG_DIR/settings.json`` when set, otherwise ``~/.claude/settings.json``."""
    override = os.environ.get("CLAUDE_CONFIG_DIR")
    base = Path(override).expanduser() if override else Path.home() / ".claude"
    return base / "settings.json"


def default_cursor_mcp_path(base: Optional[Path] = None) -> Path:
    """Project-local Cursor MCP config: ``./.cursor/mcp.json``.

    Cursor keeps this file with the project, so there is no user-level default to guess
    on the user's behalf.
    """
    return (Path(base) if base is not None else Path.cwd()) / CURSOR_MCP_RELATIVE


def is_agentguard_wrapped(entry: Any) -> bool:
    """True when an ``mcpServers`` entry already launches through ``agentguard mcp``."""
    if not isinstance(entry, dict):
        return False
    command = str(entry.get("command", "")).strip()
    args = entry.get("args") or []
    if not isinstance(args, list):
        return False
    arg_list = [str(arg) for arg in args]
    name = Path(command).name.lower()
    if name in ("agentguard", "agentguard.exe"):
        return bool(arg_list) and arg_list[0] == "mcp"
    if name in ("npx", "uvx", "pnpm", "bunx") and any("agentguard" in arg for arg in arg_list) and "mcp" in arg_list:
        return True
    return False


def wrap_mcp_server_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of an MCP server entry launched through ``agentguard mcp --``.

    Every other key (``env``, ``cwd``, ``description`` ...) stays on the entry so the
    client still passes the same environment to the guarded child process.
    """
    command = str(entry.get("command", ""))
    raw_args = entry.get("args") or []
    args = [str(arg) for arg in raw_args] if isinstance(raw_args, list) else []
    wrapped = dict(entry)
    wrapped["command"] = "agentguard"
    wrapped["args"] = ["mcp", "--", command, *args]
    return wrapped


@dataclass
class HookMerge:
    path: Path
    action: str  # "created" | "updated" | "unchanged" | "would-create" | "would-update" | "would-backup"
    backup: Optional[Path] = None
    kept_entries: int = 0
    data: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.action in ("created", "updated", "would-create", "would-update")


def _has_agentguard_hook(entries: Any) -> bool:
    if not isinstance(entries, list):
        return False
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        hooks = entry.get("hooks")
        if not isinstance(hooks, list):
            continue
        for hook in hooks:
            if isinstance(hook, dict) and HOOK_MARKER in str(hook.get("command", "")):
                return True
    return False


def merge_claude_hook(path: Path, dry_run: bool = False) -> HookMerge:
    """Add the AgentGuard PreToolUse hook to ``path`` without disturbing anything else."""
    path = Path(path).expanduser()
    existed = path.exists()
    notes: List[str] = []
    raw = ""
    data: Dict[str, Any] = {}

    if existed:
        raw = path.read_text(encoding="utf-8", errors="replace")
        try:
            parsed = json.loads(raw or "{}")
            if isinstance(parsed, dict):
                data = parsed
            else:
                notes.append("settings root was not a JSON object; a backup keeps the original")
                data = {}
        except json.JSONDecodeError:
            notes.append("unreadable settings were backed up and replaced")
            data = {}

    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        if hooks is not None:
            notes.append("existing hooks value was not an object and was replaced")
        hooks = {}
        data["hooks"] = hooks
    pre = hooks.get("PreToolUse")
    if not isinstance(pre, list):
        if pre is not None:
            notes.append("existing PreToolUse value was not a list and was replaced")
        pre = []
        hooks["PreToolUse"] = pre

    if _has_agentguard_hook(pre):
        return HookMerge(path=path, action="unchanged", kept_entries=len(pre), data=data, notes=notes)

    kept = len(pre)
    pre.append(claude_hook_entry())
    action = "updated" if existed else "created"
    if dry_run:
        action = "would-update" if existed else "would-create"
        backup = path.with_suffix(path.suffix + ".bak") if existed else None
        return HookMerge(path=path, action=action, backup=backup, kept_entries=kept, data=data, notes=notes)

    backup: Optional[Path] = None
    if existed:
        backup = path.with_suffix(path.suffix + ".bak")
        backup.write_text(raw, encoding="utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return HookMerge(path=path, action=action, backup=backup, kept_entries=kept, data=data, notes=notes)


@dataclass
class CursorMerge:
    path: Path
    action: str  # "created" | "updated" | "unchanged" | "would-create" | "would-update"
    backup: Optional[Path] = None
    kept_entries: int = 0
    wrapped: List[str] = field(default_factory=list)
    already_wrapped: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.action in ("created", "updated", "would-create", "would-update")


def merge_cursor_mcp(path: Path, dry_run: bool = False) -> CursorMerge:
    """Wrap every stdio MCP server in a Cursor ``mcp.json`` with the AgentGuard proxy.

    * existing servers, their ``env`` and unrelated top-level keys are preserved;
    * a server that is already wrapped is left alone (idempotent);
    * remote (url-only) servers cannot be wrapped by a stdio proxy and are kept as is;
    * the file is backed up to ``mcp.json.bak`` before it is changed;
    * unreadable JSON is backed up and replaced;
    * ``dry_run=True`` computes the exact resulting document and writes nothing.
    """
    path = Path(path).expanduser()
    existed = path.exists()
    notes: List[str] = []
    raw = ""
    data: Dict[str, Any] = {}
    invalid = False

    if existed:
        raw = path.read_text(encoding="utf-8", errors="replace")
        try:
            parsed = json.loads(raw or "{}")
            if isinstance(parsed, dict):
                data = parsed
            else:
                notes.append("Cursor mcp.json root was not a JSON object; a backup keeps the original")
                invalid = True
                data = {}
        except json.JSONDecodeError:
            notes.append("unreadable Cursor mcp.json was backed up and replaced")
            invalid = True
            data = {}

    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        if servers is not None:
            notes.append("existing mcpServers value was not an object and was replaced")
            invalid = True
        servers = {}
        data["mcpServers"] = servers

    wrapped: List[str] = []
    already: List[str] = []
    skipped: List[str] = []
    for name in list(servers.keys()):
        entry = servers[name]
        if not isinstance(entry, dict):
            notes.append(f"server {name!r} was not an object; left untouched")
            continue
        if is_agentguard_wrapped(entry):
            already.append(name)
            continue
        command = entry.get("command")
        if not isinstance(command, str) or not command.strip():
            skipped.append(name)
            notes.append(f"server {name!r} has no stdio command (remote url?); left untouched")
            continue
        servers[name] = wrap_mcp_server_entry(entry)
        wrapped.append(name)

    kept = len(servers)
    dirty = bool(wrapped) or invalid or not existed
    if not existed:
        action = "created"
    elif dirty:
        action = "updated"
    else:
        action = "unchanged"

    if dry_run:
        if action == "created":
            action = "would-create"
        elif action == "updated":
            action = "would-update"
        backup = path.with_suffix(path.suffix + ".bak") if existed and action == "would-update" else None
        return CursorMerge(
            path=path,
            action=action,
            backup=backup,
            kept_entries=kept,
            wrapped=wrapped,
            already_wrapped=already,
            skipped=skipped,
            data=data,
            notes=notes,
        )

    if action == "unchanged":
        return CursorMerge(
            path=path,
            action=action,
            kept_entries=kept,
            wrapped=wrapped,
            already_wrapped=already,
            skipped=skipped,
            data=data,
            notes=notes,
        )

    backup: Optional[Path] = None
    if existed:
        backup = path.with_suffix(path.suffix + ".bak")
        backup.write_text(raw, encoding="utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return CursorMerge(
        path=path,
        action=action,
        backup=backup,
        kept_entries=kept,
        wrapped=wrapped,
        already_wrapped=already,
        skipped=skipped,
        data=data,
        notes=notes,
    )
