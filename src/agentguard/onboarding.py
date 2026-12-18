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
