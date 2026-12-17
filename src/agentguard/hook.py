"""Claude Code PreToolUse hook adapter.

Claude Code runs ``agentguard hook claude`` before every tool call and passes a JSON
payload on stdin. Exit code 2 blocks the call and hands the reason back to the model, so
the agent learns the rule instead of retrying around it.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional, Tuple

from .engine import GuardEngine, ScanResult
from .ledger import AuditLedger, payload_hash

SUGGESTIONS = {
    "secret": "Read the value from an environment variable or secret manager at runtime instead of writing it into the call.",
    "pii": "Process the record without the identifier, or hash/mask it before it reaches the model.",
    "command": "Ask the user to run destructive commands themselves, or scope the command to a single path.",
    "sql": "Run the statement against a staging database first, or add a WHERE clause that limits the affected rows.",
}

CLAUDE_EVENTS = {"PreToolUse": "PreToolUse", "PostToolUse": "PostToolUse"}


def evaluate_hook(
    payload: Dict[str, Any],
    engine: GuardEngine,
    ledger: Optional[AuditLedger] = None,
    warn_permission: str = "ask",
    source: str = "hook",
) -> Tuple[int, Optional[str], Optional[str]]:
    """Return (exit_code, stdout, stderr) for a Claude Code hook invocation."""
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool_input = payload.get("tool_input") or payload.get("toolInput") or {}
    session_id = str(payload.get("session_id") or payload.get("sessionId") or "")
    event_name = str(payload.get("hook_event_name") or "PreToolUse")

    result = engine.check_tool_use(tool_name, tool_input)

    if ledger is not None:
        ledger.append(
            "scan",
            source=source,
            tool=tool_name,
            session=session_id or None,
            context=result.context,
            decision=result.decision,
            severity=result.severity,
            rules=[
                {"rule_id": finding.rule_id, "severity": finding.severity, "action": finding.action}
                for finding in result.findings
            ],
            findings=len(result.findings),
            payload=payload_hash(json.dumps(tool_input, ensure_ascii=False, sort_keys=True)),
        )

    if result.decision == "allow":
        if result.findings:  # warn suppressed to allow
            return 0, _hook_json(event_name, "allow", _reason(result)), None
        return 0, None, None

    reason = _reason(result)
    if result.decision == "block":
        return 2, _hook_json(event_name, "deny", reason), _stderr("blocked", tool_name, result, reason)

    # warn
    permission = warn_permission if warn_permission in ("ask", "deny", "allow") else "ask"
    return 0, _hook_json(event_name, permission, reason), None


def _reason(result: ScanResult) -> str:
    parts = []
    for finding in result.findings:
        parts.append(f"[{finding.rule_id}] {finding.message}")
    categories = {finding.category for finding in result.findings}
    suggestion = next((SUGGESTIONS[category] for category in categories if category in SUGGESTIONS), "")
    head = "; ".join(dict.fromkeys(parts)) or "AgentGuard policy"
    return f"AgentGuard: {head}. {suggestion}".strip()


def _stderr(kind: str, tool_name: str, result: ScanResult, reason: str) -> str:
    return f"AgentGuard {kind} {tool_name or 'tool'} ({result.severity}): {reason}\n"


def _hook_json(event_name: str, permission: str, reason: str) -> str:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": event_name if event_name in CLAUDE_EVENTS else "PreToolUse",
            "permissionDecision": permission,
            "permissionDecisionReason": reason,
        }
    }
    return json.dumps(payload, ensure_ascii=False)
