"""The AgentGuard detection engine.

``GuardEngine`` is the single entry point used by the CLI, the Claude Code hook and the
MCP proxy. It turns text, shell commands or SQL into a ``ScanResult``: a decision
(``allow`` / ``warn`` / ``block``), the findings that produced it, an exit code, and a
redacted copy of the input.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .rules import ACTION_ORDER, SEVERITY_ORDER, RuleMatch, RuleSet

CONTEXT_ALIASES = {
    "auto": "auto",
    "text": "text",
    "prompt": "text",
    "answer": "text",
    "command": "command",
    "shell": "command",
    "bash": "command",
    "sql": "sql",
    "query": "sql",
}

SQL_START = (
    "select",
    "insert",
    "update",
    "delete",
    "drop",
    "truncate",
    "alter",
    "create",
    "grant",
    "revoke",
    "with",
    "merge",
    "copy",
    "flushall",
    "flushdb",
)

COMMAND_START = (
    "rm",
    "sudo",
    "git",
    "curl",
    "wget",
    "docker",
    "podman",
    "kubectl",
    "helm",
    "terraform",
    "aws",
    "gcloud",
    "az",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "pip",
    "pip3",
    "python",
    "python3",
    "node",
    "bash",
    "sh",
    "zsh",
    "chmod",
    "chown",
    "mv",
    "cp",
    "dd",
    "mkfs",
    "nc",
    "ncat",
    "ssh",
    "scp",
    "rsync",
    "cat",
    "printenv",
    "env",
    "psql",
    "mysql",
    "mongo",
    "redis-cli",
    "systemctl",
    "pkill",
    "crontab",
    "find",
    "xargs",
    "make",
    "go",
    "cargo",
    "mvn",
)


SENSITIVE_CATEGORIES = ("secret", "pii")


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 0)


def action_rank(action: str) -> int:
    return ACTION_ORDER.get(action, 0)


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character (same formula as the browser tester)."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def mask_value(value: str, mode: str = "partial") -> str:
    """Mask a matched value so an audit log never stores the secret itself."""
    if mode == "none":
        return value
    if mode == "full":
        return "*" * min(len(value), 24)
    if len(value) <= 8:
        return "*" * len(value)
    keep = 4 if len(value) < 24 else 6
    return f"{value[:keep]}\u2026{value[-4:]}"


def detect_context(value: str) -> str:
    """Guess whether a payload is SQL, a shell command, or plain text."""
    stripped = value.strip()
    if not stripped:
        return "text"
    lowered = stripped.lower()
    first_word = lowered.split(maxsplit=1)[0].strip("(;")
    if first_word in SQL_START and " " in lowered:
        return "sql"
    if first_word in COMMAND_START:
        return "command"
    if any(token in lowered for token in (";", "&&", "||", "|", "$( ", "> /dev")):
        return "command"
    return "text"


def mask_sql_literals(sql: str) -> str:
    """Blank out string literals and comments, keeping offsets and length intact."""
    chars = list(sql)
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        if char in ("'", '"', "`"):
            quote = char
            index += 1
            while index < length:
                if sql[index] == quote:
                    break
                chars[index] = " "
                index += 1
            index += 1
            continue
        if char == "-" and sql.startswith("--", index):
            while index < length and sql[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if char == "/" and sql.startswith("/*", index):
            while index < length and not sql.startswith("*/", index):
                chars[index] = " "
                index += 1
            index += 2
            continue
        index += 1
    return "".join(chars)


def split_statements(sql: str) -> List[Tuple[int, str]]:
    """Split SQL into (offset, statement) pairs on semicolons outside string literals."""
    statements: List[Tuple[int, str]] = []
    buffer: List[str] = []
    start = 0
    in_single = False
    in_double = False
    index = 0
    while index < len(sql):
        char = sql[index]
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        if char == ";" and not in_single and not in_double:
            statements.append((start, "".join(buffer)))
            buffer = []
            start = index + 1
        else:
            buffer.append(char)
        index += 1
    if buffer and "".join(buffer).strip():
        statements.append((start, "".join(buffer)))
    return [(offset, statement) for offset, statement in statements if statement.strip()]


@dataclass
class Finding:
    rule_id: str
    name: str
    category: str
    severity: str
    action: str
    start: int
    end: int
    excerpt: str
    message: str
    compliance: Tuple[str, ...] = ()
    source: str = "regex"

    @property
    def rank(self) -> int:
        return severity_rank(self.severity)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "action": self.action,
            "start": self.start,
            "end": self.end,
            "excerpt": self.excerpt,
            "message": self.message,
            "compliance": list(self.compliance),
            "source": self.source,
        }


@dataclass
class ScanResult:
    context: str
    decision: str = "allow"
    exit_code: int = 0
    findings: List[Finding] = field(default_factory=list)
    input_text: str = ""
    redacted_text: str = ""
    rules_evaluated: int = 0
    notes: List[str] = field(default_factory=list)

    @property
    def severity(self) -> str:
        if not self.findings:
            return "none"
        return max(self.findings, key=lambda item: item.rank).severity

    @property
    def blocked(self) -> bool:
        return self.decision == "block"

    @property
    def rule_ids(self) -> List[str]:
        seen: List[str] = []
        for finding in self.findings:
            if finding.rule_id not in seen:
                seen.append(finding.rule_id)
        return seen

    def summary(self) -> str:
        if not self.findings:
            return "clean"
        return ", ".join(f"{finding.rule_id}({finding.action})" for finding in self.findings)

    def to_dict(self, include_input: bool = False) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "context": self.context,
            "decision": self.decision,
            "exit_code": self.exit_code,
            "severity": self.severity,
            "findings": [finding.to_dict() for finding in self.findings],
            "rules_evaluated": self.rules_evaluated,
            "redacted": self.redacted_text,
        }
        if include_input:
            payload["input"] = self.input_text
        if self.notes:
            payload["notes"] = self.notes
        return payload

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(**kwargs), ensure_ascii=False)


class GuardEngine:
    """Evaluate text, commands and SQL against a compiled RuleSet."""

    def __init__(self, rules: Optional[RuleSet] = None, max_findings: int = 50) -> None:
        self.rules = rules or RuleSet.load()
        self.max_findings = max_findings

    # -- public API ---------------------------------------------------
    def scan(self, text: str, context: str = "auto") -> ScanResult:
        resolved = CONTEXT_ALIASES.get(context, context)
        if resolved == "auto":
            resolved = detect_context(text)
        if resolved not in ("text", "command", "sql"):
            raise ValueError(f"unsupported context: {context}")
        return getattr(self, f"scan_{resolved}")(text)

    def scan_text(self, text: str) -> ScanResult:
        return self._scan(text, "text")

    def scan_command(self, command: str) -> ScanResult:
        return self._scan(command, "command")

    def check_command(self, command: str) -> ScanResult:
        return self._scan(command, "command")

    def scan_sql(self, sql: str) -> ScanResult:
        return self._scan(sql, "sql")

    def check_sql(self, sql: str) -> ScanResult:
        return self._scan(sql, "sql")

    def check_tool_use(self, tool_name: str, tool_input: Any) -> ScanResult:
        """Decide on a Claude Code (or MCP) tool call payload."""
        name = (tool_name or "").strip()
        lowered = name.lower()
        payload = tool_input if isinstance(tool_input, (dict, list)) else {"value": tool_input}
        if lowered in ("bash", "shell", "run_command", "execute", "terminal"):
            command = str(payload.get("command", "")) if isinstance(payload, dict) else str(payload)
            extra = payload.get("description", "") if isinstance(payload, dict) else ""
            result = self._scan(command, "command")
            if extra:
                result.notes.append("description: " + str(extra)[:160])
            return result
        if lowered in ("write", "create_file", "write_file", "notebookedit", "notebook_edit"):
            body = payload.get("content") or payload.get("new_source") or ""
            result = self._scan(str(body), "text")
            path = payload.get("file_path") or payload.get("notebook_path") or ""
            if path:
                result.notes.append(f"target: {path}")
            return result
        if lowered in ("edit", "multiedit", "str_replace", "str_replace_editor"):
            pieces: List[str] = []
            if isinstance(payload, dict):
                if payload.get("new_string"):
                    pieces.append(str(payload["new_string"]))
                for edit in payload.get("edits", []) or []:
                    if isinstance(edit, dict) and edit.get("new_string"):
                        pieces.append(str(edit["new_string"]))
            result = self._scan("\n".join(pieces), "text")
            path = payload.get("file_path", "") if isinstance(payload, dict) else ""
            if path:
                result.notes.append(f"target: {path}")
            return result
        if lowered.startswith("mcp__"):
            serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
            result = self._scan(serialized, "text")
            result.notes.append(f"tool: {name}")
            return result
        if lowered in ("webfetch", "websearch", "fetch", "browser"):
            return ScanResult(context="text", input_text="", redacted_text="", rules_evaluated=0)
        serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        return self._scan(serialized, "text")

    # -- internals ----------------------------------------------------
    def _scan(self, text: str, context: str) -> ScanResult:
        text = text or ""
        matches: List[RuleMatch] = []
        evaluated = 0
        rules = self.rules.for_context(context)
        # SQL 문맥에서는 문자열 리터럴과 주석을 공백으로 가려서 매칭한다.
        # 'DROP TABLE x' 같은 리터럴이나 주석 속 문구를 실제 실행문으로 오인하지 않는다.
        source = mask_sql_literals(text) if context == "sql" else text
        statements = split_statements(source) if context == "sql" else []

        for rule in rules:
            evaluated += 1
            if rule.scope == "statement" and context == "sql":
                for offset, statement in statements:
                    for match in rule.find_in(source[offset : offset + len(statement)], offset, statement):
                        matches.append(match)
                continue
            matches.extend(rule.find_in(source))

        if self.rules.entropy and self.rules.entropy.enabled and context == "text":
            evaluated += 1
            matches.extend(self._entropy_matches(text, [match for match in matches]))

        findings = self._to_findings(matches)
        result = ScanResult(
            context=context,
            input_text=text,
            findings=findings,
            rules_evaluated=evaluated,
        )
        result.redacted_text = self._redact(text, matches)
        result.decision = self._decide(findings)
        result.exit_code = 2 if result.decision == "block" else 0
        return result

    def _entropy_matches(self, text: str, existing: Sequence[RuleMatch]) -> List[RuleMatch]:
        spec = self.rules.entropy
        assert spec is not None
        covered = [(match.start, match.end) for match in existing]
        matches: List[RuleMatch] = []
        rule = _EntropyRule(spec)
        for match in rule.regex.finditer(text):
            value = match.group(0)
            if len(value) < spec.min_length:
                continue
            if spec.require_digit and not any(char.isdigit() for char in value):
                continue
            if not any(char.isalpha() for char in value):
                continue
            if len(set(value)) < spec.min_unique_chars:
                continue
            if _is_hex_digest(value):
                continue
            if shannon_entropy(value) < spec.threshold:
                continue
            if any(start < match.end() and match.start() < end for start, end in covered):
                continue
            matches.append(RuleMatch(rule=rule, start=match.start(), end=match.end(), value=value))
        return matches

    def _to_findings(self, matches: Iterable[RuleMatch]) -> List[Finding]:
        findings: List[Finding] = []
        seen = set()
        # 같은 구간을 여러 룰이 잡으면 가장 강한 판정 하나만 남긴다 (rm -rf / → block, warn 중복 제거).
        best: Dict[Tuple[int, int], RuleMatch] = {}
        for match in matches:
            key = (match.start, match.end)
            current = best.get(key)
            if current is None or (action_rank(match.rule.action), severity_rank(match.rule.severity)) > (
                action_rank(current.rule.action),
                severity_rank(current.rule.severity),
            ):
                best[key] = match

        candidates = _suppress_contained(list(best.values()))
        for match in sorted(candidates, key=lambda item: (item.start, item.rule.id)):
            rule = match.rule
            if self.rules.is_allowlisted(match.value):
                continue
            dedupe_key = (rule.id, match.start, match.end)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            if len(findings) >= self.max_findings:
                break
            sensitive = rule.category in SENSITIVE_CATEGORIES
            excerpt = mask_value(match.value, rule.mask) if sensitive else _shorten(match.value, 60)
            findings.append(
                Finding(
                    rule_id=rule.id,
                    name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    action=rule.action,
                    start=match.start,
                    end=match.end,
                    excerpt=excerpt,
                    message=rule.message,
                    compliance=tuple(rule.compliance),
                    source="entropy" if getattr(rule, "entropy", False) else "regex",
                )
            )
        return findings

    def _decide(self, findings: Sequence[Finding]) -> str:
        decision = "allow"
        for finding in findings:
            if action_rank(finding.action) > action_rank(decision):
                decision = finding.action
        return decision

    @staticmethod
    def _redact(text: str, matches: Sequence[RuleMatch]) -> str:
        # 명령·SQL은 비밀이 아니므로 원문을 유지하고, 비밀·개인정보만 마스킹한다.
        sensitive = [match for match in matches if match.rule.category in SENSITIVE_CATEGORIES]
        spans = sorted({(match.start, match.end): match for match in sensitive}.items(), reverse=True)
        redacted = text
        for (start, end), match in spans:
            redacted = redacted[:start] + mask_value(match.value, match.rule.mask) + redacted[end:]
        return redacted


_HEX_DIGEST_LENGTHS = (32, 40, 64, 96, 128)


def _is_hex_digest(value: str) -> bool:
    """SHA-256/MD5 style hashes are long and random-looking but are not secrets."""
    return len(value) in _HEX_DIGEST_LENGTHS and all(char in "0123456789abcdefABCDEF" for char in value)


def _suppress_contained(matches: List[RuleMatch]) -> List[RuleMatch]:
    """같은 카테고리에서 더 강한 판정이 같은 구간을 감싸면, 그 안의 약한 매치는 버린다.

    ``rm -rf /`` 를 잡은 block 룰이 있으면 그 안의 ``rm -rf`` warn 매치는 따로 보고하지 않는다.
    """
    kept: List[RuleMatch] = []
    for match in matches:
        covered = False
        for other in matches:
            if other is match or other.rule.category != match.rule.category:
                continue
            if other.rule.id == match.rule.id:
                continue
            stronger = (action_rank(other.rule.action), severity_rank(other.rule.severity)) > (
                action_rank(match.rule.action),
                severity_rank(match.rule.severity),
            )
            if stronger and other.start <= match.start and match.end <= other.end:
                covered = True
                break
        if not covered:
            kept.append(match)
    return kept


def _shorten(value: str, limit: int) -> str:
    flat = " ".join(value.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "\u2026"


class _EntropyRule:
    """Adapter that lets the entropy detector share the Rule interface."""

    entropy = True

    def __init__(self, spec: Any) -> None:
        import re

        self.id = spec.id
        self.name = spec.name
        self.category = spec.category
        self.context = spec.context
        self.severity = spec.severity
        self.action = spec.action
        self.message = spec.message
        self.compliance: Tuple[str, ...] = ()
        self.mask = "partial"
        self.regex = re.compile(r"[A-Za-z0-9+/=_-]{%d,}" % max(spec.min_length, 8))
