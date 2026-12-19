"""Pull-request diff scanner (``agentguard scan-diff``).

A unified diff (``git diff``, ``git diff --cached``, ``git diff <base>...HEAD`` or any
unified diff on stdin) is parsed down to the lines that were *added*, and every added
line is run through the same :class:`~agentguard.engine.GuardEngine` rules that the
Claude Code hook and the CLI use. Nothing else in the diff is reported, so a reviewer
only sees what the pull request would introduce.

The parser tracks hunk line counts, so a file that literally contains a line starting
with ``+++`` inside an added hunk is still treated as content, not as a new file header.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .engine import GuardEngine, detect_context

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def finding_fingerprint(file: str, rule_id: str, line_text: str) -> str:
    """Stable id for a finding: file + rule + normalized line content.

    Moving a flagged line to another line number keeps the same fingerprint (so a
    baseline still matches), while editing the line or rotating the secret produces a
    new fingerprint that is reported again.
    """
    normalized = " ".join((line_text or "").split())
    digest = hashlib.sha256(f"{file}|{rule_id}|{normalized}".encode("utf-8", "replace")).hexdigest()
    return digest[:16]

SHELL_SUFFIXES = {".sh", ".bash", ".zsh", ".ksh", ".fish", ".command", ".ps1", ".bat", ".cmd"}
SQL_SUFFIXES = {".sql", ".ddl", ".dml"}
SHELL_NAMES = {"dockerfile", "makefile", "justfile", "procfile"}
GENERIC_NAMES = {".bashrc", ".zshrc", ".profile", ".bash_profile", ".envrc"}

SCAN_CONTEXTS: Tuple[str, ...] = ("text", "command", "sql")


@dataclass(frozen=True)
class AddedLine:
    """One ``+`` line from a unified diff with the new-file line number."""

    file: str
    line: int
    text: str


@dataclass(frozen=True)
class DiffFinding:
    file: str
    line: int
    rule_id: str
    name: str
    category: str
    severity: str
    action: str
    excerpt: str
    message: str
    fingerprint: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "action": self.action,
            "excerpt": self.excerpt,
            "message": self.message,
            "fingerprint": self.fingerprint,
        }


@dataclass
class DiffScanResult:
    added_lines: int = 0
    files: List[str] = field(default_factory=list)
    findings: List[DiffFinding] = field(default_factory=list)
    decision: str = "allow"

    @property
    def exit_code(self) -> int:
        return 2 if self.decision == "block" else 0

    @property
    def blocked(self) -> int:
        return sum(1 for finding in self.findings if finding.action == "block")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "exit_code": self.exit_code,
            "added_lines": self.added_lines,
            "files": list(self.files),
            "findings": [finding.to_dict() for finding in self.findings],
        }


# ---------------------------------------------------------------------------
# diff parsing
# ---------------------------------------------------------------------------
def _clean_path(raw: str, new_side: bool) -> Optional[str]:
    """Turn a ``+++ b/path`` header value into a repository path."""
    value = raw.split("\t", 1)[0].strip()
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if value == "/dev/null":
        return None
    prefix = "b/" if new_side else "a/"
    if value.startswith(prefix):
        value = value[len(prefix) :]
    return value or None


def parse_unified_diff(diff_text: str) -> List[AddedLine]:
    """Extract added lines with their new-file line numbers from a unified diff.

    Falls back gracefully when the input is not a full unified diff:

    * a diff with ``+++`` headers but no ``@@`` hunks is read line by line (``+`` lines),
    * bare text with no diff markers at all is treated as added lines ``<stdin>:1..N``.
    """
    added: List[AddedLine] = []
    lines = diff_text.splitlines()
    if not lines:
        return added

    has_markers = any(
        line.startswith(("diff --git ", "--- ", "+++ ", "@@ "))
        for line in lines
    )

    current_file: Optional[str] = "<diff>"
    new_line = 0
    old_left = 0
    new_left = 0
    in_hunk = False
    saw_hunk = False

    index = 0
    while index < len(lines):
        raw = lines[index]
        index += 1

        if in_hunk:
            if old_left <= 0 and new_left <= 0:
                in_hunk = False
            else:
                prefix = raw[:1]
                if prefix == "+":
                    if current_file is not None:
                        added.append(AddedLine(current_file, new_line, raw[1:]))
                    new_line += 1
                    new_left -= 1
                    continue
                if prefix == "-":
                    old_left -= 1
                    continue
                if prefix == " " or raw == "":
                    # An empty line inside a hunk is a blank context line.
                    new_line += 1
                    old_left -= 1
                    new_left -= 1
                    continue
                if prefix == "\\":
                    # "\ No newline at end of file" belongs to the previous line.
                    continue
                # Anything else means the hunk ended early or was malformed:
                # close it and re-read this line as a header below.
                in_hunk = False

        if raw.startswith("diff --git "):
            current_file = "<diff>"
            continue
        if raw.startswith("--- "):
            continue
        if raw.startswith("+++ "):
            current_file = _clean_path(raw[4:], new_side=True)
            continue
        match = HUNK_RE.match(raw)
        if match:
            new_line = int(match.group(3))
            old_left = int(match.group(2)) if match.group(2) is not None else 1
            new_left = int(match.group(4)) if match.group(4) is not None else 1
            in_hunk = old_left > 0 or new_left > 0
            saw_hunk = True
            continue
        # Outside a hunk: binary notice, mode change, index line, ... are ignored.

    if saw_hunk or not has_markers:
        if not saw_hunk and not has_markers:
            return [AddedLine("<stdin>", number, line) for number, line in enumerate(lines, start=1)]
        return added

    # Diff headers without a valid hunk header: lenient '+' line pass.
    fallback: List[AddedLine] = []
    current_file = None
    counter = 0
    for raw in lines:
        if raw.startswith("diff --git "):
            current_file = None
            counter = 0
            continue
        if raw.startswith("+++ "):
            current_file = _clean_path(raw[4:], new_side=True)
            counter = 0
            continue
        if raw.startswith("--- "):
            continue
        if raw.startswith("+") and not raw.startswith("+++ "):
            counter += 1
            fallback.append(AddedLine(current_file or "<diff>", counter, raw[1:]))
    return fallback


# ---------------------------------------------------------------------------
# scanning
# ---------------------------------------------------------------------------
def file_context(file: str, text: str = "") -> str:
    """Primary context hint from the file name; falls back to auto-detection."""
    name = Path(file).name.lower()
    suffix = Path(file).suffix.lower()
    if suffix in SQL_SUFFIXES:
        return "sql"
    if suffix in SHELL_SUFFIXES or name in SHELL_NAMES or name.startswith("dockerfile"):
        return "command"
    if name in GENERIC_NAMES:
        return "command" if name != ".envrc" else "command"
    return detect_context(text) if text else "text"


def _line_contexts(file: str, text: str) -> Sequence[str]:
    """Contexts to evaluate for one added line.

    * A secret or PII pattern is matched through ``context: any`` rules in every context,
      so running all three contexts never misses them.
    * Dangerous shell and SQL rules are only evaluated in their own context, so a line
      from a ``.sql`` file or a shell script is always checked even when it does not look
      like a statement at first glance, and a code line containing ``rm -rf /`` or
      ``DROP TABLE`` is still caught.
    """
    primary = file_context(file, text)
    if primary in SCAN_CONTEXTS:
        # Keep the file-derived context first for deterministic ordering.
        return (primary,) + tuple(context for context in SCAN_CONTEXTS if context != primary)
    return SCAN_CONTEXTS


def scan_added_lines(engine: GuardEngine, added: Sequence[AddedLine]) -> DiffScanResult:
    result = DiffScanResult(added_lines=len(added))
    seen_files: List[str] = []
    seen: set = set()

    for item in added:
        if item.file not in seen_files:
            seen_files.append(item.file)
        for context in _line_contexts(item.file, item.text):
            scan = engine.scan(item.text, context)
            for finding in scan.findings:
                key = (item.file, item.line, finding.rule_id, finding.start, finding.end)
                if key in seen:
                    continue
                seen.add(key)
                result.findings.append(
                    DiffFinding(
                        file=item.file,
                        line=item.line,
                        rule_id=finding.rule_id,
                        name=finding.name,
                        category=finding.category,
                        severity=finding.severity,
                        action=finding.action,
                        excerpt=finding.excerpt,
                        message=finding.message,
                        fingerprint=finding_fingerprint(item.file, finding.rule_id, item.text),
                    )
                )

    result.files = seen_files
    if any(finding.action == "block" for finding in result.findings):
        result.decision = "block"
    elif any(finding.action == "warn" for finding in result.findings):
        result.decision = "warn"
    else:
        result.decision = "allow"
    return result


def scan_diff_text(engine: GuardEngine, diff_text: str) -> DiffScanResult:
    return scan_added_lines(engine, parse_unified_diff(diff_text))


# ---------------------------------------------------------------------------
# git
# ---------------------------------------------------------------------------
def git_diff_text(base: Optional[str] = None, staged: bool = False) -> str:
    """Run ``git diff`` for the requested revision and return a colourless unified diff."""
    if base:
        verify = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if verify.returncode != 0:
            raise ValueError(f"unknown git ref: {base}")
        # Three-dot diff (changes since the merge-base with ``base``) is what a pull
        # request shows. Shallow CI checkouts cannot always compute a merge-base, so
        # fall back to the two-dot tree comparison in that case.
        merged = subprocess.run(
            ["git", "merge-base", base, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        separator = "..." if merged.returncode == 0 and merged.stdout.strip() else ".."
        revision = f"{base}{separator}HEAD"
    elif staged:
        revision = None
    else:
        revision = None

    command = ["git", "-c", "color.ui=false", "-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff", "--unified=0"]
    if staged:
        command.append("--cached")
    if revision:
        command.append(revision)

    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout).strip().splitlines()
        raise ValueError(message[0] if message else f"git diff failed with exit code {completed.returncode}")
    return completed.stdout
