"""Whole-repository audit scanner (``agentguard scan [PATH]``).

Walks a directory (or a single file) while honouring ``.gitignore`` files and the
directories nobody wants scanned (``.git``, ``node_modules``, ``dist``, ``build``,
``__pycache__``, ``.venv`` ...), skips binary and oversized files, and runs the same
rule engine the hook and the CLI use on every line.

Output can be a terminal summary, JSON, a GitHub Code Scanning SARIF 2.1.0 document,
or a paste-ready markdown audit report with an A–F grade. A fingerprint baseline lets a
legacy repository adopt the scanner without blocking on old debt: only findings that
are not in the baseline count toward the exit code.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import __version__
from .diffscan import SCAN_CONTEXTS, file_context, finding_fingerprint
from .engine import GuardEngine
from .onboarding import ACTION_REF
from .rules import SEVERITY_ORDER

# ---------------------------------------------------------------------------
# defaults
DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    "node_modules",
    "bower_components",
    "dist",
    "build",
    "out",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".eggs",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".cache",
    ".parcel-cache",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".angular",
    ".gradle",
    ".idea",
    ".vscode",
    ".terraform",
    "site-packages",
    "coverage",
    "htmlcov",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".psd",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".whl", ".egg",
    ".so", ".dll", ".dylib", ".exe", ".bin", ".class", ".jar", ".war", ".pyc", ".pyo",
    ".o", ".a", ".lib", ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".ogg", ".webm",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".sqlite", ".sqlite3", ".db", ".lockb",
}

MAX_FILE_BYTES = 1_048_576  # 1 MiB
SAMPLE_BYTES = 8192

BLOCK_PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 4}
WARN_PENALTY = {"critical": 8, "high": 5, "medium": 3, "low": 1}

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
SARIF_LEVEL = {"block": "error", "warn": "warning", "allow": "note"}
HELP_URI = "https://rhrjgkrwk.github.io/agentguard/#rules"
SITE_URL = "https://rhrjgkrwk.github.io/agentguard/"
PRICING_URL = "https://rhrjgkrwk.github.io/agentguard/#pricing"


# ---------------------------------------------------------------------------
# .gitignore
@dataclass(frozen=True)
class IgnoreRule:
    """One compiled ``.gitignore`` line."""

    base: str
    regex: re.Pattern
    dir_only: bool
    negated: bool

    def matches(self, rel_path: str, is_dir: bool) -> bool:
        if self.base:
            prefix = self.base + "/"
            if not rel_path.startswith(prefix):
                return False
            subject = rel_path[len(prefix):]
        else:
            subject = rel_path
        if self.dir_only and not is_dir:
            # A directory rule (``secrets/``) also covers everything inside that directory.
            parts = subject.split("/")
            for index in range(1, len(parts)):
                if self.regex.match("/".join(parts[:index])):
                    return True
            return False
        return bool(self.regex.match(subject))


def _translate_glob(pattern: str) -> str:
    """Translate a gitignore path pattern (not a full regex) into an anchored regex."""
    anchored = "/" in pattern or pattern.startswith("/")
    pattern = pattern.lstrip("/")
    out: List[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if pattern[index : index + 2] == "**":
                if pattern[index : index + 3] == "**/":
                    out.append("(?:.*/)?")
                    index += 3
                    continue
                out.append(".*")
                index += 2
                continue
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[":
            close = pattern.find("]", index + 1)
            if close == -1:
                out.append(re.escape(char))
            else:
                cls = pattern[index + 1 : close]
                if cls.startswith("!"):
                    cls = "^" + cls[1:]
                out.append(f"[{cls}]")
                index = close
        else:
            out.append(re.escape(char))
        index += 1
    body = "".join(out)
    if not anchored:
        body = "(?:.*/)?" + body
    return "^" + body + "$"


def parse_gitignore(text: str, base: str = "") -> List[IgnoreRule]:
    """Parse the contents of one ``.gitignore`` located at ``base`` (root-relative posix)."""
    rules: List[IgnoreRule] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        dir_only = line.endswith("/")
        if dir_only:
            line = line[:-1]
        if not line:
            continue
        try:
            regex = re.compile(_translate_glob(line))
        except re.error:  # pragma: no cover - defensive on pathological patterns
            continue
        rules.append(IgnoreRule(base=base, regex=regex, dir_only=dir_only, negated=negated))
    return rules


def is_ignored(rel_path: str, is_dir: bool, rules: Sequence[IgnoreRule]) -> bool:
    """Last matching rule wins (git semantics)."""
    ignored = False
    for rule in rules:
        if rule.matches(rel_path, is_dir):
            ignored = not rule.negated
    return ignored


# ---------------------------------------------------------------------------
# walking
@dataclass
class WalkResult:
    root: Path
    files: List[Path] = field(default_factory=list)
    rel_paths: List[str] = field(default_factory=list)
    skipped: Dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    @property
    def files_skipped(self) -> int:
        return sum(self.skipped.values())


def _is_binary_extension(name: str) -> bool:
    suffix = Path(name).suffix.lower()
    return suffix in BINARY_EXTENSIONS


def _consider_file(path: Path, rel: str, result: WalkResult, max_bytes: int) -> None:
    try:
        size = path.stat().st_size
    except OSError:
        result.skip("unreadable")
        return
    if size > max_bytes:
        result.skip("too-large")
        return
    if _is_binary_extension(path.name):
        result.skip("binary")
        return
    try:
        with path.open("rb") as handle:
            sample = handle.read(SAMPLE_BYTES)
    except OSError:
        result.skip("unreadable")
        return
    if b"\x00" in sample:
        result.skip("binary")
        return
    result.files.append(path)
    result.rel_paths.append(rel)


def _walk_dir(
    directory: Path,
    root: Path,
    active_rules: Sequence[IgnoreRule],
    result: WalkResult,
    excluded_dirs: Set[str],
    max_bytes: int,
) -> None:
    rel_dir = "" if directory == root else directory.relative_to(root).as_posix()
    rules = list(active_rules)
    gitignore = directory / ".gitignore"
    if gitignore.is_file():
        try:
            rules.extend(parse_gitignore(gitignore.read_text(encoding="utf-8", errors="replace"), rel_dir))
        except OSError:
            pass
    try:
        entries = sorted(directory.iterdir(), key=lambda item: item.name)
    except OSError:
        result.skip("unreadable")
        return
    for entry in entries:
        rel = entry.relative_to(root).as_posix()
        try:
            is_dir = entry.is_dir()
            is_file = entry.is_file()
            is_symlink = entry.is_symlink()
        except OSError:
            result.skip("unreadable")
            continue
        if is_dir:
            if entry.name in excluded_dirs:
                result.skip("excluded-dir")
                continue
            if is_symlink:
                result.skip("symlink")
                continue
            if is_ignored(rel, True, rules):
                result.skip("gitignore")
                continue
            _walk_dir(entry, root, rules, result, excluded_dirs, max_bytes)
        elif is_file:
            if is_symlink:
                result.skip("symlink")
                continue
            if is_ignored(rel, False, rules):
                result.skip("gitignore")
                continue
            _consider_file(entry, rel, result, max_bytes)
        else:
            result.skip("other")


def walk_repo(
    target: Path,
    max_bytes: int = MAX_FILE_BYTES,
    extra_excluded_dirs: Optional[Iterable[str]] = None,
) -> WalkResult:
    """List the scannable files under ``target`` (directory or single file).

    ``rel_paths`` are display paths: relative to the current directory for a relative
    target (so ``agentguard scan src`` reports ``src/config.py``, which is what GitHub
    Code Scanning expects) and relative to the target otherwise.
    """
    root = Path(target)
    result = WalkResult(root=root)
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {target}")
    resolved = root.resolve()
    if root.is_absolute():
        base = resolved if resolved.is_dir() else resolved.parent
    else:
        base = Path.cwd().resolve()
    fallback = resolved if resolved.is_dir() else resolved.parent

    if root.is_file():
        _consider_file(resolved, resolved.name, result, max_bytes)
        result.rel_paths = [_display_rel(resolved, base, fallback)]
        return result

    excluded = set(DEFAULT_EXCLUDED_DIRS) | set(extra_excluded_dirs or ())
    _walk_dir(resolved, resolved, [], result, excluded, max_bytes)
    result.rel_paths = [_display_rel(path, base, fallback) for path in result.files]
    return result


def _display_rel(path: Path, base: Path, fallback: Path) -> str:
    try:
        return path.resolve().relative_to(base).as_posix()
    except ValueError:
        try:
            return path.resolve().relative_to(fallback).as_posix()
        except ValueError:
            return path.name


# ---------------------------------------------------------------------------
# findings
@dataclass(frozen=True)
class RepoFinding:
    file: str
    line: int
    rule_id: str
    name: str
    category: str
    severity: str
    action: str
    excerpt: str
    message: str
    fingerprint: str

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


def _line_contexts(rel: str, text: str) -> Sequence[str]:
    primary = file_context(rel, text)
    if primary in SCAN_CONTEXTS:
        return (primary,) + tuple(context for context in SCAN_CONTEXTS if context != primary)
    return SCAN_CONTEXTS


def scan_text_file(engine: GuardEngine, rel: str, text: str) -> Tuple[List[RepoFinding], int]:
    """Scan one file's text line by line; returns (findings, line count)."""
    findings: List[RepoFinding] = []
    seen: Set[Tuple[int, str, int, int]] = set()
    lines = text.splitlines()
    for number, line_text in enumerate(lines, start=1):
        if not line_text.strip():
            continue
        for context in _line_contexts(rel, line_text):
            scan = engine.scan(line_text, context)
            for finding in scan.findings:
                key = (number, finding.rule_id, finding.start, finding.end)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    RepoFinding(
                        file=rel,
                        line=number,
                        rule_id=finding.rule_id,
                        name=finding.name,
                        category=finding.category,
                        severity=finding.severity,
                        action=finding.action,
                        excerpt=finding.excerpt,
                        message=finding.message,
                        fingerprint=finding_fingerprint(rel, finding.rule_id, line_text),
                    )
                )
    return findings, len(lines)


def summarize_findings(findings: Sequence[Any]) -> Dict[str, int]:
    counts = {"total": len(findings), "block": 0, "warn": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        action = getattr(finding, "action", "")
        if action == "block":
            counts["block"] += 1
        elif action == "warn":
            counts["warn"] += 1
        severity = getattr(finding, "severity", "")
        if severity in counts:
            counts[severity] += 1
    return counts


def compute_grade(findings: Sequence[Any]) -> Tuple[int, str]:
    """100-point score and A–F letter grade for a set of active findings."""
    penalty = 0
    for finding in findings:
        action = getattr(finding, "action", "")
        severity = getattr(finding, "severity", "")
        if action == "block":
            penalty += BLOCK_PENALTY.get(severity, 8)
        elif action == "warn":
            penalty += WARN_PENALTY.get(severity, 3)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def decide(findings: Sequence[Any]) -> str:
    if any(getattr(finding, "action", "") == "block" for finding in findings):
        return "block"
    if any(getattr(finding, "action", "") == "warn" for finding in findings):
        return "warn"
    return "allow"


def exit_code_for(decision: str, fail_on: str = "block") -> int:
    if fail_on == "none":
        return 0
    if decision == "block":
        return 2
    if decision == "warn" and fail_on == "warn":
        return 2
    return 0


# ---------------------------------------------------------------------------
# baseline
BASELINE_VERSION = 1


def load_baseline(path: Path) -> Set[str]:
    """Read a baseline file written by ``--write-baseline``. Missing file is an error."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"baseline file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"baseline file is not valid JSON: {path} ({exc})") from exc
    if isinstance(data, dict):
        items = data.get("fingerprints") or []
    elif isinstance(data, list):
        items = data
    else:
        items = []
    return {str(item) for item in items if item}


def write_baseline(path: Path, findings: Sequence[Any], merge: bool = True) -> Dict[str, Any]:
    """Snapshot finding fingerprints to ``path`` (merging with an existing baseline)."""
    path = Path(path)
    existing: Set[str] = set()
    if merge and path.exists():
        try:
            existing = load_baseline(path)
        except (OSError, ValueError):
            existing = set()
    fingerprints = sorted(existing | {str(getattr(finding, "fingerprint", "")) for finding in findings if getattr(finding, "fingerprint", "")})
    payload = {
        "version": BASELINE_VERSION,
        "tool": "agentguard",
        "tool_version": __version__,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(fingerprints),
        "fingerprints": fingerprints,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


# ---------------------------------------------------------------------------
# result
@dataclass
class RepoScanResult:
    root: str
    files_scanned: int = 0
    files_skipped: int = 0
    skipped: Dict[str, int] = field(default_factory=dict)
    lines_scanned: int = 0
    bytes_scanned: int = 0
    duration_ms: float = 0.0
    findings: List[RepoFinding] = field(default_factory=list)
    suppressed: int = 0
    baseline_path: Optional[str] = None
    fail_on: str = "block"
    decision: str = "allow"
    grade: str = "A"
    score: int = 100
    kind: str = "repo"

    @property
    def exit_code(self) -> int:
        return exit_code_for(self.decision, self.fail_on)

    @property
    def counts(self) -> Dict[str, int]:
        return summarize_findings(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "agentguard",
            "version": __version__,
            "kind": self.kind,
            "root": self.root,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "skipped": dict(self.skipped),
            "lines_scanned": self.lines_scanned,
            "bytes_scanned": self.bytes_scanned,
            "duration_ms": self.duration_ms,
            "fail_on": self.fail_on,
            "decision": self.decision,
            "grade": self.grade,
            "score": self.score,
            "exit_code": self.exit_code,
            "counts": self.counts,
            "baseline": {"path": self.baseline_path, "suppressed": self.suppressed},
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _finalize(
    result: RepoScanResult,
    all_findings: List[RepoFinding],
    baseline: Optional[Set[str]],
    fail_on: str,
    baseline_path: Optional[str],
) -> RepoScanResult:
    all_findings.sort(key=lambda item: (item.file, item.line, -SEVERITY_ORDER.get(item.severity, 0), item.rule_id))
    if baseline is not None:
        active = [finding for finding in all_findings if finding.fingerprint not in baseline]
        result.suppressed = len(all_findings) - len(active)
    else:
        active = list(all_findings)
    result.findings = active
    result.fail_on = fail_on
    result.baseline_path = baseline_path
    result.decision = decide(active)
    result.score, result.grade = compute_grade(active)
    return result


def scan_path(
    engine: GuardEngine,
    target: Path,
    *,
    baseline: Optional[Set[str]] = None,
    baseline_path: Optional[str] = None,
    fail_on: str = "block",
    max_bytes: int = MAX_FILE_BYTES,
) -> RepoScanResult:
    """Scan every eligible text file under ``target``."""
    started = time.perf_counter()
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {target}")
    walk = walk_repo(root, max_bytes=max_bytes)
    result = RepoScanResult(
        root=str(target),
        files_scanned=len(walk.files),
        skipped=dict(walk.skipped),
    )
    findings: List[RepoFinding] = []
    for path, rel in zip(walk.files, walk.rel_paths):
        try:
            data = path.read_bytes()
        except OSError:
            walk.skip("unreadable")
            continue
        text = data.decode("utf-8", errors="replace")
        result.bytes_scanned += len(data)
        file_findings, line_count = scan_text_file(engine, rel, text)
        result.lines_scanned += line_count
        findings.extend(file_findings)
    result.files_skipped = walk.files_skipped
    result.duration_ms = round((time.perf_counter() - started) * 1000, 2)
    return _finalize(result, findings, baseline, fail_on, baseline_path)


def scan_text_input(
    engine: GuardEngine,
    text: str,
    *,
    label: str = "<stdin>",
    baseline: Optional[Set[str]] = None,
    baseline_path: Optional[str] = None,
    fail_on: str = "block",
) -> RepoScanResult:
    """Report-mode scan for piped stdin (one virtual file)."""
    started = time.perf_counter()
    findings, line_count = scan_text_file(engine, label, text)
    result = RepoScanResult(
        root=label,
        files_scanned=1,
        lines_scanned=line_count,
        bytes_scanned=len(text.encode("utf-8", "replace")),
        duration_ms=round((time.perf_counter() - started) * 1000, 2),
        kind="stdin",
    )
    return _finalize(result, findings, baseline, fail_on, baseline_path)


# ---------------------------------------------------------------------------
# renderers: text
def render_repo_text(result: RepoScanResult) -> str:
    counts = result.counts
    skipped = ", ".join(f"{reason} {count}" for reason, count in sorted(result.skipped.items())) or "0"
    lines = [
        f"AgentGuard {__version__} · repository scan",
        f"root: {result.root} · {result.files_scanned} files scanned · {result.files_skipped} skipped ({skipped}) · "
        f"{result.lines_scanned} lines · {result.duration_ms:.0f} ms",
        f"GRADE {result.grade} ({result.score}/100) · {result.decision.upper()} · "
        f"{counts['total']} finding(s) ({counts['block']} block, {counts['warn']} warn) · exit {result.exit_code}",
    ]
    if result.suppressed:
        lines.append(f"  baseline: {result.suppressed} existing finding(s) suppressed ({result.baseline_path})")
    if not result.findings:
        lines.append("  no rule matched")
    for finding in result.findings:
        lines.append(
            f"  {finding.action.upper():<5} {finding.file}:{finding.line}  [{finding.rule_id}] "
            f"{finding.severity}/{finding.action}  {finding.excerpt}  {finding.message}"
        )
    lines.append(
        "\nNext: agentguard scan . --format md > AGENTGUARD_AUDIT.md · "
        "--format sarif > agentguard.sarif · --write-baseline .agentguard-baseline.json"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# renderers: SARIF 2.1.0
def _uri(path: str) -> str:
    return str(path).replace("\\", "/")


def render_sarif(
    findings: Sequence[Any],
    *,
    root_label: Optional[str] = None,
    extra_properties: Optional[Dict[str, Any]] = None,
) -> str:
    """Render findings as a SARIF 2.1.0 document for GitHub Code Scanning."""
    rule_order: List[str] = []
    rule_meta: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        rule_id = str(getattr(finding, "rule_id", ""))
        if rule_id not in rule_meta:
            rule_order.append(rule_id)
            action = str(getattr(finding, "action", "warn"))
            severity = str(getattr(finding, "severity", "medium"))
            category = str(getattr(finding, "category", "secret"))
            name = str(getattr(finding, "name", rule_id))
            message = str(getattr(finding, "message", ""))
            rule_meta[rule_id] = {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": name},
                "fullDescription": {"text": message},
                "helpUri": HELP_URI,
                "defaultConfiguration": {"level": SARIF_LEVEL.get(action, "warning")},
                "properties": {
                    "category": category,
                    "severity": severity,
                    "action": action,
                    "tags": [category, severity, action],
                },
            }
    rule_index = {rule_id: index for index, rule_id in enumerate(rule_order)}

    results: List[Dict[str, Any]] = []
    for finding in findings:
        rule_id = str(getattr(finding, "rule_id", ""))
        action = str(getattr(finding, "action", "warn"))
        severity = str(getattr(finding, "severity", "medium"))
        category = str(getattr(finding, "category", "secret"))
        excerpt = str(getattr(finding, "excerpt", ""))
        message = str(getattr(finding, "message", ""))
        line = int(getattr(finding, "line", 1) or 1)
        fingerprint = str(getattr(finding, "fingerprint", "") or "")
        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": SARIF_LEVEL.get(action, "warning"),
            "message": {"text": f"{message} (matched: {excerpt})" if excerpt else message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _uri(str(getattr(finding, "file", "<unknown>")))},
                        "region": {"startLine": max(1, line)},
                    }
                }
            ],
            "properties": {
                "severity": severity,
                "action": action,
                "category": category,
                "maskedMatch": excerpt,
            },
        }
        if fingerprint:
            result["partialFingerprints"] = {"agentguard/v1": fingerprint}
        results.append(result)

    counts = summarize_findings(findings)
    run_properties: Dict[str, Any] = {
        "root": root_label,
        "summary": counts,
        "toolVersion": __version__,
    }
    if extra_properties:
        run_properties.update(extra_properties)

    document = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentGuard",
                        "informationUri": SITE_URL,
                        "version": __version__,
                        "semanticVersion": __version__,
                        "rules": [rule_meta[rule_id] for rule_id in rule_order],
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
                "properties": run_properties,
            }
        ],
    }
    return json.dumps(document, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# renderers: markdown
def _md_escape(value: Any) -> str:
    text = " ".join(str(value).split())
    return text.replace("|", "\\|")


def _md_code(value: Any) -> str:
    text = str(value).replace("`", "'")
    return f"`{text}`"


def _render_markdown(
    findings: Sequence[Any],
    *,
    heading: str,
    subtitle: str,
    metrics: Sequence[Tuple[str, str]],
    grade: str,
    score: int,
    decision: str,
    suppressed: int = 0,
    next_steps: Sequence[str] = (),
) -> str:
    counts = summarize_findings(findings)
    lines: List[str] = [
        f"# 🛡️ AgentGuard security audit — {heading}",
        "",
        f"**Grade {grade}** ({score}/100) · **{decision.upper()}** · AgentGuard {__version__} · "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d')}",
        "",
        subtitle,
        "",
        "| Metric | Value |",
        "| --- | --- |",
    ]
    for label, value in metrics:
        lines.append(f"| {label} | {value} |")
    if suppressed:
        lines.append(f"| Baseline suppressed | {suppressed} existing finding(s) ignored |")
    lines.extend(
        [
            "",
            "## Severity distribution",
            "",
            "| Severity | Block | Warn |",
            "| --- | ---: | ---: |",
        ]
    )
    for severity in ("critical", "high", "medium", "low"):
        block = sum(1 for f in findings if getattr(f, "severity", "") == severity and getattr(f, "action", "") == "block")
        warn = sum(1 for f in findings if getattr(f, "severity", "") == severity and getattr(f, "action", "") == "warn")
        lines.append(f"| {severity} | {block} | {warn} |")
    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No rule matched. Nothing to fix in this scan.")
    else:
        lines.extend(
            [
                "| Action | Severity | Rule | Location | What matched (masked) | Message |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for finding in findings:
            action = getattr(finding, "action", "")
            severity = getattr(finding, "severity", "")
            rule_id = getattr(finding, "rule_id", "")
            location = f"{getattr(finding, 'file', '')}:{getattr(finding, 'line', '')}"
            excerpt = _md_escape(getattr(finding, "excerpt", ""))
            message = _md_escape(getattr(finding, "message", ""))
            lines.append(
                f"| {action.upper()} | {severity} | {_md_code(rule_id)} | {_md_code(location)} | "
                f"`{excerpt}` | {message} |"
            )
    if next_steps:
        lines.extend(["", "## Next steps", ""])
        for step in next_steps:
            lines.append(f"- {step}")
    lines.extend(
        [
            "",
            "---",
            f"<sub>Generated locally by [AgentGuard]({SITE_URL}) {__version__} — MIT, zero dependencies, "
            "nothing uploaded; secrets are shown masked. Need a hosted audit trail, Slack/Telegram alerts "
            f"and central policy push? [Pro $19/dev/mo · Team $79/team/mo early access]({PRICING_URL}).</sub>",
            "",
        ]
    )
    return "\n".join(lines)


def render_repo_markdown(result: RepoScanResult) -> str:
    skipped = ", ".join(f"{reason} {count}" for reason, count in sorted(result.skipped.items())) or "none"
    counts = result.counts
    metrics = [
        ("Scope", _md_code(result.root)),
        ("Files scanned", f"{result.files_scanned} ({result.lines_scanned:,} lines)"),
        ("Skipped", f"{result.files_skipped} ({skipped})"),
        ("Findings", f"{counts['total']} — {counts['block']} block · {counts['warn']} warn"),
    ]
    next_steps = [
        "Accept existing debt once: `agentguard scan . --write-baseline .agentguard-baseline.json`, commit the file, then gate CI with `agentguard scan . --baseline .agentguard-baseline.json`.",
        f"Upload to GitHub Code Scanning: `agentguard scan . --format sarif > agentguard.sarif` (or use `uses: {ACTION_REF}` in a workflow).",
        "Inspect a rule: `agentguard rules show <rule-id>`; tune or allowlist it in `.agentguard.json`.",
    ]
    return _render_markdown(
        result.findings,
        heading=_md_code(result.root),
        subtitle=f"Whole-repository audit of `{result.root}` (`.gitignore`, binary and oversized files skipped).",
        metrics=metrics,
        grade=result.grade,
        score=result.score,
        decision=result.decision,
        suppressed=result.suppressed,
        next_steps=next_steps,
    )


def render_diff_markdown(result: Any) -> str:
    findings = list(result.findings)
    counts = summarize_findings(findings)
    score, grade = compute_grade(findings)
    decision = decide(findings)
    metrics = [
        ("Scope", "unified diff — added lines only"),
        ("Files touched", str(len(result.files))),
        ("Added lines scanned", str(result.added_lines)),
        ("Findings", f"{counts['total']} — {counts['block']} block · {counts['warn']} warn"),
    ]
    next_steps = [
        "Fix the flagged lines, or run `git diff | agentguard scan-diff --stdin --format sarif` and upload the SARIF to GitHub Code Scanning.",
        f"Gate every pull request: add the composite action `uses: {ACTION_REF}` (see `examples/agentguard-action.yml`).",
        "For legacy debt across the whole repo: `agentguard scan . --write-baseline .agentguard-baseline.json`.",
    ]
    return _render_markdown(
        findings,
        heading="pull request diff",
        subtitle="`agentguard scan-diff` parsed the diff, kept only added (`+`) lines and ran the same rule engine as the hook.",
        metrics=metrics,
        grade=grade,
        score=score,
        decision=decision,
        suppressed=0,
        next_steps=next_steps,
    )
