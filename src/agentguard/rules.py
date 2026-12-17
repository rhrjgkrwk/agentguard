"""Rule loading, compilation and matching.

Every rule lives in ``agentguard/data/rules.json`` so that the Python engine and the
browser rule tester (docs/assets/engine.js) evaluate the exact same patterns.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .validators import VALIDATORS

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
ACTION_ORDER = {"allow": 0, "warn": 1, "block": 2}
CONTEXTS = ("text", "command", "sql", "any")

DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_RULES_PATH = DATA_DIR / "rules.json"


class RuleError(ValueError):
    """Raised when a rule definition cannot be compiled."""


def _flags_to_int(flags: str) -> int:
    value = 0
    for flag in (flags or ""):
        if flag == "i":
            value |= re.IGNORECASE
        elif flag == "m":
            value |= re.MULTILINE
        elif flag == "s":
            value |= re.DOTALL
        elif flag in (" ", "g", "u"):
            continue
        else:  # pragma: no cover - guards a typo in rules.json
            raise RuleError(f"unsupported regex flag: {flag!r}")
    return value


def load_rules_data(path: Optional[Path] = None) -> Dict[str, Any]:
    """Load the raw rule document from ``path`` (default: packaged rules.json)."""
    target = Path(path) if path else DEFAULT_RULES_PATH
    with target.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if "detectors" not in data or not isinstance(data["detectors"], list):
        raise RuleError(f"{target} has no detectors list")
    return data


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    context: str
    severity: str
    action: str
    pattern: str
    message: str
    flags: str = ""
    validator: str = "none"
    scope: str = "match"
    require_absent: tuple = ()
    require_present: tuple = ()
    compliance: tuple = ()
    mask: str = "partial"
    regex: Optional[re.Pattern] = field(default=None, compare=False, repr=False)

    # -- construction -------------------------------------------------
    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "Rule":
        missing = [
            key
            for key in ("id", "name", "category", "context", "severity", "action", "regex", "message")
            if key not in raw
        ]
        if missing:
            raise RuleError(f"rule {raw.get('id', '<unnamed>')} is missing {', '.join(missing)}")
        if raw["severity"] not in SEVERITY_ORDER:
            raise RuleError(f"rule {raw['id']} has unknown severity {raw['severity']!r}")
        if raw["action"] not in ACTION_ORDER:
            raise RuleError(f"rule {raw['id']} has unknown action {raw['action']!r}")
        if raw["context"] not in CONTEXTS:
            raise RuleError(f"rule {raw['id']} has unknown context {raw['context']!r}")
        if raw.get("validator", "none") not in VALIDATORS:
            raise RuleError(f"rule {raw['id']} has unknown validator {raw['validator']!r}")
        try:
            compiled = re.compile(raw["regex"], _flags_to_int(raw.get("flags", "")))
        except re.error as exc:
            raise RuleError(f"rule {raw['id']} has an invalid regex: {exc}") from exc
        return cls(
            id=raw["id"],
            name=raw["name"],
            category=raw["category"],
            context=raw["context"],
            severity=raw["severity"],
            action=raw["action"],
            pattern=raw["regex"],
            message=raw["message"],
            flags=raw.get("flags", ""),
            validator=raw.get("validator", "none"),
            scope=raw.get("scope", "match"),
            require_absent=tuple(raw.get("require_absent", ())),
            require_present=tuple(raw.get("require_present", ())),
            compliance=tuple(raw.get("compliance", ())),
            mask=raw.get("mask", "partial"),
            regex=compiled,
        )

    # -- matching -----------------------------------------------------
    def applies_to(self, context: str) -> bool:
        return self.context == "any" or self.context == context

    def validate(self, value: str) -> bool:
        return VALIDATORS[self.validator](value)

    def find_in(self, text: str, offset: int = 0, statement: str = "") -> List["RuleMatch"]:
        """Return non-overlapping matches of this rule inside ``text``."""
        matches: List[RuleMatch] = []
        assert self.regex is not None
        for match in self.regex.finditer(text):
            value = match.group(0)
            if not value:
                continue
            if not self.validate(value):
                continue
            if statement:
                haystack = statement.upper()
                if any(word.upper() in haystack for word in self.require_absent):
                    continue
                if self.require_present and not all(word.upper() in haystack for word in self.require_present):
                    continue
            start = offset + match.start()
            matches.append(
                RuleMatch(
                    rule=self,
                    start=start,
                    end=offset + match.end(),
                    value=value,
                )
            )
        return matches


@dataclass(frozen=True)
class RuleMatch:
    rule: Rule
    start: int
    end: int
    value: str


@dataclass(frozen=True)
class EntropySpec:
    enabled: bool
    id: str
    name: str
    category: str
    context: str
    severity: str
    action: str
    min_length: int
    threshold: float
    min_unique_chars: int
    require_digit: bool
    message: str

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "EntropySpec":
        return cls(
            enabled=bool(raw.get("enabled", True)),
            id=raw.get("id", "secret.high_entropy"),
            name=raw.get("name", "High-entropy token"),
            category=raw.get("category", "secret"),
            context=raw.get("context", "text"),
            severity=raw.get("severity", "medium"),
            action=raw.get("action", "warn"),
            min_length=int(raw.get("min_length", 24)),
            threshold=float(raw.get("threshold", 3.8)),
            min_unique_chars=int(raw.get("min_unique_chars", 12)),
            require_digit=bool(raw.get("require_digit", True)),
            message=raw.get("message", "High-entropy string that looks like a credential"),
        )


class RuleSet:
    """Compiled rule collection plus the non-regex detectors' settings."""

    def __init__(
        self,
        rules: Sequence[Rule],
        meta: Optional[Dict[str, Any]] = None,
        entropy: Optional[EntropySpec] = None,
        allowlist: Sequence[re.Pattern] = (),
    ) -> None:
        self.rules: List[Rule] = list(rules)
        self.meta: Dict[str, Any] = meta or {}
        self.entropy: Optional[EntropySpec] = entropy
        self.allowlist: List[re.Pattern] = list(allowlist)

    # -- loading ------------------------------------------------------
    @classmethod
    def load(cls, path: Optional[Path] = None) -> "RuleSet":
        return cls.from_data(load_rules_data(path))

    @classmethod
    def from_data(cls, data: Dict[str, Any]) -> "RuleSet":
        rules = [Rule.from_dict(raw) for raw in data["detectors"]]
        entropy = EntropySpec.from_dict(data["entropy"]) if data.get("entropy", {}).get("enabled", True) else None
        meta = {
            "version": data.get("version", "0.0.0"),
            "updated": data.get("updated", ""),
            "counts": _count_by(rules),
        }
        return cls(rules, meta=meta, entropy=entropy)

    # -- helpers ------------------------------------------------------
    def for_context(self, context: str) -> List[Rule]:
        return [rule for rule in self.rules if rule.applies_to(context)]

    def by_id(self, rule_id: str) -> Optional[Rule]:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None

    def ids(self) -> List[str]:
        return [rule.id for rule in self.rules]

    def with_overrides(
        self,
        overrides: Optional[Dict[str, Dict[str, str]]] = None,
        disabled: Iterable[str] = (),
        allowlist: Iterable[str] = (),
        extra_rules: Iterable[Dict[str, Any]] = (),
        entropy_overrides: Optional[Dict[str, Any]] = None,
    ) -> "RuleSet":
        """Return a new RuleSet with policy adjustments applied."""
        disabled_set = set(disabled)
        overrides = overrides or {}
        rules: List[Rule] = []
        for rule in self.rules:
            if rule.id in disabled_set:
                continue
            change = overrides.get(rule.id) or {}
            if change:
                rule = _replace_rule(rule, change)
            rules.append(rule)
        for raw in extra_rules:
            extra = Rule.from_dict(raw)
            if extra.id not in disabled_set:
                rules.append(extra)
        entropy = self.entropy
        if entropy and entropy_overrides:
            entropy = _replace_entropy(entropy, entropy_overrides)
        compiled_allow = list(self.allowlist)
        for pattern in allowlist:
            compiled_allow.append(re.compile(pattern, re.IGNORECASE))
        return RuleSet(rules, meta=dict(self.meta, counts=_count_by(rules)), entropy=entropy, allowlist=compiled_allow)

    def is_allowlisted(self, value: str) -> bool:
        return any(pattern.search(value) for pattern in self.allowlist)


def _replace_rule(rule: Rule, change: Dict[str, str]) -> Rule:
    payload = {
        "id": rule.id,
        "name": rule.name,
        "category": rule.category,
        "context": rule.context,
        "severity": change.get("severity", rule.severity),
        "action": change.get("action", rule.action),
        "regex": balance_rule_regex(rule),
        "message": change.get("message", rule.message),
        "flags": rule.flags,
        "validator": rule.validator,
        "scope": rule.scope,
        "require_absent": list(rule.require_absent),
        "require_present": list(rule.require_present),
        "compliance": list(rule.compliance),
        "mask": change.get("mask", rule.mask),
    }
    return Rule.from_dict(payload)


def balance_rule_regex(rule: Rule) -> str:
    """Return the rule's source pattern (kept as a function for readability of overrides)."""
    return rule.pattern


def _replace_entropy(spec: EntropySpec, change: Dict[str, Any]) -> EntropySpec:
    data = {
        "enabled": change.get("enabled", spec.enabled),
        "id": spec.id,
        "name": spec.name,
        "category": spec.category,
        "context": spec.context,
        "severity": change.get("severity", spec.severity),
        "action": change.get("action", spec.action),
        "min_length": change.get("min_length", spec.min_length),
        "threshold": change.get("threshold", spec.threshold),
        "min_unique_chars": change.get("min_unique_chars", spec.min_unique_chars),
        "require_digit": change.get("require_digit", spec.require_digit),
        "message": spec.message,
    }
    return EntropySpec.from_dict(data)


def _count_by(rules: Sequence[Rule]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for rule in rules:
        counts[rule.category] = counts.get(rule.category, 0) + 1
    return counts
