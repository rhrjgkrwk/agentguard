"""Policy presets and validation (``agentguard policy``).

A preset is a complete, ready-to-commit ``.agentguard.json`` policy built on top of the
shipped 57-rule engine. Every rule id referenced by a preset is a real id from
``rules.json`` (plus the ``fintech-kr`` preset's extra Korean bank-account detector), and
``agentguard policy validate`` checks the same invariants on any policy file:

* valid JSON object with only known top-level keys,
* every ``overrides`` / ``disabled`` id exists in the rule engine (or in the policy's own
  ``extra_detectors``),
* every ``action`` is ``allow`` / ``warn`` / ``block`` and every ``severity`` is
  ``low`` / ``medium`` / ``high`` / ``critical``,
* SpendGuard budgets are numeric: ``session_usd`` / ``daily_usd`` >= 0 and
  ``0 < warn_at <= 1``,
* ``extra_detectors`` carry a compilable regex and a known category / context / validator,
* ``allowlist`` entries compile as regexes.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .rules import ACTION_ORDER, CONTEXTS, SEVERITY_ORDER, load_rules_data
from .validators import VALIDATORS

# Every shipped rule whose default action is `warn`. `strict` promotes all of them to
# block and `ci-only` silences all of them so a PR gate only fails on block-level risk.
WARN_RULE_IDS: Tuple[str, ...] = (
    "secret.generic_assignment",
    "secret.env_plaintext",
    "secret.jwt",
    "pii.kr_business_no",
    "pii.us_ssn",
    "pii.kr_phone",
    "pii.email",
    "pii.iban",
    "cmd.rm_rf_broad",
    "cmd.git_force_push",
    "cmd.git_hard_reset",
    "cmd.git_clean",
    "cmd.infra_destroy",
    "cmd.db_client_destructive",
    "sql.alter_drop_column",
    "sql.grant_all",
    "sql.user_and_password",
    "sql.union_select",
)

PII_RULE_IDS: Tuple[str, ...] = (
    "pii.kr_rrn",
    "pii.credit_card",
    "pii.kr_business_no",
    "pii.us_ssn",
    "pii.kr_phone",
    "pii.email",
    "pii.iban",
)

# Korean bank account patterns (hyphenated): 110-123-456789 (3-3-6), 123456-01-234567
# (6-2-6), 3333-01-2345678 (4-2-7), 123-123456-12345 (3-6-5), 1234-123-456789 (4-3-6).
# Deliberately excludes 3-2-5 business registration numbers, 010-1234-5678 phones and
# YYYY-MM-DD dates by requiring a 6-8 digit final group (or the 3-6-x bank shape).
KR_BANK_ACCOUNT_REGEX = (
    r"(?<![\d-])(?:\d{2,6}-\d{2,6}-\d{6,8}|\d{3}-\d{6}-\d{2,5}|"
    r"\d{4}-\d{2}-\d{7})(?![\d-])"
)

ALLOWED_POLICY_KEYS = {
    "version",
    "_comment",
    "_examples",
    "strict_warn",
    "budgets",
    "pricing",
    "hook",
    "entropy",
    "overrides",
    "disabled",
    "allowlist",
    "extra_detectors",
}
ALLOWED_OVERRIDE_KEYS = {"action", "severity", "mask", "message"}
ALLOWED_BUDGET_KEYS = {"session_usd", "daily_usd", "warn_at"}
ALLOWED_HOOK_KEYS = {"warn_permission"}
ALLOWED_ENTROPY_KEYS = {
    "enabled",
    "id",
    "name",
    "category",
    "context",
    "severity",
    "action",
    "min_length",
    "threshold",
    "min_unique_chars",
    "require_digit",
    "message",
}
ALLOWED_MASKS = ("partial", "full", "none")
ALLOWED_HOOK_PERMISSIONS = ("ask", "allow", "deny")


def _base_policy(comment: str) -> Dict[str, Any]:
    return {
        "version": 1,
        "_comment": comment,
        "strict_warn": False,
        "budgets": {"session_usd": 2.0, "daily_usd": 10.0, "warn_at": 0.75},
        "hook": {"warn_permission": "ask"},
        "entropy": {"enabled": True, "threshold": 3.8},
        "overrides": {},
        "disabled": [],
        "allowlist": [],
        "extra_detectors": [],
        "pricing": {"models": {}},
    }


def _balanced() -> Dict[str, Any]:
    policy = _base_policy(
        "AgentGuard preset: balanced — secrets and destructive shell/SQL stay blocked; PII is reported as a warning."
    )
    policy["overrides"] = {rule_id: {"action": "warn"} for rule_id in PII_RULE_IDS}
    return policy


def _strict() -> Dict[str, Any]:
    policy = _base_policy(
        "AgentGuard preset: strict — every warning-level rule is promoted to block, warn prompts are denied "
        "and budgets are conservative."
    )
    policy["strict_warn"] = True
    policy["budgets"] = {"session_usd": 1.0, "daily_usd": 5.0, "warn_at": 0.5}
    policy["hook"] = {"warn_permission": "deny"}
    policy["entropy"] = {"enabled": True, "threshold": 3.5, "severity": "high", "action": "block"}
    policy["overrides"] = {rule_id: {"action": "block"} for rule_id in WARN_RULE_IDS}
    return policy


def _ci_only() -> Dict[str, Any]:
    policy = _base_policy(
        "AgentGuard preset: ci-only — PR/CI gate. Blocks every block-level secret, fatal SQL, destructive "
        "command and Korean RRN/card; silences warning-level noise (and the entropy heuristic)."
    )
    policy["entropy"] = {"enabled": False}
    policy["disabled"] = list(WARN_RULE_IDS)
    return policy


def _fintech_kr() -> Dict[str, Any]:
    policy = _base_policy(
        "AgentGuard preset: fintech-kr — Korean financial regulation profile. Every secret and SQL rule "
        "blocks; Korean RRN, card, business number, phone and bank account numbers block."
    )
    policy["strict_warn"] = True
    policy["budgets"] = {"session_usd": 1.5, "daily_usd": 8.0, "warn_at": 0.6}
    policy["hook"] = {"warn_permission": "deny"}
    policy["entropy"] = {"enabled": True, "threshold": 3.5, "severity": "high", "action": "block"}
    overrides: Dict[str, Dict[str, Any]] = {
        # secrets: promote the warn-level three so every secret rule blocks
        "secret.generic_assignment": {"action": "block", "severity": "high"},
        "secret.env_plaintext": {"action": "block", "severity": "high"},
        "secret.jwt": {"action": "block", "severity": "medium"},
        # Korean + payment PII: block
        "pii.kr_rrn": {"action": "block", "severity": "critical"},
        "pii.credit_card": {"action": "block", "severity": "critical"},
        "pii.kr_business_no": {"action": "block", "severity": "high"},
        "pii.kr_phone": {"action": "block", "severity": "medium"},
        "pii.us_ssn": {"action": "block", "severity": "high"},
        "pii.iban": {"action": "block", "severity": "medium"},
        "pii.email": {"action": "warn", "severity": "low"},
        # SQL: every SQL rule blocks
        "sql.alter_drop_column": {"action": "block", "severity": "high"},
        "sql.grant_all": {"action": "block", "severity": "medium"},
        "sql.user_and_password": {"action": "block", "severity": "medium"},
        "sql.union_select": {"action": "block", "severity": "low"},
        # command warnings also block in a regulated production org
        "cmd.rm_rf_broad": {"action": "block", "severity": "high"},
        "cmd.git_force_push": {"action": "block", "severity": "medium"},
        "cmd.git_hard_reset": {"action": "block", "severity": "medium"},
        "cmd.git_clean": {"action": "block", "severity": "medium"},
        "cmd.infra_destroy": {"action": "block", "severity": "high"},
        "cmd.db_client_destructive": {"action": "block", "severity": "high"},
    }
    policy["overrides"] = overrides
    policy["extra_detectors"] = [
        {
            "id": "pii.kr_bank_account",
            "name": "Korean bank account number",
            "category": "pii",
            "context": "text",
            "severity": "high",
            "action": "block",
            "regex": KR_BANK_ACCOUNT_REGEX,
            "flags": "",
            "validator": "none",
            "mask": "partial",
            "compliance": ["KR-PIPA", "KR-EFT"],
            "message": "Korean bank account number (계좌번호) — mask or remove it before it reaches a model, log or commit",
        }
    ]
    return policy


PRESETS: Dict[str, Dict[str, Any]] = {
    "balanced": {
        "title": "Balanced (recommended)",
        "description": "Secrets and destructive shell/SQL stay blocked; PII is reported as a warning.",
        "policy": _balanced(),
    },
    "strict": {
        "title": "Strict (production / enterprise)",
        "description": "Warn-level rules promoted to block, warn prompts denied, conservative $1 / $5 budgets.",
        "policy": _strict(),
    },
    "ci-only": {
        "title": "CI-only (PR gate)",
        "description": "Block-level secrets, fatal SQL and destructive commands only; warning noise and entropy off.",
        "policy": _ci_only(),
    },
    "fintech-kr": {
        "title": "Fintech KR (금융·한국 규제)",
        "description": "Every secret/SQL rule blocks; Korean RRN, card, business number, phone and bank account numbers block.",
        "policy": _fintech_kr(),
    },
}


def preset_names() -> List[str]:
    return list(PRESETS.keys())


def list_presets() -> List[Dict[str, str]]:
    return [
        {"name": name, "title": entry["title"], "description": entry["description"]}
        for name, entry in PRESETS.items()
    ]


def get_preset(name: str) -> Dict[str, Any]:
    """Return a deep copy of the ``{"name","title","description","policy"}`` entry."""
    key = (name or "").strip().lower()
    if key not in PRESETS:
        available = ", ".join(PRESETS)
        raise ValueError(f"unknown preset: {name!r} (available: {available})")
    return copy.deepcopy({"name": key, **PRESETS[key]})


def preset_policy(name: str) -> Dict[str, Any]:
    return get_preset(name)["policy"]


def preset_json(name: str) -> str:
    return json.dumps(preset_policy(name), indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# validation
def builtin_rule_ids(rules_data: Optional[Dict[str, Any]] = None) -> List[str]:
    data = rules_data or load_rules_data()
    return [str(raw["id"]) for raw in data.get("detectors", []) if isinstance(raw, dict) and raw.get("id")]


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_policy_data(data: Any, rules_data: Optional[Dict[str, Any]] = None) -> List[str]:
    """Validate a parsed policy document; returns a list of human-readable errors."""
    errors: List[str] = []
    if not isinstance(data, dict):
        return ["policy root must be a JSON object"]
    builtin = set(builtin_rule_ids(rules_data))

    for key in data:
        if key not in ALLOWED_POLICY_KEYS:
            errors.append(f"unknown top-level key: {key!r}")

    if "version" in data and not isinstance(data["version"], int):
        errors.append("version must be an integer")
    if "strict_warn" in data and not isinstance(data["strict_warn"], bool):
        errors.append("strict_warn must be true or false")

    # extra_detectors first: overrides/disabled may point at them
    extra_ids: set = set()
    extra = data.get("extra_detectors")
    if extra is not None:
        if not isinstance(extra, list):
            errors.append("extra_detectors must be a list")
        else:
            for index, raw in enumerate(extra):
                label = f"extra_detectors[{index}]"
                if not isinstance(raw, dict):
                    errors.append(f"{label} must be an object")
                    continue
                rule_id = raw.get("id")
                if not isinstance(rule_id, str) or not rule_id.strip():
                    errors.append(f"{label} is missing a string id")
                else:
                    label = f"extra_detectors[{index}] ({rule_id})"
                    if rule_id in builtin:
                        errors.append(f"{label}: id collides with a built-in rule")
                    if rule_id in extra_ids:
                        errors.append(f"{label}: duplicate id")
                    extra_ids.add(rule_id)
                for field in ("name", "category", "context", "severity", "action", "regex", "message"):
                    if field not in raw:
                        errors.append(f"{label} is missing {field!r}")
                if raw.get("category") not in ("secret", "pii", "command", "sql"):
                    errors.append(f"{label}: category must be secret, pii, command or sql")
                if raw.get("context") not in CONTEXTS:
                    errors.append(f"{label}: context must be text, command, sql or any")
                if raw.get("severity") not in SEVERITY_ORDER:
                    errors.append(f"{label}: severity must be low, medium, high or critical")
                if raw.get("action") not in ACTION_ORDER:
                    errors.append(f"{label}: action must be allow, warn or block")
                validator = raw.get("validator", "none")
                if validator not in VALIDATORS:
                    errors.append(f"{label}: unknown validator {validator!r}")
                if "mask" in raw and raw["mask"] not in ALLOWED_MASKS:
                    errors.append(f"{label}: mask must be partial, full or none")
                pattern = raw.get("regex")
                if isinstance(pattern, str):
                    try:
                        re.compile(pattern)
                    except re.error as exc:
                        errors.append(f"{label}: invalid regex ({exc})")
                elif "regex" in raw:
                    errors.append(f"{label}: regex must be a string")

    known_ids = builtin | extra_ids

    overrides = data.get("overrides")
    if overrides is not None:
        if not isinstance(overrides, dict):
            errors.append("overrides must be an object of rule id -> change")
        else:
            for rule_id, change in overrides.items():
                label = f"overrides.{rule_id}"
                if rule_id not in known_ids:
                    errors.append(f"{label}: unknown rule id")
                if not isinstance(change, dict):
                    errors.append(f"{label} must be an object")
                    continue
                for key in change:
                    if key not in ALLOWED_OVERRIDE_KEYS:
                        errors.append(f"{label}: unknown key {key!r} (allowed: action, severity, mask, message)")
                if "action" in change and change["action"] not in ACTION_ORDER:
                    errors.append(f"{label}.action must be allow, warn or block")
                if "severity" in change and change["severity"] not in SEVERITY_ORDER:
                    errors.append(f"{label}.severity must be low, medium, high or critical")
                if "mask" in change and change["mask"] not in ALLOWED_MASKS:
                    errors.append(f"{label}.mask must be partial, full or none")
                if "message" in change and not isinstance(change["message"], str):
                    errors.append(f"{label}.message must be a string")

    disabled = data.get("disabled")
    if disabled is not None:
        if not isinstance(disabled, list) or any(not isinstance(item, str) for item in disabled):
            errors.append("disabled must be a list of rule id strings")
        else:
            for rule_id in disabled:
                if rule_id not in known_ids:
                    errors.append(f"disabled: unknown rule id {rule_id!r}")

    allowlist = data.get("allowlist")
    if allowlist is not None:
        if not isinstance(allowlist, list) or any(not isinstance(item, str) for item in allowlist):
            errors.append("allowlist must be a list of regex strings")
        else:
            for pattern in allowlist:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    errors.append(f"allowlist: invalid regex {pattern!r} ({exc})")

    budgets = data.get("budgets")
    if budgets is not None:
        if not isinstance(budgets, dict):
            errors.append("budgets must be an object")
        else:
            for key in budgets:
                if key not in ALLOWED_BUDGET_KEYS:
                    errors.append(f"budgets: unknown key {key!r} (allowed: session_usd, daily_usd, warn_at)")
            for key in ("session_usd", "daily_usd"):
                if key in budgets:
                    value = budgets[key]
                    if not _is_number(value):
                        errors.append(f"budgets.{key} must be a number")
                    elif value < 0:
                        errors.append(f"budgets.{key} must be >= 0")
            if "warn_at" in budgets:
                value = budgets["warn_at"]
                if not _is_number(value):
                    errors.append("budgets.warn_at must be a number")
                elif not 0 < float(value) <= 1:
                    errors.append("budgets.warn_at must be > 0 and <= 1")

    hook = data.get("hook")
    if hook is not None:
        if not isinstance(hook, dict):
            errors.append("hook must be an object")
        else:
            for key in hook:
                if key not in ALLOWED_HOOK_KEYS:
                    errors.append(f"hook: unknown key {key!r}")
            if "warn_permission" in hook and hook["warn_permission"] not in ALLOWED_HOOK_PERMISSIONS:
                errors.append("hook.warn_permission must be ask, allow or deny")

    entropy = data.get("entropy")
    if entropy is not None:
        if not isinstance(entropy, dict):
            errors.append("entropy must be an object")
        else:
            for key in entropy:
                if key not in ALLOWED_ENTROPY_KEYS:
                    errors.append(f"entropy: unknown key {key!r}")
            if "enabled" in entropy and not isinstance(entropy["enabled"], bool):
                errors.append("entropy.enabled must be true or false")
            if "threshold" in entropy:
                value = entropy["threshold"]
                if not _is_number(value):
                    errors.append("entropy.threshold must be a number")
                elif not 0 < float(value) <= 8:
                    errors.append("entropy.threshold must be > 0 and <= 8")
            if "action" in entropy and entropy["action"] not in ACTION_ORDER:
                errors.append("entropy.action must be allow, warn or block")
            if "severity" in entropy and entropy["severity"] not in SEVERITY_ORDER:
                errors.append("entropy.severity must be low, medium, high or critical")
            for key in ("min_length", "min_unique_chars"):
                if key in entropy and (not isinstance(entropy[key], int) or isinstance(entropy[key], bool) or entropy[key] < 1):
                    errors.append(f"entropy.{key} must be a positive integer")
            if "require_digit" in entropy and not isinstance(entropy["require_digit"], bool):
                errors.append("entropy.require_digit must be true or false")

    pricing = data.get("pricing")
    if pricing is not None:
        if not isinstance(pricing, dict):
            errors.append("pricing must be an object")
        else:
            models = pricing.get("models", {})
            if not isinstance(models, dict):
                errors.append("pricing.models must be an object")
            else:
                for model, rates in models.items():
                    if not isinstance(rates, dict):
                        errors.append(f"pricing.models.{model} must be an object of numeric rates")
                        continue
                    for rate_key, rate_value in rates.items():
                        if not _is_number(rate_value) or rate_value < 0:
                            errors.append(f"pricing.models.{model}.{rate_key} must be a non-negative number")
    return errors


def validate_policy_file(path: Path, rules_data: Optional[Dict[str, Any]] = None) -> Tuple[List[str], Optional[Dict[str, Any]]]:
    """Read and validate a policy file. Returns ``(errors, parsed_data)``."""
    path = Path(path)
    if not path.exists():
        return [f"policy file not found: {path}"], None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"cannot read {path}: {exc}"], None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {path}: {exc}"], None
    return validate_policy_data(data, rules_data), data if isinstance(data, dict) else None


def find_default_policy(base: Optional[Path] = None, home: Optional[Path] = None) -> Optional[Path]:
    """The policy ``agentguard policy validate`` checks when no path is given."""
    directory = Path(base) if base else Path.cwd()
    project = directory / ".agentguard.json"
    if project.exists():
        return project
    from .policy import default_home

    user_policy = (Path(home) if home else default_home()) / "policy.json"
    return user_policy if user_policy.exists() else None
