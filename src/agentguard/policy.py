"""Policy: the user-editable layer over the shipped rules.

A policy file can retune budgets, prices, rule actions, disable rules, add extra
detectors, and allowlist false positives. Everything is optional; a missing file means
"use the defaults".
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .rules import RuleSet, load_rules_data


PROJECT_POLICY_NAME = ".agentguard.json"


def default_home() -> Path:
    override = os.environ.get("AGENTGUARD_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".agentguard"


def project_policy_path(directory: Optional[Path] = None) -> Path:
    """The per-repository policy ``agentguard init --policy`` writes: ``./.agentguard.json``."""
    return (Path(directory) if directory else Path.cwd()) / PROJECT_POLICY_NAME


@dataclass
class Policy:
    data: Dict[str, Any] = field(default_factory=dict)
    path: Optional[Path] = None
    home: Path = field(default_factory=default_home)

    # -- loading ------------------------------------------------------
    @classmethod
    def load(cls, path: Optional[Path] = None, home: Optional[Path] = None) -> "Policy":
        resolved_home = Path(home) if home else default_home()
        if path:
            target = Path(path)
        else:
            # A committed project policy in the working directory takes precedence over
            # the per-user ~/.agentguard/policy.json so a repository can carry its own rules.
            project = project_policy_path()
            target = project if project.exists() else resolved_home / "policy.json"
        if not target.exists():
            return cls(data=default_policy(), path=None, home=resolved_home)
        with target.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        merged = default_policy()
        merged.update(data)
        return cls(data=merged, path=target, home=resolved_home)

    # -- accessors ----------------------------------------------------
    def ruleset(self, base: Optional[RuleSet] = None) -> RuleSet:
        source = base or RuleSet.from_data(load_rules_data())
        return source.with_overrides(
            overrides=self.data.get("overrides") or {},
            disabled=self.data.get("disabled") or [],
            allowlist=self.data.get("allowlist") or [],
            extra_rules=self.data.get("extra_detectors") or [],
            entropy_overrides=self.data.get("entropy") or {},
        )

    def budgets(self) -> Dict[str, Any]:
        return dict(self.data.get("budgets") or {})

    def pricing(self) -> Dict[str, Any]:
        return dict(self.data.get("pricing") or {})

    def hook_warn_permission(self) -> str:
        hook = self.data.get("hook") or {}
        return str(hook.get("warn_permission", "ask"))

    def strict_warn(self) -> bool:
        return bool(self.data.get("strict_warn", False))

    def ledger_path(self) -> Path:
        return self.home / "audit.jsonl"

    def session_path(self) -> Path:
        return self.home / "session.json"

    def policy_path(self) -> Path:
        return self.home / "policy.json"

    # -- writing ------------------------------------------------------
    def save(self, path: Optional[Path] = None) -> Path:
        target = Path(path) if path else (self.path or self.policy_path())
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {key: value for key, value in self.data.items() if key != "version"}
        payload["version"] = self.data.get("version", 1)
        with target.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        try:
            target.chmod(0o600)
        except OSError:  # pragma: no cover - non-POSIX filesystems
            pass
        return target


def default_policy() -> Dict[str, Any]:
    return {
        "version": 1,
        "_comment": "AgentGuard policy. Every key is optional; delete a key to fall back to the shipped default.",
        "strict_warn": False,
        "budgets": {
            "session_usd": 2.0,
            "daily_usd": 10.0,
            "warn_at": 0.75,
        },
        "pricing": {"models": {}},
        "hook": {"warn_permission": "ask"},
        "entropy": {"enabled": True, "threshold": 3.8},
        "overrides": {
            "pii.email": {"action": "warn"},
        },
        "disabled": [],
        "allowlist": [],
        "extra_detectors": [],
    }


def template_policy() -> Dict[str, Any]:
    """A slightly more explicit starter written by ``agentguard init``."""
    data = default_policy()
    data["overrides"] = {
        "pii.email": {"action": "warn", "severity": "low"},
        "cmd.git_force_push": {"action": "warn"},
        "sql.union_select": {"action": "allow"},
    }
    data["allowlist"] = [r"@example\.(com|org)", r"sk-test-your-key"]
    data["hook"] = {"warn_permission": "ask"}
    data["_examples"] = {
        "overrides": "rule id -> {action|severity|mask}. Valid actions: allow, warn, block.",
        "disabled": ["list of rule ids to switch off"],
        "allowlist": ["regex matched against the detected value to ignore it"],
        "extra_detectors": ["rules in the same shape as rules.json detectors"],
    }
    return data


def list_rule_ids(ruleset: RuleSet) -> List[str]:
    return ruleset.ids()
