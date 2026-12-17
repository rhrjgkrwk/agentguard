import json
import re
from pathlib import Path

import pytest

from agentguard.rules import (
    ACTION_ORDER,
    CONTEXTS,
    SEVERITY_ORDER,
    Rule,
    RuleSet,
    load_rules_data,
)
from agentguard.validators import VALIDATORS

RULES_PATH = Path(__file__).resolve().parents[1] / "src" / "agentguard" / "data" / "rules.json"


def test_rules_file_is_valid_json_with_detectors():
    data = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    assert data["version"]
    assert len(data["detectors"]) >= 50
    for key in ("pricing", "budgets", "entropy"):
        assert key in data


def test_every_rule_compiles_and_has_required_fields():
    data = load_rules_data()
    rules = [Rule.from_dict(raw) for raw in data["detectors"]]
    assert rules
    for rule in rules:
        assert rule.regex is not None
        assert rule.severity in SEVERITY_ORDER
        assert rule.action in ACTION_ORDER
        assert rule.context in CONTEXTS
        assert rule.validator in VALIDATORS
        assert rule.message


def test_rule_ids_are_unique():
    ids = [rule.id for rule in RuleSet.load().rules]
    assert len(ids) == len(set(ids))


def test_categories_are_covered():
    counts = RuleSet.load().meta["counts"]
    for category in ("secret", "pii", "command", "sql"):
        assert counts.get(category, 0) >= 5, counts


@pytest.mark.parametrize("pattern", [raw["regex"] for raw in load_rules_data()["detectors"]])
def test_patterns_avoid_python_only_syntax(pattern):
    """The browser tester compiles the same strings with new RegExp(): no Python-only syntax."""
    assert "(?P<" not in pattern
    assert "(?P=" not in pattern
    assert not re.search(r"\(\?[aiLmsux]+\)", pattern)
    assert "\\A" not in pattern
    # named back-references and conditionals are Python-only too
    assert "(?(id" not in pattern


@pytest.mark.parametrize("raw", load_rules_data()["detectors"])
def test_flags_are_portable(raw):
    assert set(raw.get("flags", "")) <= {"i", "m", "s", "g", "u", " "}


def test_unknown_rule_raises():
    with pytest.raises(ValueError):
        Rule.from_dict(
            {
                "id": "x",
                "name": "x",
                "category": "secret",
                "context": "text",
                "severity": "nope",
                "action": "block",
                "regex": "x",
                "message": "x",
            }
        )


def test_bad_regex_raises():
    with pytest.raises(ValueError):
        Rule.from_dict(
            {
                "id": "x",
                "name": "x",
                "category": "secret",
                "context": "text",
                "severity": "high",
                "action": "block",
                "regex": "([a-z",
                "message": "x",
            }
        )


def test_for_context_includes_any_rules():
    ruleset = RuleSet.load()
    command_ids = {rule.id for rule in ruleset.for_context("command")}
    assert "cmd.rm_rf_root" in command_ids
    assert "secret.aws_access_key_id" in command_ids  # context: any
    assert "sql.drop" not in command_ids


def test_overrides_change_action_and_disable():
    ruleset = RuleSet.load()
    tuned = ruleset.with_overrides(overrides={"sql.drop": {"action": "warn"}}, disabled=["sql.truncate"])
    assert tuned.by_id("sql.drop").action == "warn"
    assert tuned.by_id("sql.truncate") is None


def test_allowlist_matches_values():
    ruleset = RuleSet.load().with_overrides(allowlist=[r"@example\.com"])
    assert ruleset.is_allowlisted("dev@example.com")
    assert not ruleset.is_allowlisted("dev@real.io")


def test_extra_detectors_are_loaded():
    ruleset = RuleSet.load().with_overrides(
        extra_rules=[
            {
                "id": "custom.internal_host",
                "name": "Internal host",
                "category": "secret",
                "context": "any",
                "severity": "high",
                "action": "block",
                "regex": r"\binternal\.corp\.local\b",
                "message": "internal hostname",
            }
        ]
    )
    assert ruleset.by_id("custom.internal_host") is not None
