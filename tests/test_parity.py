"""Shared parity fixtures for the Python engine and the browser rule tester.

Each case is authored by hand with the verdict we expect, then checked against both
implementations: ``tests/test_parity.py`` here, and ``docs/parity.json`` which the landing
page loads to run its own self-test in the browser.
"""

import json
from pathlib import Path

import pytest

from agentguard import GuardEngine

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "parity_cases.json"
DOGS = json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", DOGS["cases"], ids=[case["id"] for case in DOGS["cases"]])
def test_python_engine_matches_authored_verdict(engine, case):
    result = engine.scan(case["input"], case["context"])
    assert result.decision == case["decision"], (case["id"], result.rule_ids)
    for rule_id in case.get("rules", []):
        assert rule_id in result.rule_ids, (case["id"], rule_id, result.rule_ids)


def test_fixture_covers_every_category():
    contexts = {case["context"] for case in DOGS["cases"]}
    assert contexts == {"text", "command", "sql"}
    decisions = {case["decision"] for case in DOGS["cases"]}
    assert decisions == {"allow", "warn", "block"}
    assert len(DOGS["cases"]) >= 40


def test_fixture_is_referenced_by_the_site():
    """The landing page self-test must load the same file, not a copy."""
    root = Path(__file__).resolve().parents[1]
    doc = (root / "docs" / "index.html").read_text(encoding="utf-8") if (root / "docs" / "index.html").exists() else ""
    if not doc:
        pytest.skip("landing page not built yet")
    assert "parity.json" in doc
    assert (root / "docs" / "parity.json").exists()
    assert json.loads((root / "docs" / "parity.json").read_text(encoding="utf-8")) == DOGS
