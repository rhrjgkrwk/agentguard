#!/usr/bin/env python3
"""Cross-check the browser engine against the Python engine.

The landing page claims it runs "the same rules as the CLI". This script proves it: it
evaluates docs/assets/engine.js + docs/rules.js in QuickJS, runs the shared parity
fixtures and a wider sweep of payloads, and compares every verdict with
``agentguard.engine.GuardEngine``.

    python scripts/verify_site_engine.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

try:
    import quickjs
except ImportError:  # pragma: no cover - optional dependency
    print("quickjs is not installed; cannot run the browser engine here", file=sys.stderr)
    sys.exit(3)

from agentguard import GuardEngine  # noqa: E402

BOOT = """
var window = globalThis;
"""

RUNNER = """
(function () {
  var out = [];
  var cases = __CASES__;
  if (typeof window.AGENTGUARD_RULES === "undefined") return JSON.stringify({error: "rules.js not loaded"});
  var ruleset = AgentGuard.buildRuleset(window.AGENTGUARD_RULES);
  cases.forEach(function (item) {
    var result = AgentGuard.scan(ruleset, item.input, item.context);
    out.push({id: item.id, decision: result.decision, rules: result.ruleIds, exit: result.exitCode, redacted: result.redactedText});
  });
  return JSON.stringify({results: out, detectors: ruleset.detectors.length});
})()
"""


def load_context() -> "quickjs.Context":
    ctx = quickjs.Context()
    ctx.eval(BOOT)
    ctx.eval((ROOT / "docs" / "rules.js").read_text(encoding="utf-8"))
    ctx.eval((ROOT / "docs" / "assets" / "engine.js").read_text(encoding="utf-8"))
    return ctx


def run_js(ctx, cases):
    script = RUNNER.replace("__CASES__", json.dumps(cases))
    raw = ctx.eval(script)
    return json.loads(raw)


def collect_cases():
    parity = json.loads((ROOT / "tests" / "fixtures" / "parity_cases.json").read_text(encoding="utf-8"))
    cases = [{"id": item["id"], "context": item["context"], "input": item["input"]} for item in parity["cases"]]

    # A wider sweep so the check is not limited to hand-picked fixtures.
    sweep_file = ROOT / "tests" / "fixtures" / "sweep_cases.json"
    if sweep_file.exists():
        sweep = json.loads(sweep_file.read_text(encoding="utf-8"))
        cases.extend({"id": item["id"], "context": item["context"], "input": item["input"]} for item in sweep["cases"])
    return cases


def main() -> int:
    ctx = load_context()
    cases = collect_cases()
    js = run_js(ctx, cases)
    if "error" in js:
        print("browser engine failed: " + js["error"], file=sys.stderr)
        return 1

    engine = GuardEngine()
    mismatches = []
    for item, js_result in zip(cases, js["results"]):
        py = engine.scan(item["input"], item["context"])
        if py.decision != js_result["decision"] or set(py.rule_ids) != set(js_result["rules"]):
            mismatches.append(
                {
                    "id": item["id"],
                    "input": item["input"][:80],
                    "python": {"decision": py.decision, "rules": py.rule_ids},
                    "javascript": {"decision": js_result["decision"], "rules": js_result["rules"]},
                }
            )
        if py.exit_code != js_result["exit"]:
            mismatches.append({"id": item["id"], "exit": {"python": py.exit_code, "javascript": js_result["exit"]}})

    print(f"detectors in browser engine: {js['detectors']}")
    print(f"cases compared: {len(cases)}")
    print(f"mismatches: {len(mismatches)}")
    for item in mismatches[:10]:
        print(json.dumps(item, ensure_ascii=False, indent=2))
    return 0 if not mismatches else 1


if __name__ == "__main__":
    sys.exit(main())
