#!/usr/bin/env python3
"""Generate the static site payloads from the single source of truth.

    python scripts/build_site.py            # regenerate docs/
    python scripts/build_site.py --check    # verify docs/ is in sync (CI friendly)

Everything the browser tester evaluates comes from
``src/agentguard/data/rules.json`` and ``tests/fixtures/parity_cases.json``; this script
only wraps them so a ``<script>`` tag can load them without fetch/CORS.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "src" / "agentguard" / "data" / "rules.json"
PARITY = ROOT / "tests" / "fixtures" / "parity_cases.json"
DOCS = ROOT / "docs"

TARGETS = {
    "rules.json": lambda text, data: text,
    "rules.js": lambda text, data: "window.AGENTGUARD_RULES = " + text.rstrip() + ";\n",
    "parity.json": None,  # handled separately (different source)
    "parity.json.js": None,
}


def payload(source: Path) -> tuple:
    text = source.read_text(encoding="utf-8")
    data = json.loads(text)
    return text, data


def build(check: bool = False) -> int:
    rules_text, rules_data = payload(RULES)
    parity_text, parity_data = payload(PARITY)

    outputs = {
        DOCS / "rules.json": rules_text,
        DOCS / "rules.js": "window.AGENTGUARD_RULES = " + rules_text.strip() + ";\n",
        DOCS / "parity.json": parity_text,
        DOCS / "parity.json.js": "window.AGENTGUARD_PARITY = " + parity_text.strip() + ";\n",
        DOCS / ".nojekyll": "",
    }

    DOCS.mkdir(parents=True, exist_ok=True)
    stale = []
    for path, content in outputs.items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != content:
            stale.append(path.name)
            if not check:
                path.write_text(content, encoding="utf-8")

    verbs = {"rules.json": "rules", "rules.js": "rules", "parity.json": "parity", "parity.json.js": "parity"}
    print(
        f"rules.json {rules_data.get('version')} · {len(rules_data['detectors'])} detectors · "
        f"parity {len(parity_data['cases'])} cases"
    )
    if check:
        if stale:
            print("out of sync: " + ", ".join(stale), file=sys.stderr)
            return 1
        print("docs/ is in sync")
        return 0
    print("updated: " + (", ".join(stale) if stale else "nothing (already current)"))
    del verbs
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if docs/ would change")
    sys.exit(build(check=parser.parse_args().check))
