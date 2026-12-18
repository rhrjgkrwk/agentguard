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
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "src" / "agentguard" / "data" / "rules.json"
PARITY = ROOT / "tests" / "fixtures" / "parity_cases.json"
DOCS = ROOT / "docs"
PYPROJECT = ROOT / "pyproject.toml"
README = ROOT / "README.md"
INDEX = DOCS / "index.html"
DOWNLOADS = DOCS / "downloads"

TARGETS = {
    "rules.json": lambda text, data: text,
    "rules.js": lambda text, data: "window.AGENTGUARD_RULES = " + text.rstrip() + ";\n",
    "parity.json": None,  # handled separately (different source)
    "parity.json.js": None,
}


def package_version() -> str:
    """The release version, read from pyproject.toml so the docs cannot drift from it."""
    match = re.search(r'^version\s*=\s*"([^"]+)"', PYPROJECT.read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        raise SystemExit("pyproject.toml has no version")
    return match.group(1)


def wheel_name(version: str) -> str:
    return f"agentguard-{version}-py3-none-any.whl"


def version_issues(version: str) -> list:
    """Every place that has to name the current wheel: docs/, README and the package."""
    name = wheel_name(version)
    issues = []
    wheel = DOWNLOADS / name
    if not wheel.exists():
        issues.append(f"missing wheel: docs/downloads/{name}")
    if INDEX.exists() and name not in INDEX.read_text(encoding="utf-8"):
        issues.append(f"docs/index.html does not link {name}")
    if README.exists() and name not in README.read_text(encoding="utf-8"):
        issues.append(f"README.md does not link {name}")
    init_file = ROOT / "src" / "agentguard" / "__init__.py"
    if f'__version__ = "{version}"' not in init_file.read_text(encoding="utf-8"):
        issues.append(f"src/agentguard/__init__.py __version__ is not {version}")
    return issues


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
    version = package_version()
    issues = version_issues(version)
    print(
        f"rules.json {rules_data.get('version')} · {len(rules_data['detectors'])} detectors · "
        f"parity {len(parity_data['cases'])} cases · package {version} ({wheel_name(version)})"
    )
    if check:
        if stale:
            print("out of sync: " + ", ".join(stale), file=sys.stderr)
            return 1
        if issues:
            print("version out of sync: " + "; ".join(issues), file=sys.stderr)
            return 1
        print("docs/ is in sync")
        return 0
    if issues:
        print("version out of sync: " + "; ".join(issues), file=sys.stderr)
        return 1
    print("updated: " + (", ".join(stale) if stale else "nothing (already current)"))
    del verbs
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if docs/ would change")
    sys.exit(build(check=parser.parse_args().check))
