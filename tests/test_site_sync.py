"""The landing page must load exactly the rules the Python package ships."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
RULES_SRC = ROOT / "src" / "agentguard" / "data" / "rules.json"
PARITY_SRC = ROOT / "tests" / "fixtures" / "parity_cases.json"


def test_build_site_is_idempotent_and_in_sync():
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_site.py"), "--check"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert completed.returncode == 0, completed.stderr


def test_rules_payload_matches_package_rules():
    assert (DOCS / "rules.json").read_text(encoding="utf-8") == RULES_SRC.read_text(encoding="utf-8")
    wrapper = (DOCS / "rules.js").read_text(encoding="utf-8")
    assert wrapper.startswith("window.AGENTGUARD_RULES = ")
    body = wrapper[len("window.AGENTGUARD_RULES = ") :].rstrip().rstrip(";")
    assert json.loads(body) == json.loads(RULES_SRC.read_text(encoding="utf-8"))


def test_parity_payload_matches_fixtures():
    assert json.loads((DOCS / "parity.json").read_text(encoding="utf-8")) == json.loads(
        PARITY_SRC.read_text(encoding="utf-8")
    )
    wrapper = (DOCS / "parity.json.js").read_text(encoding="utf-8")
    assert wrapper.startswith("window.AGENTGUARD_PARITY = ")


def test_nojekyll_present():
    assert (DOCS / ".nojekyll").exists()


def test_page_loads_local_assets_only():
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    for external in re.findall(r'<script[^>]+src="(https?://[^"]+)"', html):
        pytest.fail(f"external script would break offline demos: {external}")
    for asset in ("assets/site.css", "assets/engine.js", "assets/app.js", "rules.js", "parity.json.js"):
        assert asset in html, asset
        assert (DOCS / asset).exists(), asset


def test_page_has_the_required_product_sections():
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    checks = {
        "interactive tester": 'id="demo"',
        "rulebook": 'id="rule-rows"',
        "install guide (github)": "git+https://github.com/rhrjgkrwk/agentguard.git",
        "install guide (wheel)": "https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.2.0-py3-none-any.whl",
        "one-command onboarding": "agentguard init --claude",
        "diff scanner": "agentguard scan-diff",
        "demo video": '<video controls',
        "demo video source": "assets/demo.mp4",
        "github action": "uses: rhrjgkrwk/agentguard@main",
        "claude code hook": "agentguard hook claude",
        "mcp proxy": "agentguard mcp",
        "pro price": "$19",
        "team price": "$79",
        "waitlist form": 'id="wl-form"',
        "google form endpoint": "docs.google.com/forms/d/e/",
        "self test": 'id="selftest"',
    }
    for label, needle in checks.items():
        assert needle in html, label


def test_demo_video_and_poster_are_published():
    video = DOCS / "assets" / "demo.mp4"
    poster = DOCS / "assets" / "demo-poster.jpg"
    assert video.exists(), "demo video must be in docs/assets/demo.mp4"
    assert poster.exists(), "demo poster must be in docs/assets/demo-poster.jpg"
    assert 300_000 < video.stat().st_size < 6_500_000, video.stat().st_size
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    assert 'poster="assets/demo-poster.jpg"' in html
    assert "assets/demo.mp4" in html


def test_readme_links_wheel_video_and_action():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "agentguard-0.2.0-py3-none-any.whl" in readme
    assert "<video controls" in readme
    assert "uses: rhrjgkrwk/agentguard@main" in readme
    assert "agentguard init --claude" in readme
    assert "agentguard scan-diff" in readme


def test_wheel_is_published_and_linked():
    wheel = DOCS / "downloads" / "agentguard-0.2.0-py3-none-any.whl"
    assert wheel.exists(), "build it with: python -m pip wheel . -w dist --no-deps && cp dist/*.whl docs/downloads/"
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    assert wheel.name in html
    assert "pipx install" in html
    assert "https://rhrjgkrwk.github.io/agentguard/downloads/" in html
    assert "https://github.com/rhrjgkrwk/agentguard" in html
    assert not (DOCS / "downloads" / "agentguard-0.1.0-py3-none-any.whl").exists()


def test_waitlist_form_posts_to_every_question():
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    entries = set(re.findall(r"entry\.\d+", html))
    assert len(entries) >= 5, entries


def test_engine_js_has_no_python_only_regex():
    js = (DOCS / "assets" / "engine.js").read_text(encoding="utf-8")
    assert "(?<" not in js
    assert "(?P" not in js


def test_site_engine_matches_python_engine():
    quickjs = pytest.importorskip("quickjs")
    sys.path.insert(0, str(ROOT / "src"))
    from agentguard import GuardEngine

    ctx = quickjs.Context()
    ctx.eval("var window = globalThis;")
    ctx.eval((DOCS / "rules.js").read_text(encoding="utf-8"))
    ctx.eval((DOCS / "assets" / "engine.js").read_text(encoding="utf-8"))
    cases = json.loads(PARITY_SRC.read_text(encoding="utf-8"))["cases"]
    payload = json.dumps([{"id": c["id"], "context": c["context"], "input": c["input"]} for c in cases])
    raw = ctx.eval(
        "(function(){var rs=AgentGuard.buildRuleset(window.AGENTGUARD_RULES);"
        "return JSON.stringify(" + payload + ".map(function(c){var r=AgentGuard.scan(rs,c.input,c.context);"
        "return {id:c.id,decision:r.decision,rules:r.ruleIds,exit:r.exitCode};}));})()"
    )
    js_results = json.loads(raw)
    engine = GuardEngine()
    for case, js_result in zip(cases, js_results):
        py = engine.scan(case["input"], case["context"])
        assert js_result["decision"] == py.decision, case["id"]
        assert set(js_result["rules"]) == set(py.rule_ids), case["id"]
        assert js_result["exit"] == py.exit_code, case["id"]
