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
        "install guide (wheel)": "https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl",
        "one-command onboarding": "agentguard init --claude",
        "cursor onboarding": "agentguard init --cursor",
        "cursor mcp config": ".cursor/mcp.json",
        "diff scanner": "agentguard scan-diff",
        "repo audit section": 'id="audit"',
        "repo audit markdown": "agentguard scan . --format md",
        "repo audit sarif": "agentguard scan . --format sarif",
        "repo audit baseline": "--write-baseline",
        "repo audit fail-on": "--fail-on block|warn|none",
        "audit report section": 'id="report"',
        "audit report command": "agentguard report --format html --out audit-report.html",
        "audit report scan-json": "--scan-json",
        "audit report since": "--since 7d|30d|YYYY-MM-DD|all",
        "audit report html cta": "#pricing",
        "step summary card": "$GITHUB_STEP_SUMMARY",
        "policy presets section": 'id="presets"',
        "policy list command": "agentguard policy",
        "policy preset init": "agentguard policy init --preset",
        "policy validate": "agentguard policy validate",
        "preset balanced": "balanced · recommended",
        "preset strict": "strict · enterprise",
        "preset ci-only": "ci-only · PR gate",
        "preset fintech-kr": "fintech-kr · 금융·한국 규제",
        "fintech kr bank account": "pii.kr_bank_account",
        "github action init": "agentguard init --github-action",
        "github action scan mode": "mode: scan",
        "github action summary input": "summary: 'true'",
        "doctor section": 'id="doctor"',
        "doctor command": "agentguard doctor",
        "doctor json": "agentguard doctor --json",
        "doctor exit code": "exit code: 0 when no check FAILs, 1 when at least one does",
        "doctor checks list": "version · claude_hook · cursor_mcp · windsurf_mcp · gemini_mcp · codex_mcp · policy · audit_log · workflow · pre_commit · spend_budget",
        "doctor fix": "agentguard doctor --fix",
        "doctor fix dry run": "agentguard doctor --fix --dry-run",
        "doctor fix json": "agentguard doctor --fix --json",
        "doctor fix before after": "before → after",
        "doctor fix applied skipped": "fixes_applied",
        "doctor fix 11 checks": "11 checks",
        "doctor windsurf path": "--windsurf-path",
        "doctor gemini path": "--gemini-path",
        "doctor codex path": "--codex-path",
        "doctor codex write": "--codex-write",
        "codex write init": "agentguard init --codex --codex-write",
        "doctor precommit path": "--pre-commit-path",
        "integrations section": 'id="integrations"',
        "integrations windsurf": "agentguard init --windsurf",
        "integrations windsurf path": "--windsurf-path",
        "integrations gemini": "agentguard init --gemini",
        "integrations gemini path": "--gemini-path",
        "integrations codex": "agentguard init --codex",
        "integrations codex path": "--codex-path",
        "integrations windsurf config": "~/.codeium/windsurf/mcp_config.json",
        "integrations gemini config": "~/.gemini/settings.json",
        "integrations codex config": "~/.codex/config.toml",
        "integrations target all": "agentguard init --target all",
        "precommit section": 'id="precommit"',
        "precommit hooks file": ".pre-commit-hooks.yaml",
        "precommit staged hook": "agentguard-staged",
        "precommit policy hook": "agentguard-policy",
        "precommit init": "agentguard init --pre-commit",
        "precommit staged entry": "entry: agentguard scan-diff --staged",
        "github action policy validate step": "agentguard policy validate .agentguard.json",
        "changelog 0.7.0": "0.7.0 · 2026-12-23",
        "changelog 0.6.0": "0.6.0 · 2026-12-22",
        "changelog 0.5.0": "0.5.0 · 2026-12-21",
        "changelog 0.4.0": "0.4.0 · 2026-12-20",
        "changelog 0.3.0": "0.3.0 · 2026-12-19",
        "demo video": '<video controls',
        "demo video source": "assets/demo.mp4",
        "github action": "uses: rhrjgkrwk/agentguard@v0.7.0",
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
    assert "agentguard-0.7.0-py3-none-any.whl" in readme
    assert "agentguard-0.4.0-py3-none-any.whl" not in readme
    assert "<video controls" in readme
    assert "uses: rhrjgkrwk/agentguard@v0.7.0" in readme
    assert "agentguard doctor" in readme
    assert "doctor --json" in readme
    assert "doctor --fix" in readme
    assert "--dry-run" in readme
    assert "before → after" in readme
    assert "agentguard init --windsurf" in readme
    assert "agentguard init --gemini" in readme
    assert "agentguard init --codex" in readme
    assert "--windsurf-path" in readme
    assert "--gemini-path" in readme
    assert "--codex-path" in readme
    assert "~/.codeium/windsurf/mcp_config.json" in readme
    assert "~/.gemini/settings.json" in readme
    assert "~/.codex/config.toml" in readme
    assert "pre_commit" in readme
    assert "fixes_applied" in readme
    assert "fixes_skipped" in readme
    assert ".pre-commit-hooks.yaml" in readme
    assert "agentguard init --pre-commit" in readme
    assert "agentguard-staged" in readme
    assert "agentguard-policy" in readme
    assert "agentguard policy validate .agentguard.json" in readme
    assert "agentguard init --claude" in readme
    assert "agentguard init --cursor" in readme
    assert "agentguard init --github-action" in readme
    assert "agentguard report" in readme
    assert "--format html" in readme
    assert "--scan-json" in readme
    assert "agentguard policy" in readme
    assert "fintech-kr" in readme
    assert "pii.kr_bank_account" in readme
    assert "GITHUB_STEP_SUMMARY" in readme
    assert "mode: scan" in readme
    assert "agentguard scan-diff" in readme
    assert "agentguard scan . --format sarif" in readme
    assert "agentguard scan . --format md" in readme
    assert "--write-baseline" in readme
    assert "server.json" in readme
    assert "mcp-name: io.github.rhrjgkrwk/agentguard" in readme


def test_wheel_is_published_and_linked():
    wheel = DOCS / "downloads" / "agentguard-0.7.0-py3-none-any.whl"
    assert wheel.exists(), "build it with: python -m pip wheel . -w dist --no-deps && cp dist/*.whl docs/downloads/"
    html = (DOCS / "index.html").read_text(encoding="utf-8")
    assert wheel.name in html
    assert "pipx install" in html
    assert "https://rhrjgkrwk.github.io/agentguard/downloads/" in html
    assert "https://github.com/rhrjgkrwk/agentguard" in html
    assert not (DOCS / "downloads" / "agentguard-0.4.0-py3-none-any.whl").exists()
    assert not (DOCS / "downloads" / "agentguard-0.3.0-py3-none-any.whl").exists()
    assert not (DOCS / "downloads" / "agentguard-0.2.0-py3-none-any.whl").exists()
    assert not (DOCS / "downloads" / "agentguard-0.1.0-py3-none-any.whl").exists()


def test_server_json_and_package_metadata_match_version():
    from agentguard import __version__

    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["name"] == "io.github.rhrjgkrwk/agentguard"
    assert server["version"] == __version__
    assert server["$schema"].startswith("https://static.modelcontextprotocol.io/schemas/")
    assert server["repository"]["url"] == "https://github.com/rhrjgkrwk/agentguard"
    package = server["packages"][0]
    assert package["registryType"] == "pypi"
    assert package["identifier"] == "agentguard"
    assert package["version"] == __version__
    assert package["transport"] == {"type": "stdio"}

    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'^version\s*=\s*"' + re.escape(__version__) + r'"', text, re.MULTILINE)
    keywords_match = re.search(r"^keywords\s*=\s*(\[.*\])\s*$", text, re.MULTILINE)
    assert keywords_match
    keywords = set(json.loads(keywords_match.group(1)))
    for token in ("mcp", "claude-code", "cursor", "security", "guardrails", "ai-agent"):
        assert token in keywords, token
    assert '"Topic :: Security"' in text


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
