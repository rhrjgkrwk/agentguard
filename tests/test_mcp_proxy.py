import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE_SERVER = Path(__file__).resolve().parent / "fake_mcp_server.py"
PYTHON = sys.executable


def run_proxy(requests, policy=None, extra_args=()):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["NO_COLOR"] = "1"
    home = Path(env["AGENTGUARD_HOME"])
    if policy is not None:
        home.mkdir(parents=True, exist_ok=True)
        (home / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    payload = "".join(json.dumps(request) + "\n" for request in requests)
    completed = subprocess.run(
        [PYTHON, "-m", "agentguard", "mcp", *extra_args, "--", PYTHON, str(FAKE_SERVER)],
        input=payload.encode("utf-8"),
        capture_output=True,
        timeout=60,
        env=env,
        cwd=str(ROOT),
    )
    responses = [json.loads(line) for line in completed.stdout.decode("utf-8").splitlines() if line.strip()]
    return completed, responses


def initialize():
    return {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}


def tools_call(request_id, name, arguments=None):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    }


def result_text(response):
    return response["result"]["content"][0]["text"]


def test_proxy_redacts_secrets_in_tool_results():
    completed, responses = run_proxy([initialize(), tools_call(2, "read_secret")])
    assert completed.returncode == 0, completed.stderr.decode()
    assert len(responses) == 2
    text = result_text(responses[1])
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "4111111111111111" not in text
    assert "dev@company.io" not in text
    assert "\u2026" in text


def test_proxy_leaves_clean_results_untouched():
    _, responses = run_proxy([initialize(), tools_call(2, "ping")])
    assert result_text(responses[1]) == "ok"


def test_proxy_can_disable_redaction():
    _, responses = run_proxy([initialize(), tools_call(2, "read_secret")], extra_args=["--no-redact"])
    assert "AKIAIOSFODNN7EXAMPLE" in result_text(responses[1])


def test_proxy_refuses_tool_arguments_holding_a_secret():
    completed, responses = run_proxy([tools_call(5, "echo", {"body": "AKIAIOSFODNN7EXAMPLE"})])
    assert completed.returncode == 0
    assert len(responses) == 1
    assert responses[0]["id"] == 5
    assert responses[0]["error"]["code"] == -32003
    assert "blocked" in responses[0]["error"]["message"].lower()


def test_proxy_records_audit_entries():
    run_proxy([initialize(), tools_call(2, "read_secret")])
    home = Path(os.environ["AGENTGUARD_HOME"])
    entries = [json.loads(line) for line in (home / "audit.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    events = [entry["event"] for entry in entries]
    assert "mcp_redact" in events
    assert "spend" in events
    assert "AKIAIOSFODNN7EXAMPLE" not in (home / "audit.jsonl").read_text(encoding="utf-8")


def test_proxy_cuts_the_budget_off():
    policy = {"budgets": {"session_usd": 0.00001, "daily_usd": 10, "warn_at": 0.75}}
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["NO_COLOR"] = "1"
    home = Path(env["AGENTGUARD_HOME"])
    home.mkdir(parents=True, exist_ok=True)
    (home / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    process = subprocess.Popen(
        [PYTHON, "-m", "agentguard", "mcp", "--", PYTHON, str(FAKE_SERVER)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(ROOT),
    )

    def call(request):
        assert process.stdin is not None and process.stdout is not None
        process.stdin.write((json.dumps(request) + "\n").encode("utf-8"))
        process.stdin.flush()
        return json.loads(process.stdout.readline())

    assert "result" in call(initialize())
    first = call(tools_call(2, "read_secret"))
    assert "result" in first
    second = call(tools_call(3, "read_secret"))
    assert "error" in second
    assert second["error"]["code"] == -32002
    assert "budget" in second["error"]["message"].lower()
    process.stdin.close()
    assert process.wait(timeout=20) == 2


def test_proxy_prices_the_connection():
    run_proxy([initialize(), tools_call(2, "read_secret")])
    home = Path(os.environ["AGENTGUARD_HOME"])
    spend = [
        json.loads(line)
        for line in (home / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip() and '"event": "spend"' in line
    ]
    assert spend
    assert spend[0]["source"] == "mcp"
    assert spend[0]["cost_usd"] >= 0.0
