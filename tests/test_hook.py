import json

from agentguard.hook import evaluate_hook


def payload(tool, tool_input, session="s-test"):
    return {
        "session_id": session,
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
    }


def test_bash_destructive_command_is_denied(engine, ledger):
    code, out, err = evaluate_hook(payload("Bash", {"command": "rm -rf /"}), engine, ledger)
    assert code == 2
    decision = json.loads(out)["hookSpecificOutput"]
    assert decision["permissionDecision"] == "deny"
    assert "cmd.rm_rf_root" in decision["permissionDecisionReason"]
    assert "blocked Bash" in err
    entry = list(ledger.entries())[-1]
    assert entry["event"] == "scan"
    assert entry["decision"] == "block"
    assert entry["tool"] == "Bash"
    assert entry["session"] == "s-test"


def test_write_with_secret_is_denied(engine, ledger):
    code, out, _ = evaluate_hook(payload("Write", {"file_path": "config.py", "content": "KEY='AKIAIOSFODNN7EXAMPLE'"}), engine, ledger)
    assert code == 2
    assert "secret.aws_access_key_id" in json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]


def test_edit_with_secret_is_denied(engine, ledger):
    code, _, _ = evaluate_hook(payload("Edit", {"file_path": "a.py", "new_string": "token = 'ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'"}), engine, ledger)
    assert code == 2


def test_multiedit_scans_every_new_string(engine, ledger):
    code, _, _ = evaluate_hook(
        payload("MultiEdit", {"file_path": "a.py", "edits": [{"new_string": "print(1)"}, {"new_string": "k='AKIAIOSFODNN7EXAMPLE'"}]}),
        engine,
        ledger,
    )
    assert code == 2


def test_mcp_tool_call_with_secret_is_denied(engine, ledger):
    code, out, _ = evaluate_hook(
        payload("mcp__github__create_issue", {"title": "leak", "body": "AKIAIOSFODNN7EXAMPLE"}),
        engine,
        ledger,
    )
    assert code == 2
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_clean_bash_is_allowed_silently(engine, ledger):
    code, out, err = evaluate_hook(payload("Bash", {"command": "git status"}), engine, ledger)
    assert code == 0
    assert out is None
    assert err is None


def test_read_tool_is_not_scanned(engine, ledger):
    code, out, _ = evaluate_hook(payload("Read", {"file_path": "/etc/passwd"}), engine, ledger)
    assert code == 0
    assert out is None


def test_warn_defaults_to_ask(engine, ledger):
    code, out, _ = evaluate_hook(payload("Bash", {"command": "git push --force origin main"}), engine, ledger)
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_warn_permission_can_be_allow_or_deny(engine, ledger):
    command = {"command": "git reset --hard HEAD~1"}
    _, allow_out, _ = evaluate_hook(payload("Bash", command), engine, ledger, warn_permission="allow")
    _, deny_out, _ = evaluate_hook(payload("Bash", command), engine, ledger, warn_permission="deny")
    assert json.loads(allow_out)["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert json.loads(deny_out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_audit_entry_keeps_no_raw_secret(engine, ledger):
    evaluate_hook(payload("Bash", {"command": "echo AKIAIOSFODNN7EXAMPLE"}), engine, ledger)
    raw = ledger.path.read_text(encoding="utf-8")
    assert "AKIAIOSFODNN7EXAMPLE" not in raw
    assert "sha256:" in raw


def test_unknown_tool_input_is_scanned_as_text(engine, ledger):
    code, _, _ = evaluate_hook(payload("SomeCustomTool", {"note": "card 4111111111111111"}), engine, ledger)
    assert code == 2
