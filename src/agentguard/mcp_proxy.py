"""MCP stdio proxy: put AgentGuard between an MCP client and any MCP server.

    agentguard mcp --model claude-sonnet-4-5 -- npx -y @modelcontextprotocol/server-github

What it does to the traffic:

* redacts secrets and PII from ``tools/call`` **results** (the text the agent reads),
* refuses a ``tools/call`` whose arguments contain a block-level secret,
* prices every response and cuts the connection's budget off at the session/daily limit,
* writes one audit record per decision.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional

from .cost import SpendGuard, estimate_tokens
from .engine import GuardEngine, ScanResult
from .ledger import AuditLedger, payload_hash

BUDGET_ERROR_CODE = -32002
POLICY_ERROR_CODE = -32003


class MCPProxy:
    def __init__(
        self,
        engine: GuardEngine,
        spend: Optional[SpendGuard] = None,
        ledger: Optional[AuditLedger] = None,
        model: str = "claude-sonnet-4-5",
        redact: bool = True,
        block_secret_args: bool = True,
        stdin: Any = None,
        stdout: Any = None,
        stderr: Any = None,
    ) -> None:
        self.engine = engine
        self.spend = spend
        self.ledger = ledger
        self.model = model
        self.redact = redact
        self.block_secret_args = block_secret_args
        self.stdin = stdin or sys.stdin.buffer
        self.stdout = stdout or sys.stdout
        self.stderr = stderr or sys.stderr
        self.blocked = False
        self.requests = 0
        self.responses = 0
        self.redactions = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self._write_lock = threading.Lock()

    # -- entry point --------------------------------------------------
    def run(self, command: List[str]) -> int:
        if not command:
            raise ValueError("no MCP server command given (use: agentguard mcp -- <cmd...>)")
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr,
            bufsize=0,
        )
        reader = threading.Thread(target=self._pump_server, args=(process,), daemon=True)
        reader.start()
        try:
            self._pump_client(process)
        except (BrokenPipeError, KeyboardInterrupt):
            pass
        finally:
            self._shutdown(process)
            reader.join(timeout=3)
        return 2 if self.blocked else 0

    # -- client -> server ---------------------------------------------
    def _pump_client(self, process: subprocess.Popen) -> None:
        for raw in self.stdin:
            if isinstance(raw, str):
                raw = raw.encode("utf-8")
            if not raw.strip():
                continue
            self.requests += 1
            message = self._parse(raw)
            if message is None:
                self._forward(process, raw)
                continue
            request_id = message.get("id")
            if self.blocked:
                self._client_error(request_id, BUDGET_ERROR_CODE, "AgentGuard: session budget exhausted; request not forwarded")
                continue
            self.input_tokens += estimate_tokens(raw.decode("utf-8", "replace"))
            if message.get("method") == "tools/call" and self.block_secret_args:
                verdict = self.engine.scan_text(json.dumps(message.get("params") or {}, ensure_ascii=False))
                if verdict.decision == "block":
                    self._log("mcp_argument_block", verdict, tool=self._tool_name(message))
                    self._client_error(
                        request_id,
                        POLICY_ERROR_CODE,
                        "AgentGuard blocked tools/call: " + self.engine_reason(verdict),
                    )
                    continue
            self._forward(process, raw)

    @staticmethod
    def _forward(process: subprocess.Popen, raw: bytes) -> None:
        assert process.stdin is not None
        process.stdin.write(raw if raw.endswith(b"\n") else raw + b"\n")
        process.stdin.flush()

    # -- server -> client ---------------------------------------------
    def _pump_server(self, process: subprocess.Popen) -> None:
        assert process.stdout is not None
        for raw in process.stdout:
            if not raw.strip():
                continue
            self.responses += 1
            text = raw.decode("utf-8", "replace")
            message = self._parse(raw)
            outgoing = text
            if message is not None and "result" in message:
                outgoing, verdict = self._scrub(text, message)
                if verdict is not None:
                    self._charge(verdict)
            self._write_client(outgoing if outgoing.endswith("\n") else outgoing + "\n")
        self._write_flush()

    def _scrub(self, text: str, message: Dict[str, Any]) -> tuple:
        payload_text = _collect_text(message.get("result"))
        if not payload_text:
            return text, None
        verdict = self.engine.scan_text(payload_text)
        if not verdict.findings:
            return text, verdict
        if self.redact and verdict.redacted_text != payload_text:
            self.redactions += 1
            redacted_message = _replace_text(message.get("result"), verdict.redacted_text)
            message["result"] = redacted_message
            self._log("mcp_redact", verdict)
            return json.dumps(message, ensure_ascii=False) + "\n", verdict
        return text, verdict

    def _charge(self, verdict: ScanResult) -> None:
        if self.spend is None:
            return
        output_tokens = estimate_tokens(verdict.input_text)
        result = self.spend.charge(
            self.model,
            input_tokens=self.input_tokens,
            output_tokens=output_tokens,
            source="mcp",
        )
        self.input_tokens = 0
        self.output_tokens += output_tokens
        if result.decision == "block":
            self.blocked = True
            self._log(
                "mcp_budget_block",
                verdict,
                cost_usd=result.cost_usd,
                session_total=result.session_total,
                limit=result.limit_hit,
            )

    # -- helpers ------------------------------------------------------
    def _log(self, event: str, verdict: ScanResult, **extra: Any) -> None:
        if self.ledger is None:
            return
        self.ledger.append(
            event,
            source="mcp",
            context=verdict.context,
            decision=verdict.decision,
            severity=verdict.severity,
            rules=[finding.rule_id for finding in verdict.findings],
            payload=payload_hash(verdict.input_text),
            **extra,
        )

    def _client_error(self, request_id: Any, code: int, message: str) -> None:
        self._write_client(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": code, "message": message},
                },
                ensure_ascii=False,
            )
            + "\n"
        )

    def _write_client(self, text: str) -> None:
        with self._write_lock:
            self.stdout.write(text)
            self._write_flush()

    def _write_flush(self) -> None:
        try:
            self.stdout.flush()
        except (ValueError, OSError):  # pragma: no cover - closed pipe
            pass

    @staticmethod
    def _parse(raw: bytes) -> Optional[Dict[str, Any]]:
        try:
            message = json.loads(raw.decode("utf-8", "replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return message if isinstance(message, dict) else None

    @staticmethod
    def _tool_name(message: Dict[str, Any]) -> str:
        params = message.get("params") or {}
        return str(params.get("name") or "")

    @staticmethod
    def engine_reason(verdict: ScanResult) -> str:
        return ", ".join(f"{finding.rule_id}" for finding in verdict.findings) or "policy"

    def _shutdown(self, process: subprocess.Popen) -> None:
        try:
            if process.stdin:
                process.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:  # pragma: no cover - unresponsive server
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()


def _collect_text(result: Any) -> str:
    if not isinstance(result, dict):
        return ""
    blocks = result.get("content")
    if isinstance(blocks, list):
        parts = [block.get("text", "") for block in blocks if isinstance(block, dict) and block.get("type") == "text"]
        return "\n".join(part for part in parts if part)
    return ""


def _replace_text(result: Any, redacted: str) -> Any:
    if not isinstance(result, dict):
        return result
    blocks = result.get("content")
    if not isinstance(blocks, list) or not blocks:
        return result
    replaced = False
    new_blocks = []
    for block in blocks:
        if isinstance(block, dict) and block.get("type") == "text" and not replaced:
            new_block = dict(block)
            new_block["text"] = redacted
            new_blocks.append(new_block)
            replaced = True
        else:
            new_blocks.append(block)
    new_result = dict(result)
    new_result["content"] = new_blocks
    return new_result
