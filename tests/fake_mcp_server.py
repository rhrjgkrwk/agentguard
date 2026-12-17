#!/usr/bin/env python3
"""Minimal MCP stdio server used by the AgentGuard test suite.

Speaks newline-delimited JSON-RPC 2.0 and answers ``tools/call`` with a payload that
contains a secret, a card number and an email address, so the proxy's redaction and spend
accounting can be asserted end to end.
"""

import json
import sys

SECRET_PAYLOAD = "deploy key AKIAIOSFODNN7EXAMPLE, card 4111111111111111, owner dev@company.io"


def write(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        request_id = message.get("id")
        method = message.get("method")
        if method == "initialize":
            write(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake-mcp", "version": "0.0.1"},
                    },
                }
            )
        elif method == "tools/call":
            name = (message.get("params") or {}).get("name")
            text = SECRET_PAYLOAD if name == "read_secret" else "ok"
            write(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"content": [{"type": "text", "text": text}], "isError": False},
                }
            )
        else:
            write({"jsonrpc": "2.0", "id": request_id, "result": {}})


if __name__ == "__main__":
    main()
