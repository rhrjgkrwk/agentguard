# AgentGuard

**Runtime guardrails for AI coding agents.** One zero-dependency Python CLI that stops the
three ways an autonomous agent hurts a team: it leaks a secret, it runs a destructive
command, or it burns a month of budget in one retry loop.

[Source on GitHub](https://github.com/rhrjgkrwk/agentguard) ·
[Landing page](https://rhrjgkrwk.github.io/agentguard/)

```bash
# straight from GitHub
pip install git+https://github.com/rhrjgkrwk/agentguard.git
agentguard init                  # writes ~/.agentguard/policy.json + wiring snippets
agentguard demo                  # 8 sample payloads, verdicts in your terminal

# or the wheel hosted on the project page (no account, no PyPI wait)
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.1.0-py3-none-any.whl
```

Works with Claude Code (PreToolUse hook), any MCP client (stdio proxy), and plain shell
scripts or CI (exit code 2 on a block).

---

## Why

| Incident | What AgentGuard does |
| --- | --- |
| Agent pastes a live `AKIA…` key into a commit or a tool call | `secret.aws_access_key_id` blocks the call, the audit log stores a masked excerpt and a hash |
| Agent runs `DROP TABLE customers;` "to clean up" | `sql.delete_no_where` blocks; a `WHERE`-scoped statement still passes |
| Agent pipes `.env` to a remote host | `cmd.pipe_secrets_net` blocks the shell call before it executes |
| Agent retries a 200k-token prompt 60 times overnight | token pricing per model, session/day budgets, hard cutoff at the limit (exit 2) |
| MCP server returns a customer's card number to the model | proxy redacts the PAN in `tools/call` results before the model reads it |

Every decision lands in `~/.agentguard/audit.jsonl`. No account, no network call, no cloud.

## Install

```bash
# from GitHub (source)
pip install git+https://github.com/rhrjgkrwk/agentguard.git

# from the hosted wheel (works today)
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.1.0-py3-none-any.whl

# inside a virtualenv
pip install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.1.0-py3-none-any.whl
```

Repository: [github.com/rhrjgkrwk/agentguard](https://github.com/rhrjgkrwk/agentguard) ·
Landing page: [rhrjgkrwk.github.io/agentguard](https://rhrjgkrwk.github.io/agentguard/)

Python 3.9+. No runtime dependencies (41 KB wheel). From a checkout: `pip install -e .`

`pipx install agentguard` / `pip install agentguard` from PyPI lands with the next release;
until then use the wheel URL above so the command you copy actually exists.

## The three protections

### 1. Secrets and PII (`secret.*`, `pii.*`)

56 detectors: AWS/OpenAI/Anthropic/GitHub/GitLab/Slack/Stripe/Google/npm/Hugging
Face/SendGrid/Twilio keys, PEM private keys, database URLs with inline passwords, Azure
account keys, bearer headers, JWTs, `.env` assignments, plus Korean RRN, card numbers
(Luhn-validated), IBAN (mod-97), SSN, phone, business number, email, and a Shannon-entropy
sweep for unnamed tokens.

Checksum validators run before a finding is reported, so `4111 1111 1111 1112` and
placeholder values like `your_api_key_here` do not page anyone.

```bash
agentguard scan .env --redact
echo "AKIAIOSFODNN7EXAMPLE" | agentguard scan -            # exit 2
agentguard scan src/ --json | jq '.findings[].rule_id'
```

### 2. Command and SQL firewall (`cmd.*`, `sql.*`)

Shell: `rm -rf /` and `$HOME`, `mkfs`, `dd` to a block device, `wipefs`, fork bombs,
`chmod -R 777 /`, `curl … | bash`, credential uploads (`--data-binary @.env`), `printenv |
nc`, reverse shells, `rm ~/.bash_history`, `git add .env`, force pushes, hard resets,
`terraform destroy -auto-approve`, `kubectl delete namespace`, `aws s3 rb --force`.

SQL: `DROP`, `TRUNCATE`, `DELETE`/`UPDATE` **without** `WHERE` (statement-scoped, so
`DELETE … WHERE id = 7` passes), `ALTER TABLE … DROP COLUMN`, `GRANT ALL`, `xp_cmdshell`,
`COPY … TO PROGRAM`, `LOAD_FILE`, `FLUSHALL`, `UNION SELECT`. String literals and comments
are masked before matching, so a quoted `'DROP TABLE x'` is not mistaken for a statement.

```bash
agentguard check -c "rm -rf /"                       # BLOCK, exit 2
agentguard check -s "DELETE FROM customers;"         # BLOCK, exit 2
agentguard run -- make deploy                        # checks, then executes
```

### 3. Token and spend circuit breaker

Per-model rates are a table in `rules.json` (editable in `policy.json`); the ledger sums
session and calendar-day spend and refuses the next call when a limit is reached.

```bash
agentguard spend charge --model claude-sonnet-4-5 --input 120000 --output 8000
agentguard spend budget --session 2 --daily 10
agentguard spend status --json
```

`charge` returns exit 2 once `session_usd` or `daily_usd` is exhausted, and records the
attempted call as `budget_block` without adding it to the totals.

## Claude Code

```bash
agentguard init --claude-settings ~/.claude/settings.json
```

merges this into your settings (backup written next to the file):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
        "hooks": [{ "type": "command", "command": "agentguard hook claude" }]
      }
    ]
  }
}
```

The hook reads the PreToolUse JSON on stdin, scans the tool's payload, writes the decision
to the audit log, and answers in Claude Code's language:

* block → `permissionDecision: "deny"` and **exit 2** (the reason is fed back to the model),
* warn → `permissionDecision: "ask"` by default (`policy.hook.warn_permission`),
* allow → no output, exit 0.

## MCP proxy

```bash
agentguard mcp --model claude-sonnet-4-5 -- npx -y @modelcontextprotocol/server-github
```

or in an MCP client config:

```json
{
  "mcpServers": {
    "github": {
      "command": "agentguard",
      "args": ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

Between client and server the proxy redacts secrets and PII in tool results, refuses
`tools/call` arguments that carry a block-level secret (JSON-RPC `-32003`), prices every
response, and terminates the connection's budget with `-32002` once it is spent.

## Policies

`~/.agentguard/policy.json` (created by `agentguard init`, mode 0600):

```json
{
  "strict_warn": false,
  "budgets": { "session_usd": 2, "daily_usd": 10, "warn_at": 0.75 },
  "hook": { "warn_permission": "ask" },
  "overrides": {
    "pii.email": { "action": "warn", "severity": "low" },
    "sql.union_select": { "action": "allow" }
  },
  "disabled": ["cmd.git_clean"],
  "allowlist": ["@example\\.(com|org)"],
  "extra_detectors": [],
  "pricing": { "models": { "my-self-hosted-70b": { "input": 0.2, "output": 0.6 } } }
}
```

* `overrides` — change `action` (allow/warn/block), `severity`, `mask`, or `message` per rule
* `allowlist` — regexes matched against the detected value; matching findings are dropped
* `extra_detectors` — your own regex rules, same shape as `rules.json`
* `pricing.models` — merged over the shipped table (which are starting points, not vendor quotes)
* `--policy path` on any command uses a different file

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | allowed (a `warn` still exits 0 unless `strict_warn`/`--strict-warn`) |
| 2 | blocked by a rule or by a spend budget |
| 1 | usage or runtime error |

`127` from `agentguard run` means the binary was not found.

## Rules

```bash
agentguard rules list --context sql
agentguard rules show sql.delete_no_where
agentguard rules list --json | jq length
```

All rules live in [`src/agentguard/data/rules.json`](src/agentguard/data/rules.json) and
are shared verbatim with the browser rule tester on the landing page, so what the demo
shows is what the CLI runs. `tests/test_parity.py` keeps 55 scenarios pinned to both.

## Layout

```
src/agentguard/
  engine.py        scan_text / check_command / check_sql / check_tool_use
  rules.py         rule loading, compilation, statement scoping
  validators.py    Luhn, Korean RRN, IBAN, placeholder suppression
  cost.py          pricing table + SpendGuard circuit breaker
  ledger.py        append-only audit.jsonl (0600, 8MB rotation)
  hook.py          Claude Code PreToolUse adapter
  mcp_proxy.py     JSON-RPC stdio proxy with redaction and budget
  cli.py           command line surface
  data/rules.json  the rules (single source of truth)
docs/              GitHub Pages landing page + interactive rule tester
examples/          ready-to-paste configs
tests/             376 tests (pytest)
```

## Limitations (honest list)

* Rules are regex + checksum heuristics, not an AST or a taint analysis. Obfuscated secrets
  (`base64`, string concatenation) can pass; treat it as a safety net, not a proof.
* Local only. There is no team dashboard, central policy push, or SSO yet — that is the paid
  layer being built.
* Token counts come from provider `usage` fields where present; the MCP proxy estimates
  (~4 chars/token) because MCP servers rarely report usage.
* Pricing defaults drift. Override `pricing.models` with your contract rates.
* Windows is untested (paths and shell parsing assume POSIX).

## License

MIT
