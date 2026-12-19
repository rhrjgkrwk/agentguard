# AgentGuard 0.3.0 — launch post drafts (ready to paste)

**Status: drafts only. Nothing has been posted to any community.** Post them manually from
the account you want associated with the project. All numbers below are measured from the
0.3.0 release (2026-12-19) and can be re-verified with the commands at the bottom.

Links used in every draft:

- Live page + demo video + browser tester: https://rhrjgkrwk.github.io/agentguard/
- Source (MIT): https://github.com/rhrjgkrwk/agentguard
- Wheel (hosted on GitHub Pages, no PyPI account needed yet):
  `pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.3.0-py3-none-any.whl`

Verified facts (use only these):

- 57 rules: 20 secret, 7 PII, 18 shell, 12 SQL (`rules.json` is the single source of truth
  for both the Python CLI and the in-browser tester).
- 442 automated tests pass (`pytest`), 146 Python↔JS parity cases with 0 mismatches,
  64 browser self-test cases.
- 0 runtime dependencies, Python 3.9+, 51 KB wheel, MIT.
- In-process engine decision: ~0.03 ms median (2,000 runs); CLI process wall time ~68 ms
  median from a fresh venv, including Python startup.
- Exit codes: 0 allowed, 2 blocked (by rule, spend budget, or `scan-diff`), 1 usage error.
- Audit log `~/.agentguard/audit.jsonl` (mode 0600): masked excerpt + SHA-256 payload hash,
  never the raw secret; local only, no account, no telemetry.
- 0.2.0 additions: `agentguard init --claude` (idempotent settings merge with backup,
  `--dry-run`, `--policy` project file), `agentguard scan-diff` (`--base`, `--staged`,
  `--stdin`), composite GitHub Action `uses: rhrjgkrwk/agentguard@main`, 47.5 s demo video.
- 0.3.0 additions: whole-repository audit `agentguard scan [PATH]` (grade A–F, `.gitignore`
  aware, `--format text|json|sarif|md`, SARIF 2.1.0 for GitHub Code Scanning, markdown audit
  report, `--fail-on block|warn|none`, fingerprint `--baseline`/`--write-baseline`),
  `scan-diff --format sarif|md`, `agentguard init --cursor` / `--target all` (wraps
  `.cursor/mcp.json` servers with a backup), MCP Registry metadata draft `server.json`.
- Not on PyPI or npm yet (wheel URL only). Windows is untested. Rules are regex + checksum
  heuristics, not an AST — say so if asked.

---

## 1. Show HN

**Title:** Show HN: AgentGuard – local guardrails for AI coding agents (secrets, rm -rf, spend)

**URL:** https://rhrjgkrwk.github.io/agentguard/

**Body:**

I kept watching coding agents do things I would never type in a terminal — `rm -rf /`,
`DELETE FROM customers;` with no WHERE, an `AKIA…` key pasted into a commit — and the
existing options were either a cloud SaaS that wants every prompt or a linter that only
looks at committed code after the fact.

AgentGuard is a zero-dependency Python CLI that sits in front of the tool call:

- **Claude Code hook** (`PreToolUse`): blocks with exit 2 and a reason the model can act
  on. Installed with one command: `agentguard init --claude` merges into your existing
  `~/.claude/settings.json`, keeps your other hooks, backs the file up, and never adds a
  duplicate hook on re-run (`--dry-run` previews it).
- **MCP proxy**: redacts secrets/PII in tool results and refuses tool arguments that carry a
  block-level secret.
- **Spend circuit breaker**: per-model pricing, session/day budgets in a local ledger, exit
  2 once the budget is spent.
- **PR diff scanner**: `agentguard scan-diff --base main` parses the diff, evaluates only
  the added lines, prints `file:line · rule id · masked match`, exit 2 on a block. There is
  a composite GitHub Action at the repo root (`uses: rhrjgkrwk/agentguard@main`) so a PR
  adding a secret or `DELETE FROM` fails CI before merge.
- **Whole-repo audit**: `agentguard scan .` walks the tree (honours `.gitignore`, skips
  `node_modules`, `dist`, `build`, `.venv`, binaries and >1 MB files), prints a grade A–F
  and masked findings, and exports SARIF 2.1.0 for GitHub Code Scanning (`--format sarif`)
  or a markdown report (`--format md`). A fingerprint baseline (`--write-baseline` /
  `--baseline`) ignores legacy debt so only new leaks fail CI.

Numbers: 57 rules (20 secret, 7 PII, 18 shell, 12 SQL), 442 tests, 0 runtime deps, 66 KB
wheel, MIT. The rule engine decides in ~0.03 ms; a full CLI invocation is ~68 ms including
Python startup. Nothing leaves the machine: the audit log is a local JSONL file (0600) with
masked excerpts and a SHA-256 of the payload — never the raw secret.

Honest limits: rules are regex + checksum heuristics (Luhn for cards, mod-11 Korean RRN,
mod-97 IBAN), not an AST or taint analysis, so obfuscated secrets can slip through.
`scan-diff` is line-oriented. Local only — no team dashboard yet. Windows untested. Not on
PyPI yet; the wheel is hosted on the page (66 KB, installs with `pipx install <url>`).

There is a 60-second demo and an in-browser tester that runs the same `rules.json` with the
same verdicts (146 cross-checked cases): https://rhrjgkrwk.github.io/agentguard/

Source: https://github.com/rhrjgkrwk/agentguard — happy to hear which rules are missing for
the tools you use.

---

## 2. Reddit — r/ClaudeAI

**Title:** I built a Claude Code PreToolUse hook that blocks secrets, `rm -rf` and `DROP TABLE` — one-command install, local-only (MIT)

**Body:**

Claude Code is great until it decides to "clean up" a staging DB or writes a live key into
a config file. I wanted a guard that runs before every tool call, learns nothing about my
code, and is one command to wire in — so I built AgentGuard (0.3.0, MIT).

**Wire it in (2 commands):**

```bash
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.3.0-py3-none-any.whl
agentguard init --claude
```

`init --claude` merges a `PreToolUse` hook into your existing `~/.claude/settings.json`:

- your other keys and hooks are preserved, the file is backed up to `settings.json.bak`
- running it twice does not duplicate the hook
- `agentguard init --claude --dry-run` prints the exact change without writing
- `agentguard init --policy` writes a committable `./.agentguard.json` project policy

**What the hook does on every `Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*` call:**

- scans the tool payload with 57 rules (20 secret, 7 PII, 18 shell, 12 SQL)
- block → `permissionDecision: "deny"` + exit 2 with a reason the model can act on
- warn → `permissionDecision: "ask"` by default (configurable in policy)
- allow → silent, exit 0
- every decision goes to `~/.agentguard/audit.jsonl` (0600) with a masked excerpt and a
  SHA-256 hash of the payload — the raw secret is never written

The engine decides in ~0.03 ms; a full CLI call is ~68 ms including Python startup.

**Also in 0.2.0–0.3.0:**

- `agentguard scan-diff --base main` — parses the diff, checks only the added lines
  (`--staged` / `--stdin` too), prints `file:line · rule id · masked match`, exit 2 on a
  block. Same rules as the hook.
- `agentguard scan .` — whole-repo audit with a grade A–F, SARIF 2.1.0 (`--format sarif`),
  markdown report (`--format md`) and a fingerprint baseline (`--write-baseline` /
  `--baseline`) so legacy debt does not block CI.
- `agentguard init --cursor` — wraps every stdio MCP server in `.cursor/mcp.json` behind
  the guard proxy (backup kept, idempotent; `--target all` does Claude Code + Cursor).
- GitHub Action `uses: rhrjgkrwk/agentguard@main` — fails the PR job with exit 2 when a
  secret, PII or destructive SQL/shell line is added.
- MCP proxy (`agentguard mcp -- npx -y <server>`) redacts secrets/PII in tool results and
  refuses tool args that carry a block-level secret.
- Spend breaker: session/day budgets in a local ledger, exit 2 at the limit.
- An in-browser tester that runs the same `rules.json` (64 self-test cases, 146 parity
  cases vs the Python engine, 0 mismatches).

Honest limits: regex + checksum heuristics (Luhn cards, Korean RRN checksum, IBAN mod-97,
placeholder suppression), not an AST — base64-encoded or string-concatenated secrets can
pass. `scan-diff` is line-oriented. 442 tests, 0 runtime deps, Python 3.9+, Windows untested.
Not on PyPI yet — the 66 KB wheel is hosted on the page.

Demo (47 s, sound off) and source: https://rhrjgkrwk.github.io/agentguard/ ·
https://github.com/rhrjgkrwk/agentguard

If your agent has broken something specific that a rule should catch, post the pattern and
I'll look at adding it (extra detectors can also be added in `policy.json`).

---

## 3. Reddit — r/mcp

**Title:** AgentGuard 0.3.0 — a stdio MCP proxy that redacts secrets/PII in tool results and blocks dangerous tool calls (zero deps, MIT)

**Body:**

If you run MCP servers behind a client (Claude Code, Cursor, anything that speaks stdio
JSON-RPC), the model sees whatever the server returns and can ask the server to do anything.
AgentGuard wraps the server process as a transparent stdio proxy:

```bash
# in the MCP client config: command = agentguard, args = [mcp, "--", <server...>]
agentguard mcp --model claude-sonnet-4-5 -- npx -y @modelcontextprotocol/server-github
```

**What the proxy does between client and server:**

- redacts secrets and PII in `tools/call` results before the model reads them (masked
  excerpt; configurable `--no-redact`)
- refuses `tools/call` whose arguments carry a block-level secret with JSON-RPC `-32003`
  (`--allow-secret-args` to opt out)
- prices each response with a per-model table and ends the connection's budget with
  `-32002` once a session/day limit is spent (`--no-budget` to opt out)
- appends every decision to `~/.agentguard/audit.jsonl` (0600): masked excerpt + SHA-256
  payload hash, never the raw secret

The same 57-rule engine (20 secret, 7 PII, 18 shell, 12 SQL — `rules.json`) also powers a
Claude Code `PreToolUse` hook (`agentguard init --claude`), a CLI (`agentguard check -c/-s/-t`,
exit 2 on block), a PR diff scanner (`agentguard scan-diff --base main`) plus a GitHub
Action (`uses: rhrjgkrwk/agentguard@main`), and a whole-repository audit
(`agentguard scan . --format sarif|md`) with Cursor MCP wrapping (`agentguard init --cursor`).

Numbers: 442 tests pass, 146 Python↔JS parity cases 0 mismatches, 0 runtime dependencies,
Python 3.9+, 51 KB wheel, MIT. Engine decision ~0.03 ms; full CLI call ~68 ms including
Python startup. Local only — no account, no network call, no telemetry.

Honest limits: regex + checksum heuristics, not an AST; obfuscated secrets can pass;
`scan-diff` is line-oriented; Windows untested; the proxy estimates tokens (~4 chars/token)
when a server does not report usage. Not on PyPI yet — installed from the hosted wheel:
`pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.3.0-py3-none-any.whl`.

60-second demo, browser rule tester, source:
https://rhrjgkrwk.github.io/agentguard/ · https://github.com/rhrjgkrwk/agentguard

Feedback welcome — especially which MCP servers' result shapes you'd want a rule for.

---

## Re-verify before posting

```bash
cd /workspace/projects/agentguard
python3 -m pytest                                   # 442 passed
python3 scripts/build_site.py --check               # docs/ in sync
python3 scripts/verify_site_engine.py               # 146 cases, 0 mismatches
curl -sI https://rhrjgkrwk.github.io/agentguard/ | head -1
curl -sI https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.3.0-py3-none-any.whl | head -1
gh run list -R rhrjgkrwk/agentguard --limit 3       # tests workflow on the 0.3.0 commit
```
