# AgentGuard 0.7.0 — launch post drafts (ready to paste)

**Status: drafts only. Nothing has been posted to any community.** Post them manually from
the account you want associated with the project. All numbers below are measured from the
0.7.0 release (2026-12-23) and can be re-verified with the commands at the bottom.

Links used in every draft:

- Live page + demo video + browser tester: https://rhrjgkrwk.github.io/agentguard/
- Source (MIT): https://github.com/rhrjgkrwk/agentguard
- Wheel (hosted on GitHub Pages, no PyPI account needed yet):
  `pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl`

Verified facts (use only these):

- 57 rules: 20 secret, 7 PII, 18 shell, 12 SQL (`rules.json` is the single source of truth
  for both the Python CLI and the in-browser tester).
- 547 automated tests pass (`pytest`), 146 Python↔JS parity cases with 0 mismatches,
  64 browser self-test cases.
- 0 runtime dependencies, Python 3.9+, 113 KB wheel, MIT.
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
- 0.4.0 additions: audit/compliance report `agentguard report [--log PATH] [--since 7d|30d|YYYY-MM-DD|all]`
  (`[--scan-json PATH] [--format text|md|html|json] [--out PATH]`) — KPI cards, rule
  ranking, masked recent blocks, SpendGuard token/cost totals and budget burn; a
  single-file dark-mode HTML export with zero JS/CDN and a `#pricing` CTA; empty/missing log
  is a clean empty-state report with exit 0. Four policy presets `balanced`, `strict`,
  `ci-only`, `fintech-kr` via `agentguard policy list|show|init|validate` (validation checks
  JSON keys, rule ids, actions/severities, SpendGuard budgets, regexes; exit 1 on errors);
  `fintech-kr` blocks every secret/SQL rule plus KR RRN, card, business number, phone and a
  new `pii.kr_bank_account` extra detector. `agentguard init --github-action`
  (`--target claude|cursor|github-action|all`, `--workflow-path`, idempotent, backup on
  `--force`) writes `.github/workflows/agentguard.yml` (`mode: scan`, `summary: 'true'`),
  and `init --policy --preset <name>` starts a project policy from a preset. GitHub Action
  v0.4.0 adds `mode` (`diff` default | `scan`), `scan-path`, `format`, `baseline`,
  `fail-on`, `sarif-output` and `summary` (default `true` → markdown grade/block card in
  `$GITHUB_STEP_SUMMARY` on passing and failing runs).
- 0.5.0 additions: `agentguard doctor [--json]` — seven checks (versions; Claude Code
  `PreToolUse` hook in `~/.claude/settings.json`; Cursor `.cursor/mcp.json` wrapping; policy
  file + `policy validate`; `~/.agentguard/audit.jsonl` writable + event count;
  `.github/workflows/agentguard.yml` action pin; SpendGuard budgets `session_usd` /
  `daily_usd`), each `[PASS]` / `[WARN]` / `[FAIL]` with a fix command, exit 1 when any
  check FAILs. Pre-commit ecosystem: standard `.pre-commit-hooks.yaml` at the repo root
  (`agentguard-staged` → `agentguard scan-diff --staged`, `pass_filenames: false`,
  `always_run: true`; `agentguard-policy` → `agentguard policy validate`,
  `files: ^\.agentguard\.json$`; both `language: python`) and `agentguard init
  --pre-commit` / `--target pre-commit|all` safe merge into `.pre-commit-config.yaml`
  (keeps every other repo and hook, `.bak` backup, `--dry-run`, idempotent). The
  `init --github-action` template now pins `uses: rhrjgkrwk/agentguard@v0.5.0` instead of
  `@main` and adds a `Validate .agentguard.json policy` step that runs `agentguard policy
  validate .agentguard.json` automatically when the repo has a committed policy.
- 0.6.0 additions: `agentguard doctor --fix [--dry-run]` auto-repairs the reversible WARN
  checks — Claude `PreToolUse` hook merge, Cursor `.cursor/mcp.json` wrapping, `balanced`
  policy file (`./.agentguard.json`), GitHub Actions workflow template or `@v0.6.0` tag pin
  (`@main` / older tag → `@v0.6.0`), `.pre-commit-config.yaml` merge — each with a `.bak`
  backup; FAIL checks (broken JSON, invalid policy, unwritable audit log) are never
  overwritten and are listed as skipped with the reason + manual command; checks are re-run
  and the output shows the before → after summary; `--json` adds `before`, `after`,
  `fixes_applied` and `fixes_skipped`. New eighth doctor check `pre_commit`
  (`.pre-commit-config.yaml` references `rhrjgkrwk/agentguard`). Multi-agent onboarding:
  `agentguard init --windsurf` (`~/.codeium/windsurf/mcp_config.json`), `--gemini`
  (`~/.gemini/settings.json`) wrap standard `mcpServers` stdio servers through
  `agentguard mcp --` (other keys/`env`/`cwd` kept, `.bak` backup, idempotent), `--codex`
  reads `~/.codex/config.toml` `[mcp_servers.*]` (`tomllib` on 3.11+, pure-Python scanner
  on 3.9/3.10) and prints wrapped TOML snippets without rewriting the file; `--windsurf-path`,
  `--gemini-path`, `--codex-path` override paths; `--target all` now covers Claude Code,
  Cursor, Windsurf, Gemini CLI, Codex CLI, the GitHub Action and pre-commit.
- 0.7.0 additions: `agentguard doctor` now checks 11 things — adds `windsurf_mcp`
  (`~/.codeium/windsurf/mcp_config.json`), `gemini_mcp` (`~/.gemini/settings.json`) and
  `codex_mcp` (`~/.codex/config.toml` `[mcp_servers.*]`); missing file = PASS (“not
  installed / no config”), url-only = PASS, unwrapped stdio = WARN + fix command, broken
  JSON/TOML = FAIL (never overwritten). `doctor --fix` wraps Windsurf and Gemini CLI with
  `.bak` backups (idempotent, `--dry-run` writes 0 files); Codex WARN stays skipped with
  `manual: agentguard init --codex --codex-write` unless `doctor --fix --codex-write` is
  passed. New `agentguard init --codex --codex-write` (alias `--write`): safely rewrites
  only single-line `command`/`args` lines of unwrapped `[mcp_servers.<name>]` tables to
  `agentguard mcp -- <cmd> <args...>`, keeping comments, blank lines, `env`/`cwd`
  sub-tables and other tables; multi-line arrays, inline tables and servers defined
  outside their own table are left untouched with the reason + snippet; `config.toml.bak`
  backup, re-parsed and compared before an atomic replace, `--dry-run` prints the diff,
  idempotent; read-only `init --codex` scan stays the default.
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
- **Audit report** (0.4.0): `agentguard report --format html --out audit-report.html` reads
  `~/.agentguard/audit.jsonl` and produces one self-contained dark-mode report (KPI cards,
  rule ranking, masked recent blocks, SpendGuard budget burn) with no CDN or JavaScript;
  `--format md|json` for PRs/Slack, `--since 7d|30d|YYYY-MM-DD|all`, and `--scan-json` to
  merge the repo grade.
- **Policy presets** (0.4.0): `agentguard policy init --preset balanced|strict|ci-only|fintech-kr`
  writes a committable `.agentguard.json`; `agentguard policy validate` checks it (rule ids,
  actions, SpendGuard budgets, regexes). The `fintech-kr` profile blocks Korean RRN, card,
  business number, phone and bank account numbers.
- **GitHub Action**: `mode: diff|scan`, `scan-path`, `format`, `baseline`,
  `fail-on`, `sarif-output`, and `summary: 'true'` (default) writes a markdown grade/block
  card into `$GITHUB_STEP_SUMMARY`; `agentguard init --github-action` generates the workflow
  pinned to `uses: rhrjgkrwk/agentguard@v0.7.0`, with an automatic
  `agentguard policy validate .agentguard.json` step when the repo carries a policy file.
- **Environment doctor** (0.5.0): `agentguard doctor` checks the seven things that go
  wrong — versions, Claude Code hook, Cursor MCP wrapping, policy + `policy validate`,
  audit log writable + event count, workflow action pin, SpendGuard budgets — prints
  `[PASS]` / `[WARN]` / `[FAIL]` with the exact fix command, exits 1 on any FAIL, and has
  `--json` for scripts.
- **pre-commit hooks** (0.5.0): `.pre-commit-hooks.yaml` ships `agentguard-staged`
  (`agentguard scan-diff --staged`, exit 2 blocks the commit) and `agentguard-policy`
  (`agentguard policy validate` when `.agentguard.json` changes); `agentguard init
  --pre-commit` merges them into your existing `.pre-commit-config.yaml` (backup kept,
  idempotent, `--dry-run`).
- **Doctor auto-repair** (0.6.0): `agentguard doctor --fix` repairs the WARN checks it can
  (Claude hook, Cursor wrapping, `balanced` policy file, workflow template or `@v0.6.0` tag
  pin, pre-commit merge) with `.bak` backups, re-runs the checks and prints before → after;
  broken JSON or an invalid policy is never overwritten (`--dry-run` writes 0 files, `--json`
  adds `fixes_applied` / `fixes_skipped` / `before` / `after`). `pre-commit` is now the
  eighth check.
- **More agents** (0.6.0): `agentguard init --windsurf` and `--gemini` wrap standard
  `mcpServers` stdio servers in `~/.codeium/windsurf/mcp_config.json` and
  `~/.gemini/settings.json`; `agentguard init --codex` scans `~/.codex/config.toml`
  `[mcp_servers.*]` and prints wrapped TOML snippets without rewriting your TOML;
  `agentguard init --target all` covers all five agents plus the Action and pre-commit.
- **Doctor 11 checks + Codex in-place wrap** (0.7.0): `agentguard doctor` adds Windsurf,
  Gemini CLI and Codex CLI config checks (missing file = PASS “not installed / no config”,
  unwrapped stdio = WARN + fix, broken JSON/TOML = FAIL); `--fix` wraps Windsurf/Gemini
  MCP configs with `.bak` backups and leaves Codex untouched unless `--codex-write` is
  passed. `agentguard init --codex --codex-write` rewrites only the `command`/`args`
  lines of unwrapped `[mcp_servers.<name>]` tables in `~/.codex/config.toml`, keeps
  comments and `env`/`cwd` tables, re-parses and verifies before an atomic replace, and
  skips multi-line arrays / inline tables with a reason and manual snippet.

Numbers: 57 rules (20 secret, 7 PII, 18 shell, 12 SQL), 547 tests, 0 runtime deps, 113 KB
wheel, MIT. The rule engine decides in ~0.03 ms; a full CLI invocation is ~68 ms including
Python startup. Nothing leaves the machine: the audit log is a local JSONL file (0600) with
masked excerpts and a SHA-256 of the payload — never the raw secret.

Honest limits: rules are regex + checksum heuristics (Luhn for cards, mod-11 Korean RRN,
mod-97 IBAN), not an AST or taint analysis, so obfuscated secrets can slip through.
`scan-diff` is line-oriented. Local only — no team dashboard yet. Windows untested. Not on
PyPI yet; the wheel is hosted on the page (113 KB, installs with `pipx install <url>`).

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
code, and is one command to wire in — so I built AgentGuard (0.7.0, MIT).

**Wire it in (2 commands):**

```bash
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl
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

**Also in 0.2.0–0.7.0:**

- `agentguard scan-diff --base main` — parses the diff, checks only the added lines
  (`--staged` / `--stdin` too), prints `file:line · rule id · masked match`, exit 2 on a
  block. Same rules as the hook.
- `agentguard scan .` — whole-repo audit with a grade A–F, SARIF 2.1.0 (`--format sarif`),
  markdown report (`--format md`) and a fingerprint baseline (`--write-baseline` /
  `--baseline`) so legacy debt does not block CI.
- `agentguard init --cursor` — wraps every stdio MCP server in `.cursor/mcp.json` behind
  the guard proxy (backup kept, idempotent; `--target all` does Claude Code + Cursor).
- GitHub Action `uses: rhrjgkrwk/agentguard@v0.7.0` — fails the PR job with exit 2 when a
  secret, PII or destructive SQL/shell line is added.
- MCP proxy (`agentguard mcp -- npx -y <server>`) redacts secrets/PII in tool results and
  refuses tool args that carry a block-level secret.
- Spend breaker: session/day budgets in a local ledger, exit 2 at the limit.
- An in-browser tester that runs the same `rules.json` (64 self-test cases, 146 parity
  cases vs the Python engine, 0 mismatches).
- **0.4.0 audit report**: `agentguard report --format html --out audit-report.html` turns
  `~/.agentguard/audit.jsonl` into one self-contained dark-mode HTML report (KPI cards,
  rule ranking, masked recent blocks, SpendGuard spend/budget burn) — no CDN, no JS;
  `--format md|json`, `--since 7d|30d|YYYY-MM-DD|all`, `--scan-json` to merge the repo grade.
- **0.4.0 policy presets**: `agentguard policy init --preset balanced|strict|ci-only|fintech-kr`
  and `agentguard policy validate` — a `fintech-kr` profile that blocks Korean RRN, card,
  business number, phone and bank account numbers, and a `ci-only` profile that keeps only
  block-level secrets/fatal SQL for PR gates.
- **0.4.0 GitHub Action**: `mode: diff|scan`, `format`, `baseline`, `fail-on`,
  `sarif-output`, and `summary: 'true'` (default) posts a markdown grade/block card to the
  job's Step Summary; `agentguard init --github-action` writes the workflow (pinned to
  `rhrjgkrwk/agentguard@v0.7.0`).
- **0.5.0 doctor (now 11 checks + `--fix`)**:  `agentguard doctor` checks hook, Cursor,
  policy, audit log, workflow pin, pre-commit config and budgets in one command —
  `[PASS]`/`[WARN]`/`[FAIL]` + the fix command, exit 1 on any FAIL, `--json` for scripts;
  `--fix` repairs the WARN checks with `.bak` backups and shows before → after.
- **0.5.0 pre-commit**: `.pre-commit-hooks.yaml` + `agentguard init --pre-commit` — scan
  staged lines on every commit (`agentguard-staged`) and validate `.agentguard.json` when it
  changes (`agentguard-policy`); merges into your existing config with a backup.
- **0.6.0 doctor --fix**: `agentguard doctor --fix` auto-repairs WARN checks (Claude hook,
  Cursor wrap, balanced policy, workflow `@v0.6.0` pin, pre-commit merge) with `.bak`
  backups, re-checks and prints before → after; FAILs (broken JSON, invalid policy) are
  never touched; `--dry-run` writes nothing. `pre-commit` is the eighth check.
- **0.6.0 agents**: `agentguard init --windsurf` / `--gemini` wrap `mcpServers` stdio
  servers in `~/.codeium/windsurf/mcp_config.json` and `~/.gemini/settings.json`;
  `--codex` scans `~/.codex/config.toml` `[mcp_servers.*]` and prints wrapped TOML snippets
  (read-only); `--target all` covers Claude Code, Cursor, Windsurf, Gemini CLI, Codex CLI,
  the GitHub Action and pre-commit.
- **0.7.0 doctor 11 checks + Codex wrap**: `agentguard doctor` now also checks Windsurf
  (`~/.codeium/windsurf/mcp_config.json`), Gemini CLI (`~/.gemini/settings.json`) and
  Codex CLI (`~/.codex/config.toml`) wrapping — 11 checks total; `--fix` wraps
  Windsurf/Gemini MCP configs with `.bak` backups. `agentguard init --codex
  --codex-write` safely wraps unwrapped single-line `command`/`args` in `[mcp_servers.*]`
  in place (comments and `env` sub-tables kept, re-parsed + verified, `config.toml.bak`,
  idempotent, `--dry-run` diff); multi-line arrays are skipped with a snippet.

Honest limits: regex + checksum heuristics (Luhn cards, Korean RRN checksum, IBAN mod-97,
placeholder suppression), not an AST — base64-encoded or string-concatenated secrets can
pass. `scan-diff` is line-oriented. 547 tests, 0 runtime deps, Python 3.9+, Windows untested.
Not on PyPI yet — the 113 KB wheel is hosted on the page.

Demo (47 s, sound off) and source: https://rhrjgkrwk.github.io/agentguard/ ·
https://github.com/rhrjgkrwk/agentguard

If your agent has broken something specific that a rule should catch, post the pattern and
I'll look at adding it (extra detectors can also be added in `policy.json`).

---

## 3. Reddit — r/mcp

**Title:** AgentGuard 0.7.0 — a stdio MCP proxy that redacts secrets/PII in tool results and blocks dangerous tool calls (zero deps, MIT)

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
Action (`uses: rhrjgkrwk/agentguard@v0.7.0`), and a whole-repository audit
(`agentguard scan . --format sarif|md`) with Cursor MCP wrapping (`agentguard init --cursor`).
0.4.0 adds `agentguard report` (audit/compliance report — md/JSON or one self-contained dark
HTML file — from the local `~/.agentguard/audit.jsonl`), policy presets
(`agentguard policy init --preset balanced|strict|ci-only|fintech-kr`, with
`policy validate`), and GitHub Action v0.4.0 (`mode: diff|scan`, `baseline`, `fail-on`,
`sarif-output`, and a `$GITHUB_STEP_SUMMARY` grade card). 0.5.0 adds `agentguard doctor`
(one-command diagnosis of hook, Cursor, policy, audit log, CI pin and budgets, `--json`),
pre-commit hooks (`agentguard-staged`, `agentguard-policy`) via `agentguard init
--pre-commit`, and pins the GitHub Action template to `@v0.7.0` with an automatic
`policy validate` step. 0.6.0 adds `agentguard doctor --fix` (auto-repairs WARN checks with
`.bak` backups, re-checks, before → after; FAILs never overwritten) with `pre-commit` as the
eighth check, plus multi-agent onboarding: `agentguard init --windsurf` / `--gemini` wrap
`mcpServers` stdio servers (`~/.codeium/windsurf/mcp_config.json`, `~/.gemini/settings.json`)
and `agentguard init --codex` scans `~/.codex/config.toml` `[mcp_servers.*]` and prints
wrapped TOML snippets (read-only). `agentguard init --target all` covers Claude Code, Cursor,
Windsurf, Gemini CLI, Codex CLI, the GitHub Action and pre-commit. 0.7.0 grows the doctor
to 11 checks (Windsurf, Gemini CLI and Codex CLI configs) and adds safe in-place Codex
TOML wrapping: `agentguard init --codex --codex-write` rewrites only the `command`/`args`
lines of unwrapped `[mcp_servers.<name>]` tables, keeps comments and `env`/`cwd`
sub-tables, re-parses and compares before an atomic replace, and leaves multi-line
arrays / inline tables untouched with a manual snippet.

Numbers: 547 tests pass, 146 Python↔JS parity cases 0 mismatches, 0 runtime dependencies,
Python 3.9+, 113 KB wheel, MIT. Engine decision ~0.03 ms; full CLI call ~68 ms including
Python startup. Local only — no account, no network call, no telemetry.

Honest limits: regex + checksum heuristics, not an AST; obfuscated secrets can pass;
`scan-diff` is line-oriented; Windows untested; the proxy estimates tokens (~4 chars/token)
when a server does not report usage. Not on PyPI yet — installed from the hosted wheel:
`pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl`.

60-second demo, browser rule tester, source:
https://rhrjgkrwk.github.io/agentguard/ · https://github.com/rhrjgkrwk/agentguard

Feedback welcome — especially which MCP servers' result shapes you'd want a rule for.

---

## Re-verify before posting

```bash
cd /workspace/projects/agentguard
python3 -m pytest                                   # 547 passed
python3 scripts/build_site.py --check               # docs/ in sync
python3 scripts/verify_site_engine.py               # 146 cases, 0 mismatches
curl -sI https://rhrjgkrwk.github.io/agentguard/ | head -1
curl -sI https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl | head -1
gh run list -R rhrjgkrwk/agentguard --limit 3       # tests workflow on the 0.7.0 commit
```
