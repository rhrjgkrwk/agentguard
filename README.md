# AgentGuard

<!-- mcp-name: io.github.rhrjgkrwk/agentguard -->

**Runtime guardrails for AI coding agents.** One zero-dependency Python CLI that stops the
three ways an autonomous agent hurts a team: it leaks a secret, it runs a destructive
command, or it burns a month of budget in one retry loop. v0.3.0 adds a whole-repository
audit (`agentguard scan [PATH]`) with an A–F grade, SARIF 2.1.0 for GitHub Code Scanning,
a markdown report, a fingerprint baseline, and one-command Cursor MCP wrapping.

[Source on GitHub](https://github.com/rhrjgkrwk/agentguard) ·
[Landing page](https://rhrjgkrwk.github.io/agentguard/) ·
[60-second demo](https://rhrjgkrwk.github.io/agentguard/#video)

```bash
# wheel hosted on the project page (no account, no PyPI wait)
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.3.0-py3-none-any.whl

agentguard scan . --format md    # full repository audit: grade A-F + findings, paste into a PR/issue
agentguard scan . --format sarif > agentguard.sarif   # GitHub Code Scanning (Security tab)
agentguard init --claude         # writes ~/.agentguard/policy.json + merges the Claude Code hook
agentguard init --cursor         # wraps every stdio server in .cursor/mcp.json with `agentguard mcp`
agentguard demo                  # 8 sample payloads, verdicts in your terminal
agentguard scan-diff --base main # gate only the lines a pull request adds
```

Works with Claude Code (PreToolUse hook), Cursor (`.cursor/mcp.json`), any MCP client (stdio
proxy), GitHub Actions (`uses: rhrjgkrwk/agentguard@main`), and plain shell scripts or CI
(exit code 2 on a block).

---

## 60-second demo

[![AgentGuard 60-second demo](docs/assets/demo-poster.jpg)](https://rhrjgkrwk.github.io/agentguard/#video)

<video controls src="https://rhrjgkrwk.github.io/agentguard/assets/demo.mp4" poster="https://rhrjgkrwk.github.io/agentguard/assets/demo-poster.jpg" width="720"></video>

The clip walks through the three incidents (`rm -rf /`, `DROP TABLE`, an AWS key committed),
`pipx install` + `agentguard init --claude`, the hook denying a tool call with exit 2
(0.03 ms engine decision, ~68 ms CLI wall time including Python startup) with the entry
written to `~/.agentguard/audit.jsonl`, the GitHub Action failing a pull request via
`scan-diff`, and the live URL. Also at
[`docs/assets/demo.mp4`](docs/assets/demo.mp4) (1280×720, 30 fps, 47.5 s, 0.7 MB).

## What's new in 0.3.0

| Feature | What it does |
| --- | --- |
| `agentguard scan [PATH]` | Full repository audit: walks `.` (or any path), honours `.gitignore`, skips `.git`, `node_modules`, `dist`, `build`, `__pycache__`, `.venv`, binary and >1 MB files, and scans every line with the same 57 rules. Prints an A–F grade (100-point score), severity distribution and masked findings |
| `--format text\|json\|sarif\|md` | `sarif`: standard SARIF 2.1.0 for GitHub Code Scanning (rule metadata, `error`/`warning` levels, masked snippet, `physicalLocation` URI + `startLine`, `partialFingerprints`). `md`: paste-ready markdown audit report with grade, severity table, findings table and Pro/Team link. `json`: machine-readable summary |
| Baseline | `--write-baseline PATH` snapshots finding fingerprints (file + rule + line-content hash); `--baseline PATH` ignores that legacy debt so only new leaks fail the run. Moving a line keeps the fingerprint; editing the line or rotating the key does not |
| `--fail-on block\|warn\|none` | Default `block` (exit 2 on a block finding); `warn` also fails on warn; `none` reports only |
| `agentguard init --cursor` / `--target all` | Wraps every stdio MCP server in `.cursor/mcp.json` as `agentguard mcp -- <original command> <args...>`, preserves `env` and other keys, backs the file up to `mcp.json.bak`, never wraps twice, leaves remote (url-only) servers alone, supports `--dry-run` and `--cursor-path` |
| `scan-diff --format sarif\|md` | The PR diff scanner now emits the same SARIF/markdown reports for added lines |
| Metadata | `server.json` (MCP Registry standard metadata draft, `io.github.rhrjgkrwk/agentguard`), richer `pyproject.toml` keywords/classifiers |

0.2.0 shipped `agentguard init --claude`, `agentguard scan-diff`, the composite GitHub
Action and the 47.5 s demo video — all still here and unchanged.

## Why

| Incident | What AgentGuard does |
| --- | --- |
| Agent pastes a live `AKIA…` key into a commit or a tool call | `secret.aws_access_key_id` blocks the call, the audit log stores a masked excerpt and a hash |
| Agent runs `DROP TABLE customers;` "to clean up" | `sql.delete_no_where` blocks; a `WHERE`-scoped statement still passes |
| Agent pipes `.env` to a remote host | `cmd.pipe_secrets_net` blocks the shell call before it executes |
| Agent retries a 200k-token prompt 60 times overnight | token pricing per model, session/day budgets, hard cutoff at the limit (exit 2) |
| MCP server returns a customer's card number to the model | proxy redacts the PAN in `tools/call` results before the model reads it |
| Agent's PR adds a Stripe key or `DELETE FROM customers;` | `agentguard scan-diff` (CLI or GitHub Action) fails with exit 2 before merge |

Every decision lands in `~/.agentguard/audit.jsonl`. No account, no network call, no cloud.

## Install

```bash
# from GitHub (source)
pip install git+https://github.com/rhrjgkrwk/agentguard.git

# from the hosted wheel (works today)
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.3.0-py3-none-any.whl

# inside a virtualenv
pip install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.3.0-py3-none-any.whl
```

Repository: [github.com/rhrjgkrwk/agentguard](https://github.com/rhrjgkrwk/agentguard) ·
Landing page: [rhrjgkrwk.github.io/agentguard](https://rhrjgkrwk.github.io/agentguard/)

Python 3.9+. No runtime dependencies (66 KB wheel). From a checkout: `pip install -e .`

`pipx install agentguard` / `pip install agentguard` from PyPI lands with the next release;
until then use the wheel URL above so the command you copy actually exists. `server.json`
carries draft metadata for the MCP Registry (`io.github.rhrjgkrwk/agentguard`); publishing it
needs the PyPI release first.

## One-command onboarding: `agentguard init`

```bash
agentguard init --claude                  # policy + hook merged into ~/.claude/settings.json
agentguard init --claude --dry-run        # print exactly what would change, write nothing
agentguard init --claude --settings-path ~/.claude/settings.json
agentguard init --policy                  # also write a committable ./.agentguard.json
```

```
agentguard init
  [ok]    policy written: ~/.agentguard/policy.json
  [ok]    Claude Code hook merged into ~/.claude/settings.json (1 added · 1 existing entries kept · backup: /home/you/.claude/settings.json.bak)
```

* **Existing settings are preserved.** Every other key and every existing `PreToolUse` /
  `PostToolUse` entry stays as it was; the file is copied to `settings.json.bak` before the
  write. Unreadable JSON is backed up instead of overwritten.
* **Idempotent.** A second run detects `agentguard hook claude` and reports
  `already present` — no duplicate hook.
* **`--dry-run`** prints the plan and the exact hook JSON, and writes nothing.
* **`--policy`** writes a starter `./.agentguard.json` project policy (commit it). When
  present, the CLI auto-loads it ahead of `~/.agentguard/policy.json`.
* Settings path defaults to `$CLAUDE_CONFIG_DIR/settings.json` when that env var is set,
  otherwise `~/.claude/settings.json`. `--claude-settings PATH` is kept as a 0.1.x alias.
* Plain `agentguard init` without `--claude` still writes the starter policy and prints the
  wiring snippets.

### Cursor (`.cursor/mcp.json`)

```bash
agentguard init --cursor                 # wrap every stdio MCP server in ./.cursor/mcp.json
agentguard init --cursor --dry-run       # show the resulting JSON, write nothing
agentguard init --cursor --cursor-path ~/work/app/.cursor/mcp.json
agentguard init --target all             # Claude Code hook + Cursor MCP config in one go
```

Cursor's `mcpServers` entries are rewritten to run behind the guard proxy, keeping `env`,
`cwd` and any other keys:

```json
{
  "mcpServers": {
    "github": {
      "command": "agentguard",
      "args": ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_TOKEN": "${env:GITHUB_TOKEN}" }
    }
  }
}
```

* Existing servers and top-level keys are preserved; the file is backed up to `mcp.json.bak`
  before it changes; unreadable JSON is backed up and replaced.
* Idempotent: entries that already start with `agentguard mcp` are left alone.
* Remote (`url`-only) servers and entries without a `command` cannot go through a stdio proxy
  and are left untouched with a note.
* A missing file is created with an empty `mcpServers` object plus the wrapping hint; see
  [`examples/cursor-mcp.json`](examples/cursor-mcp.json).

## Whole-repository audit: `agentguard scan [PATH]`

```bash
agentguard scan .                          # terminal summary, grade A-F, exit 2 on a block
agentguard scan src/ --format json         # machine-readable report
agentguard scan . --format sarif > agentguard.sarif   # GitHub Code Scanning (SARIF 2.1.0)
agentguard scan . --format md > AGENTGUARD_AUDIT.md   # markdown report for a PR / issue / Slack
agentguard scan . --fail-on warn           # block OR warn fails the run
agentguard scan . --write-baseline .agentguard-baseline.json   # accept legacy debt once (exit 0)
agentguard scan . --baseline .agentguard-baseline.json         # then fail only on new leaks
```

```
AgentGuard 0.3.0 · repository scan
root: . · 4 files scanned · 3 skipped (excluded-dir 2, gitignore 1) · 6 lines · 2 ms
GRADE C (60/100) · BLOCK · 2 finding(s) (2 block, 0 warn) · exit 2
  BLOCK src/config.py:1  [secret.aws_access_key_id] critical/block  AKIA…MPLE  AWS access key ID
  BLOCK src/mig.sql:1  [sql.delete_no_where] high/block  DELETE FROM  Deletes every row in the table
```

* **What is skipped:** `.git`, `node_modules`, `dist`, `build`, `__pycache__`, `.venv`, `venv`,
  `target`, caches and IDE folders; every path matched by any `.gitignore` in the tree
  (last matching rule wins, `!negation` supported); binary files (extension list + NUL
  probe); files larger than 1 MB. Skipped counts are printed per reason.
* **Formats:** `--format text` (default), `json`, `sarif` (SARIF 2.1.0: rule metadata,
  `error` for block / `warning` for warn, masked snippet, `physicalLocation` URI + `startLine`,
  `partialFingerprints.agentguard/v1` for dedupe in GitHub Code Scanning), `md` (grade,
  severity distribution, findings table, next steps and a Pro/Team early-access link).
  `--json` is kept as an alias of `--format json` for directory scans.
* **Grade:** starts at 100; block penalties are critical 25 / high 15 / medium 8 / low 4,
  warn penalties 8 / 5 / 3 / 1; A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below that.
* **Baseline:** fingerprints are `sha256(file | rule id | normalized line)[:16]`. Moving a
  flagged line keeps the fingerprint; editing the line or rotating the secret produces a new
  one, so legacy debt stays quiet while new leaks still fail with exit 2. `--write-baseline`
  merges with an existing baseline and exits 0.
* **Exit codes:** `--fail-on block` (default) exits 2 on a block; `--fail-on warn` also on
  warn; `--fail-on none` never fails. A missing path or baseline exits 1.
* **Backward compatible:** a single file path without the new flags, or piped stdin, still
  runs the single-input scan with `--context`, `--redact`, `--json` and `--strict-warn`
  exactly as in 0.1/0.2. In a terminal, bare `agentguard scan` audits `.`.

## PR diff scanner: `agentguard scan-diff`

```bash
agentguard scan-diff                  # working tree vs index (git diff)
agentguard scan-diff --staged         # git diff --cached
agentguard scan-diff --base main      # commits on this branch since the merge-base with main
git diff | agentguard scan-diff --stdin
```

```
BLOCK  exit=2  added=2  files=2
  BLOCK db/migrate.sql:2  [sql.delete_no_where] high/block  DELETE FROM  Deletes every row in the table
  WARN  src/config.py:3   [secret.env_plaintext] medium/warn  STRIPE…J9k"  Plaintext secret in a .env style assignment
  BLOCK src/config.py:3   [secret.stripe_key] critical/block  sk_liv…nJ9k  Stripe secret or restricted key

3 finding(s) · 2 block · 1 warn · exit 2
```

* Only `+` lines are evaluated; removed lines, context lines and file headers are ignored.
  Hunk line counts are tracked, so content that starts with `+++` is still content.
* Each added line is checked in the text, shell and SQL contexts of the same engine (file
  suffix `.sql` / `.sh` sets the primary context), so a secret, a `DELETE` without `WHERE`
  or an `rm -rf /` is caught wherever it lands.
* Secrets and PII are printed masked (`AKIA…MPLE`, `sk_liv…nJ9k`); the raw value never
  reaches stdout or the audit log (which stores a SHA-256 payload hash).
* `--json` returns `{decision, exit_code, added_lines, files, findings[]}` (each finding also
  carries a `fingerprint`).
* `--format sarif` emits SARIF 2.1.0 for GitHub Code Scanning; `--format md` emits the same
  markdown audit report for the added lines (`--json` = `--format json`).
* Warn-level findings exit 0 unless `--strict-warn` (or `strict_warn` in policy) is set.
* `--base REF` uses `git diff REF...HEAD` (merge-base aware) and falls back to `REF..HEAD`
  on shallow checkouts where a merge-base cannot be computed.

## GitHub Action

```yaml
# .github/workflows/agentguard.yml
name: agentguard
on: [pull_request, push]
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: rhrjgkrwk/agentguard@main
        # with:
        #   base: ${{ github.event.pull_request.base.sha }}
        #   strict-warn: 'true'
        #   args: '--json'
```

`action.yml` at the repository root is a composite action:

* installs Python (`actions/setup-python`), then installs the CLI from the action's own
  pinned commit (`pip install ${{ github.action_path }}`),
* auto-detects the base: the PR base branch on `pull_request`, the previous commit
  (`github.event.before`) on `push`, `HEAD~1` when available, or the initial commit
  (`git show HEAD | agentguard scan-diff --stdin`),
* runs `agentguard scan-diff --base <resolved>` — exit code 2 fails the job,
* exposes the `exit-code` output.

Inputs: `base`, `python-version` (default 3.11), `strict-warn`, `args`.
A copy-ready workflow lives in [`examples/agentguard-action.yml`](examples/agentguard-action.yml).

## The three protections

### 1. Secrets and PII (`secret.*`, `pii.*`)

27 secret and PII rules (of the 57 in `rules.json`): AWS/OpenAI/Anthropic/GitHub/GitLab/
Slack/Stripe/Google/npm/Hugging Face/SendGrid/Twilio keys, PEM private keys, database URLs
with inline passwords, Azure account keys, bearer headers, JWTs, `.env` assignments, plus
Korean RRN, card numbers (Luhn-validated), IBAN (mod-97), SSN, phone, business number,
email, and a Shannon-entropy sweep for unnamed tokens.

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
agentguard init --claude
```

merges this into `~/.claude/settings.json` (backup written next to the file):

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

In Cursor, let `agentguard init --cursor` wrap your existing `.cursor/mcp.json` servers. In
any other MCP client config:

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

Resolution order for the policy file:

1. `--policy PATH` (before the sub-command) — explicit file
2. `./.agentguard.json` — project policy (created by `agentguard init --policy`, commit it)
3. `~/.agentguard/policy.json` — per-user policy (created by `agentguard init`, mode 0600)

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
| 2 | blocked by a rule or by a spend budget (or by `scan-diff` on an added line) |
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
shows is what the CLI runs. `tests/test_parity.py` keeps 64 authored scenarios pinned to
both, and `scripts/verify_site_engine.py` cross-checks 146 cases against the Python engine
with 0 mismatches.

## Layout

```
src/agentguard/
  engine.py        scan_text / check_command / check_sql / check_tool_use
  rules.py         rule loading, compilation, statement scoping
  validators.py    Luhn, Korean RRN, IBAN, placeholder suppression
  cost.py          pricing table + SpendGuard circuit breaker
  ledger.py        append-only audit.jsonl (0600, 8MB rotation)
  hook.py          Claude Code PreToolUse adapter
  onboarding.py    init: Claude settings.json hook merge + Cursor mcp.json wrapping
  diffscan.py      scan-diff: unified diff parser + added-line scanner + git driver
  reposcan.py      scan: repo walker (.gitignore), grading, SARIF 2.1.0, markdown, baseline
  mcp_proxy.py     JSON-RPC stdio proxy with redaction and budget
  cli.py           command line surface
  data/rules.json  the rules (single source of truth)
action.yml         composite GitHub Action (uses: rhrjgkrwk/agentguard@main)
server.json        MCP Registry metadata draft (io.github.rhrjgkrwk/agentguard)
docs/              GitHub Pages landing page + demo video + interactive rule tester
examples/          ready-to-paste configs (action, Cursor mcp.json, policies, hook payload)
scripts/           build_site.py, verify_site_engine.py, make_demo_video.py
tests/             442 tests (pytest)
```

## Limitations (honest list)

* Rules are regex + checksum heuristics, not an AST or a taint analysis. Obfuscated secrets
  (`base64`, string concatenation) can pass; treat it as a safety net, not a proof.
* `scan` and `scan-diff` are line-oriented: a secret split across several added lines (other
  than a PEM header) or a multi-line `DELETE … FROM` is not always caught as one statement.
  `scan` reads every text file up to 1 MB — binaries and huge generated files are skipped.
* Local only. There is no team dashboard, central policy push, or SSO yet — that is the paid
  layer being built.
* Token counts come from provider `usage` fields where present; the MCP proxy estimates
  (~4 chars/token) because MCP servers rarely report usage.
* Pricing defaults drift. Override `pricing.models` with your contract rates.
* Windows is untested (paths and shell parsing assume POSIX).

## License

MIT
