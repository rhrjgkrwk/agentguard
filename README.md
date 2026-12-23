# AgentGuard

<!-- mcp-name: io.github.rhrjgkrwk/agentguard -->

**Runtime guardrails for AI coding agents.** One zero-dependency Python CLI that stops the
three ways an autonomous agent hurts a team: it leaks a secret, it runs a destructive
command, or it burns a month of budget in one retry loop. v0.7.0 expands `agentguard doctor
` from 8 to 11 checks — adding Windsurf, Gemini CLI and Codex CLI — with `doctor --fix` now
auto-wrapping Windsurf and Gemini CLI MCP configs (`.bak` backups, idempotent, `--dry-run`
writes 0 files) and skipping Codex TOML with a manual `agentguard init --codex --codex-write`
command unless `--codex-write` is also passed. New `agentguard init --codex --codex-write`
(alias `--write`) safely wraps unwrapped `[mcp_servers.<name>]` stdio servers in
`~/.codex/config.toml` in place: only single-line `command`/`args` lines change, comments,
blank lines and `env`/`cwd` sub-tables stay, the rewrite is re-parsed and compared before an
atomic replace, and multi-line arrays or inline tables are left untouched with a reason and
a manual snippet. The read-only `init --codex` scan stays the default.

[Source on GitHub](https://github.com/rhrjgkrwk/agentguard) ·
[Landing page](https://rhrjgkrwk.github.io/agentguard/) ·
[60-second demo](https://rhrjgkrwk.github.io/agentguard/#video)

```bash
# wheel hosted on the project page (no account, no PyPI wait)
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl

agentguard doctor               # 11 checks: hook, Cursor/Windsurf/Gemini/Codex, policy, audit log, CI pin, pre-commit, budgets (--json)
agentguard doctor --fix         # auto-repair WARN checks with .bak backups, re-check, before → after (--dry-run)
agentguard scan . --format md    # full repository audit: grade A-F + findings, paste into a PR/issue
agentguard scan . --format sarif > agentguard.sarif   # GitHub Code Scanning (Security tab)
agentguard report --format html --out audit-report.html   # audit/compliance report from the local ledger
agentguard policy init --preset fintech-kr                # policy presets: balanced|strict|ci-only|fintech-kr
agentguard init --claude         # writes ~/.agentguard/policy.json + merges the Claude Code hook
agentguard init --cursor         # wraps every stdio server in .cursor/mcp.json with `agentguard mcp`
agentguard init --windsurf       # wraps ~/.codeium/windsurf/mcp_config.json (stdio servers)
agentguard init --gemini         # wraps ~/.gemini/settings.json mcpServers (other settings kept)
agentguard init --codex          # scans ~/.codex/config.toml [mcp_servers.*], prints wrapped TOML snippets
agentguard init --codex --codex-write   # safely wraps unwrapped single-line command/args in place (.bak, verified)
agentguard init --github-action  # writes .github/workflows/agentguard.yml (uses @v0.7.0, mode: scan, summary: true)
agentguard init --pre-commit     # merges agentguard-staged + agentguard-policy into .pre-commit-config.yaml
agentguard init --target all     # every agent above + GitHub Action + pre-commit in one go
agentguard demo                  # 8 sample payloads, verdicts in your terminal
agentguard scan-diff --base main # gate only the lines a pull request adds
```

Works with Claude Code (PreToolUse hook), Cursor (`.cursor/mcp.json`), Windsurf
(`~/.codeium/windsurf/mcp_config.json`), Gemini CLI (`~/.gemini/settings.json`), Codex CLI
(`~/.codex/config.toml`, read-only scan + wrapped TOML snippets, or safe in-place wrap with
`--codex-write`), any MCP client (stdio
proxy), GitHub Actions (`uses: rhrjgkrwk/agentguard@v0.7.0`), pre-commit, and plain shell
scripts or CI (exit code 2 on a block).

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

## What's new in 0.7.0

| Feature | What it does |
| --- | --- |
| `doctor` multi-agent checks (8 → 11) | New `windsurf_mcp` (`~/.codeium/windsurf/mcp_config.json`), `gemini_mcp` (`~/.gemini/settings.json`) and `codex_mcp` (`~/.codex/config.toml` `[mcp_servers.*]`) checks. Same philosophy as `cursor_mcp`: a missing config file is `PASS` (“not installed / no config”), url-only servers `PASS`, an already-wrapped stdio server `PASS`, an unwrapped stdio server `WARN` with its fix command, and broken JSON/TOML is `FAIL` (never overwritten by `--fix`). `--windsurf-path`, `--gemini-path`, `--codex-path` override the paths |
| `doctor --fix` for Windsurf / Gemini | A `windsurf_mcp` or `gemini_mcp` `WARN` is fixed via `init --windsurf` / `init --gemini`: safe merge with other keys/`env`/`cwd` kept, `.bak` backup, idempotent, `--dry-run` plans and writes 0 files. `--json` / before → after summary / exit-code rules unchanged |
| `doctor --fix` for Codex (opt-in) | A `codex_mcp` `WARN` is **not** rewritten by default — `fixes_skipped` carries `manual: agentguard init --codex --codex-write`. Pass `--codex-write` to `doctor --fix` to include the safe in-place wrap in the same run |
| `agentguard init --codex --codex-write` (alias `--write`) | Safely wraps unwrapped `[mcp_servers.<name>]` stdio servers in `~/.codex/config.toml` in place: only the `command`/`args` lines are rewritten to `command = "agentguard"` / `args = ["mcp", "--", "<orig_cmd>", ...]` and only when both are simple single-line values. Comments, blank lines, `env`/`cwd` sub-tables and every other table stay byte-for-byte. The result is re-parsed (`tomllib` on 3.11+, the pure-Python scanner on 3.9/3.10) and compared with the expected document before an atomic replace; the original is kept as `config.toml.bak`; re-running is a no-op; `--dry-run` prints the unified diff and writes nothing. Multi-line `args` arrays, inline tables and servers defined outside their own table are left untouched with the reason + manual snippet (non-destructive fallback). Read-only `init --codex` scan remains the default |

0.6.0 shipped `agentguard doctor --fix` (auto-repair WARN checks with `.bak` backups,
before → after re-check), the `pre_commit` doctor check, and multi-agent onboarding for
Windsurf, Gemini CLI and Codex CLI (`init --windsurf|--gemini|--codex`, part of
`--target all`). 0.5.0 shipped the environment doctor (`agentguard doctor`, `--json`),
pre-commit hooks (`.pre-commit-hooks.yaml` + `agentguard init --pre-commit`) and the GitHub
Action template pinned to `rhrjgkrwk/agentguard@v0.5.0` with a `policy validate` step.
0.4.0 shipped the audit/compliance report (`agentguard report`, single-file dark HTML), four
policy presets (`balanced`, `strict`, `ci-only`, `fintech-kr`) with `agentguard policy
validate`, `agentguard init --github-action`, and the v0.4.0 GitHub Action with the
`$GITHUB_STEP_SUMMARY` grade card — all still here and unchanged.

<details>
<summary>What was new in 0.6.0</summary>

| Feature | What it does |
| --- | --- |
| `agentguard doctor --fix` | Auto-repairs the reversible WARN checks: `claude_hook` (`init --claude` merge, `.bak` backup), `cursor_mcp` (`init --cursor` wrap, `.bak`), `policy` (writes `./.agentguard.json` from the `balanced` preset, existing files kept), `workflow` (missing → `init --github-action` template; `@main` or an older tag → replaces `rhrjgkrwk/agentguard@<old>` with `@v0.6.0`, `.bak` backup) and `pre_commit` (`init --pre-commit` safe merge, `.bak`). **FAIL checks (broken JSON, invalid policy, unwritable audit log) are never overwritten** — they are skipped with the reason and a manual command. Re-runs the checks and prints the before → after summary. `--dry-run` plans every fix and writes 0 files; `--json` adds `before`, `after`, `fixes_applied`, `fixes_skipped` |
| `pre_commit` doctor check | Eighth check: `.pre-commit-config.yaml` references `rhrjgkrwk/agentguard` (lists the hook ids and `rev` found; `WARN` + `agentguard init --pre-commit` when missing). `doctor --pre-commit-path PATH` overrides the file |
| `agentguard init --windsurf` | Wraps every stdio server in `~/.codeium/windsurf/mcp_config.json` (`--windsurf-path PATH`) as `agentguard mcp -- <cmd> <args...>`; `env`/`cwd` and other keys kept, `.bak` backup, idempotent |
| `agentguard init --gemini` | Same standard `mcpServers` stdio wrapping for Gemini CLI `~/.gemini/settings.json` (`--gemini-path PATH`); other settings keys (theme, auth, …) preserved, `.bak` backup, idempotent |
| `agentguard init --codex` | Reads `~/.codex/config.toml` (`--codex-path PATH`) `[mcp_servers.*]` tables using `tomllib` when available (Python 3.11+) or a dependency-free pure-Python line scanner on 3.9/3.10; reports which stdio servers are not wrapped and prints ready-to-paste wrapped TOML snippets. **Never rewrites your TOML** (non-destructive scan) |
| `--target all` | Now covers Claude Code, Cursor, Windsurf, Gemini CLI, Codex CLI, the GitHub Action and pre-commit |

</details>

<details>
<summary>What was new in 0.5.0</summary>

| Feature | What it does |
| --- | --- |
| `agentguard doctor` | One command checks seven things: AgentGuard / rules.json / Python versions · the Claude Code `PreToolUse` hook in `~/.claude/settings.json` · Cursor `.cursor/mcp.json` wrapping (when the file exists) · the active policy (`./.agentguard.json` or `~/.agentguard/policy.json`) and whether `policy validate` passes · `~/.agentguard/audit.jsonl` writable + event count · `.github/workflows/agentguard.yml` and its action pin (tag vs `@main`) · SpendGuard budgets (`session_usd` / `daily_usd`). Each check is `[PASS]` / `[WARN]` / `[FAIL]` with a concrete fix command; exit code 1 when anything FAILs; `--json` for scripts; `--settings-path`, `--cursor-path`, `--workflow-path`, `--policy-path` overrides |
| `.pre-commit-hooks.yaml` | Standard pre-commit hook definitions at the repo root: `agentguard-staged` (`entry: agentguard scan-diff --staged`, `pass_filenames: false`, `always_run: true`, `language: python`) and `agentguard-policy` (`entry: agentguard policy validate`, `files: ^\.agentguard\.json$`, `language: python`). Exit 2 blocks the commit |
| `agentguard init --pre-commit` | Merges the AgentGuard `repos:` block (`repo: https://github.com/rhrjgkrwk/agentguard`, `rev: v0.5.0`, both hook ids) into an existing `.pre-commit-config.yaml`: every other repo / hook / top-level key is preserved, the original is backed up to `.pre-commit-config.yaml.bak`, a config that already references `rhrjgkrwk/agentguard` is a no-op, `--dry-run` writes nothing, `--pre-commit-path PATH`, and `--target pre-commit\|all` |
| `init --github-action` template | Pinned to the release tag `uses: rhrjgkrwk/agentguard@v0.5.0` (no more `@main` by default) and adds a `Validate .agentguard.json policy` step that runs `agentguard policy validate .agentguard.json` automatically when the repository carries a committed policy file |
| `reposcan` markdown next steps | The generated audit report / PR summary now point at the pinned `uses: rhrjgkrwk/agentguard@v0.5.0` action |

</details>

<details>
<summary>What was new in 0.4.0</summary>

| Feature | What it does |
| --- | --- |
| `agentguard report` | Reads `~/.agentguard/audit.jsonl` (or `--log PATH`) and aggregates a window (`--since 7d\|30d\|YYYY-MM-DD\|all`): total events, block/warn/allow counts, rule ids ranked by hits, newest blocked cases (masked excerpts + truncated SHA-256 payload hashes, never the raw secret) and SpendGuard token/cost totals with session/day budget burn. `--scan-json PATH` merges a repo audit grade A–F and counts. `--format text\|md\|html\|json`, `--out PATH`. A missing or empty log is a clean empty-state report with exit 0 |
| `--format html` | One self-contained dark-mode HTML file — KPI cards, severity/rule distribution bars, masked table, SpendGuard burn meters and a Pro/Team `#pricing` CTA. Inline CSS only: no CDN, no JavaScript, opens from disk or as a CI artifact |
| `agentguard policy` | `policy list` (4 presets + one-line descriptions), `policy show <name>` (JSON), `policy init --preset <name> [--out .agentguard.json] [--force] [--dry-run]`, `policy validate [PATH]` (JSON syntax, keys, rule ids, action/severity values, SpendGuard budgets, regexes — exit 1 with every error) |
| Policy presets | `balanced` (recommended: secrets + destructive commands block, PII warns) · `strict` (every warn rule promoted to block, `warn_permission: deny`, $1/$5 budgets) · `ci-only` (PR gate: block-level secrets, fatal SQL, destructive shell and KR RRN/card only; warning noise + entropy off) · `fintech-kr` (every secret/SQL rule blocks; KR RRN, card, business number, phone and bank account numbers block — with a `pii.kr_bank_account` extra detector that does not misread 3-2-5 business numbers, phones or dates) |
| `agentguard init --github-action` | Writes `.github/workflows/agentguard.yml` (`pull_request` + `push` → `uses: rhrjgkrwk/agentguard@main`, `mode: scan`, `summary: 'true'`, commented baseline/SARIF lines). `--target claude\|cursor\|github-action\|all`, `--workflow-path PATH`, `--dry-run` writes nothing, existing workflows are kept (`.bak` backup on `--force`), already-AgentGuard workflows are idempotent |
| `init --policy --preset <name>` | Starts the committable project policy from a preset instead of the starter template |
| `action.yml` v0.4.0 | New inputs `mode` (`diff` default \| `scan`), `scan-path` (`.`), `format` (`text\|md\|sarif\|json`), `baseline`, `fail-on` (`block\|warn\|none`), `sarif-output`, `summary` (`true` default). With `summary: true` a markdown grade/block card is appended to `$GITHUB_STEP_SUMMARY` for passing and failing runs alike. Every 0.2.0 input (`base`, `strict-warn`, `args`, `python-version`) is unchanged |

</details>

0.3.0 shipped the whole-repository audit (`agentguard scan [PATH]`) with an A–F grade,
SARIF 2.1.0, markdown report, fingerprint baseline and Cursor MCP wrapping — all still here
and unchanged. 0.2.0 shipped `agentguard init --claude`, `agentguard scan-diff`, the
composite GitHub Action and the 47.5 s demo video.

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
pipx install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl

# inside a virtualenv
pip install https://rhrjgkrwk.github.io/agentguard/downloads/agentguard-0.7.0-py3-none-any.whl
```

Repository: [github.com/rhrjgkrwk/agentguard](https://github.com/rhrjgkrwk/agentguard) ·
Landing page: [rhrjgkrwk.github.io/agentguard](https://rhrjgkrwk.github.io/agentguard/)

Python 3.9+. No runtime dependencies (113 KB wheel). From a checkout: `pip install -e .`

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

### Windsurf, Gemini CLI and Codex CLI (new in 0.6.0; Codex in-place wrap in 0.7.0)

```bash
agentguard init --windsurf               # ~/.codeium/windsurf/mcp_config.json
agentguard init --gemini                 # ~/.gemini/settings.json (Gemini CLI)
agentguard init --codex                  # ~/.codex/config.toml — read-only scan + wrapped snippets
agentguard init --codex --codex-write    # safely wrap unwrapped single-line command/args in place
agentguard init --codex --codex-write --dry-run   # print the unified diff, write nothing
agentguard init --windsurf-path ~/dotfiles/windsurf.json
agentguard init --gemini-path ~/.gemini/settings.json
agentguard init --codex-path ~/.codex/config.toml
agentguard init --target all             # every agent + GitHub Action + pre-commit
```

* **Windsurf / Gemini CLI** use the same standard `mcpServers` stdio schema as Cursor, so the
  same safe merge applies: every stdio server becomes `agentguard mcp -- <cmd> <args...>`,
  `env`/`cwd` and unrelated top-level keys (theme, auth, …) stay, the original is backed up
  to `<file>.bak`, remote/url-only servers are left alone, and a second run is a no-op.
* **Codex CLI** keeps its MCP servers in TOML (`~/.codex/config.toml`, `[mcp_servers.<name>]`).
  Rewriting hand-edited TOML is risky, so `init --codex` is a **non-destructive scan**: it
  parses the file with `tomllib` when available (Python 3.11+) or a dependency-free
  pure-Python line scanner on 3.9/3.10, lists the unwrapped stdio servers, and prints a
  ready-to-paste snippet for each (an already-wrapped `agentguard mcp -- …` entry is
  recognised; `env`/`cwd` sub-tables stay in your file):

  ```toml
  [mcp_servers.github]
  command = "agentguard"
  args = ["mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
  ```

  No file is created or modified (no `.bak` either), and a missing file only prints an
  example snippet.
* **Codex in-place wrap (0.7.0, opt-in):** `agentguard init --codex --codex-write` (alias
  `--write`) rewrites only the `command` and `args` lines of unwrapped `[mcp_servers.<name>]`
  tables to `command = "agentguard"` and `args = ["mcp", "--", "<orig_cmd>", ...]` — and
  only when both are simple single-line values. Comments, blank lines, `env`/`cwd`
  sub-tables and every other table stay byte-for-byte. Before saving, the new text is
  re-parsed (`tomllib` on 3.11+, the pure-Python scanner on 3.9/3.10) and compared with the
  expected document, the original is backed up to `config.toml.bak`, and the write is an
  atomic replace; re-running is a no-op (`already guarded`), `--dry-run` prints the unified
  diff and writes nothing. Anything not safe to rewrite line-by-line — a multi-line `args`
  array, an inline table (`mcp_servers = { foo = { ... } }`), a server defined outside its
  own table, invalid TOML — is left untouched with the reason and a manual snippet
  (non-destructive fallback).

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
AgentGuard 0.7.0 · repository scan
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

### GitHub Actions (`.github/workflows/agentguard.yml`)

```bash
agentguard init --github-action               # writes ./.github/workflows/agentguard.yml
agentguard init --github-action --dry-run     # prints the template, writes nothing
agentguard init --github-action --workflow-path ci/guard.yml
agentguard init --target all                  # Claude Code + Cursor + Windsurf + Gemini CLI + Codex CLI + GitHub Action + pre-commit
agentguard init --policy --preset fintech-kr  # committable project policy from a preset
```

* The template runs on `pull_request` and `push`, checks out with `fetch-depth: 0`, calls
  `uses: rhrjgkrwk/agentguard@v0.7.0` (the release tag, not `@main`) with `mode: scan` and
  `summary: 'true'`, leaves commented lines for `baseline: .agentguard-baseline.json` and
  `sarif-output: agentguard.sarif`, and adds a `Validate .agentguard.json policy` step that
  runs `agentguard policy validate .agentguard.json` whenever the repository carries a
  committed `.agentguard.json` (otherwise it prints a skip note).
* Idempotent: a workflow that already references `rhrjgkrwk/agentguard@<ref>` (a tag pin or
  `@main`) is never rewritten (customised workflows stay as they are). Any other existing
  file at that path is kept untouched with a note; `--force` backs it up to `.bak` before
  replacing it.
* `--dry-run` prints the template and writes zero files.

## Environment doctor: `agentguard doctor` and `doctor --fix`

```bash
agentguard doctor                              # 11 checks, [PASS]/[WARN]/[FAIL] + fix command
agentguard doctor --fix                        # repair WARN checks (.bak backups), re-check, before → after
agentguard doctor --fix --dry-run              # plan the fixes, write 0 files
agentguard doctor --fix --json                 # + before, after, fixes_applied, fixes_skipped
agentguard doctor --fix --codex-write          # also include the safe Codex TOML in-place wrap
agentguard doctor --json                       # machine-readable: ok, exit_code, summary, checks[]
agentguard doctor --settings-path ~/.claude/settings.json
agentguard doctor --cursor-path .cursor/mcp.json --windsurf-path ~/.codeium/windsurf/mcp_config.json
agentguard doctor --gemini-path ~/.gemini/settings.json --codex-path ~/.codex/config.toml
agentguard doctor --workflow-path .github/workflows/agentguard.yml
agentguard doctor --policy-path .agentguard.json --pre-commit-path .pre-commit-config.yaml
```

```
AgentGuard 0.7.0 · doctor
  [PASS] AgentGuard & Python — AgentGuard 0.7.0 · rules.json 0.7.0 · Python 3.12.3
  [PASS] Claude Code hook — PreToolUse hook installed in ~/.claude/settings.json (1 AgentGuard entry, 1 PreToolUse entries)
  [WARN] Cursor MCP config — .cursor/mcp.json: 0 wrapped · 1 stdio server(s) not wrapped: github
         fix: agentguard init --cursor
  [PASS] Windsurf MCP config — no /home/you/.codeium/windsurf/mcp_config.json — not installed / no config
  [PASS] Gemini CLI MCP config — /home/you/.gemini/settings.json: 1 stdio server(s) wrapped through agentguard mcp
  [PASS] Codex CLI config (TOML) — /home/you/.codex/config.toml: 1 stdio server(s) wrapped through agentguard mcp · 1 remote/url-only server(s) kept
  [PASS] Policy file — .agentguard.json valid (20 override(s), 0 disabled, 1 extra detector(s))
  [PASS] Audit log — ~/.agentguard/audit.jsonl writable · 128 event(s)
  [WARN] GitHub Actions workflow — .github/workflows/agentguard.yml uses rhrjgkrwk/agentguard@main — pin a release tag for reproducible CI · policy validate step: yes
         fix: replace @main with @v0.7.0 (uses: rhrjgkrwk/agentguard@v0.7.0)
  [PASS] pre-commit config — .pre-commit-config.yaml references rhrjgkrwk/agentguard (hooks: agentguard-staged, agentguard-policy · rev: v0.7.0)
  [PASS] SpendGuard budgets — session $2.00 · daily $10.00 · warn at 75% (.agentguard.json)

9 pass · 2 warn · 0 fail — exit 0
```

```
$ agentguard doctor --fix
AgentGuard 0.7.0 · doctor --fix
before: 7 pass · 4 warn · 0 fail
fixes applied (4):
  [ok]   claude_hook: merged PreToolUse hook into ~/.claude/settings.json (1 added · 1 existing entries kept) · backup: settings.json.bak
  [ok]   policy: wrote balanced preset policy to .agentguard.json
  [ok]   workflow: wrote workflow .github/workflows/agentguard.yml (uses: rhrjgkrwk/agentguard@v0.7.0 · mode: scan · summary: true)
  [ok]   pre_commit: merged agentguard-staged + agentguard-policy hooks into .pre-commit-config.yaml · backup: .pre-commit-config.yaml.bak
after:
  ...
11 pass · 0 warn · 0 fail — exit 0
before → after: 7 pass · 4 warn · 0 fail → 11 pass · 0 warn · 0 fail
```

| Check (`id`) | PASS when | Typical fix |
| --- | --- | --- |
| `version` | package, `rules.json` and Python ≥ 3.9 agree | reinstall agentguard / upgrade Python |
| `claude_hook` | `PreToolUse` entry with `agentguard hook claude` in the settings file | `agentguard init --claude` |
| `cursor_mcp` | `.cursor/mcp.json` absent, or every stdio server is wrapped (`url`-only servers excluded) | `agentguard init --cursor` |
| `windsurf_mcp` | `~/.codeium/windsurf/mcp_config.json` absent (“not installed / no config”), or every stdio server is wrapped | `agentguard init --windsurf` |
| `gemini_mcp` | `~/.gemini/settings.json` absent, or every stdio server is wrapped | `agentguard init --gemini` |
| `codex_mcp` | `~/.codex/config.toml` absent, or every `[mcp_servers.*]` stdio server is wrapped (FAIL on unparsable TOML) | `agentguard init --codex --codex-write` |
| `policy` | `./.agentguard.json` or `~/.agentguard/policy.json` exists and passes `policy validate` (FAIL when it exists but is invalid) | `agentguard policy init --preset balanced` / `agentguard policy validate <path>` |
| `audit_log` | `~/.agentguard/audit.jsonl` is writable (or creatable) and reports the event count | `chmod u+w ~/.agentguard/audit.jsonl` |
| `workflow` | `.github/workflows/agentguard.yml` exists with a `rhrjgkrwk/agentguard@v<current>` tag pin | `agentguard init --github-action` / bump the tag |
| `pre_commit` | `.pre-commit-config.yaml` references `rhrjgkrwk/agentguard` (shows hook ids + `rev`) | `agentguard init --pre-commit` |
| `spend_budget` | effective `session_usd` and `daily_usd` are > 0 | `agentguard spend budget --session 2 --daily 10` |

exit code is **0** when no check FAILs and **1** when at least one does (invalid JSON in
the Claude settings / `.cursor/mcp.json` / Windsurf / Gemini settings, invalid TOML in
`~/.codex/config.toml`, a policy that fails validation, an unwritable audit log). Missing
optional pieces (no hook yet, no policy file, no workflow, no pre-commit config) are `WARN`
with the exact command to fix them; missing Windsurf / Gemini / Codex config files are
`PASS` (“not installed / no config”). `--json` prints
`{tool, version, python, ok, exit_code, summary: {pass, warn, fail}, checks: [{id, title, status, detail, fix}]}`.

**`--fix`** applies only the reversible WARN fixes and never touches a FAIL:

| WARN check | What `--fix` does |
| --- | --- |
| `claude_hook` | merges the `PreToolUse` hook via `init --claude` merge (`.bak` backup, idempotent) |
| `cursor_mcp` | wraps stdio servers via `init --cursor` (`.bak` backup, idempotent) |
| `windsurf_mcp` | wraps stdio servers via `init --windsurf` (`.bak` backup, idempotent) |
| `gemini_mcp` | wraps stdio servers via `init --gemini` (`.bak` backup, idempotent) |
| `codex_mcp` | **skipped by default** with `manual: agentguard init --codex --codex-write`; pass `doctor --fix --codex-write` to include the safe in-place TOML wrap (`.bak`, verified, idempotent) |
| `policy` | writes `./.agentguard.json` from the `balanced` preset (an existing file is never overwritten) |
| `workflow` | missing → `init --github-action` template; `@main` or an older tag → replaces `rhrjgkrwk/agentguard@<old>` with `@v0.7.0` (`.bak` backup) |
| `pre_commit` | merges the AgentGuard hooks via `init --pre-commit` (`.bak` backup, idempotent) |

FAIL checks (broken JSON/TOML, invalid policy, unwritable log) and WARN checks without an
automatic fix (`version`, `spend_budget`, a foreign workflow without the action, a Codex
server that cannot be rewritten safely) are listed
under `fixes_skipped` with the reason and the manual command. After applying, the checks are
re-run and the output ends with `before → after: …` (and `before` / `after` objects in
`--json`, alongside `fixes_applied` and `fixes_skipped`). `--dry-run` reports every fix as
`would-apply` and writes zero files.

## pre-commit hooks: `.pre-commit-hooks.yaml` + `agentguard init --pre-commit`

```bash
agentguard init --pre-commit                 # merge into ./.pre-commit-config.yaml (backup kept, idempotent)
agentguard init --pre-commit --dry-run       # print the block that would be added, write nothing
agentguard init --pre-commit --pre-commit-path tools/pre-commit.yaml
agentguard init --target pre-commit          # pre-commit only
agentguard init --target all                 # Claude Code + Cursor + Windsurf + Gemini CLI + Codex CLI + GitHub Action + pre-commit
```

The repository root ships a standard [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml):

| Hook id | entry | What it does |
| --- | --- | --- |
| `agentguard-staged` | `agentguard scan-diff --staged` | scans the staged lines of the commit for secrets, PII and destructive shell/SQL — exit 2 blocks the commit (`pass_filenames: false`, `always_run: true`, `language: python`) |
| `agentguard-policy` | `agentguard policy validate` | validates `.agentguard.json` whenever that file changes (`files: ^\.agentguard\.json$`, `language: python`) |

`agentguard init --pre-commit` writes this block into `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/rhrjgkrwk/agentguard
    rev: v0.7.0
    hooks:
      - id: agentguard-staged
      - id: agentguard-policy
```

* Missing file → the config above is written (with a header comment).
* Existing `repos:` list → the block is appended inside it; every other repo, hook and
  top-level key is kept, and the original is backed up to `.pre-commit-config.yaml.bak`.
* Idempotent: a config that already references `rhrjgkrwk/agentguard` is left untouched.
* `repos: []` is filled in; a file with no top-level `repos:` key is kept as is with a note
  (`--force` replaces it after a `.bak` backup).
* `--dry-run` prints the plan and the block, and writes zero files.

## Audit & compliance report: `agentguard report`

```bash
agentguard report                                      # terminal summary, last 30 days, exit 0
agentguard report --since 7d                           # 7d | 30d | YYYY-MM-DD | all
agentguard report --format md > AUDIT_REPORT.md        # paste into a PR / Slack / weekly review
agentguard report --format html --out audit-report.html    # one self-contained dark HTML file
agentguard report --format json | jq '.top_rules'      # machine-readable
agentguard scan . --format json > scan.json
agentguard report --scan-json scan.json --format md    # merge repo grade A-F + counts + masked findings
agentguard report --log ./other-audit.jsonl --since all
```

```
AgentGuard 0.7.0 · audit report
log: ~/.agentguard/audit.jsonl · window: last 30d (from 2026-11-20) · generated 2026-12-20T22:10:00+09:00
events 128 · block 9 · warn 21 · allow 98

Top rules:
     7  secret.aws_access_key_id       secret/critical/block      AWS access key ID
     5  pii.kr_rrn                     pii/critical/block         Korean resident registration number

Severity: critical 8 · high 4 · medium 9 · low 9

Recent blocks (masked):
  2026-12-20T21:42:11+09:00  hook / Bash  critical  secret.aws_access_key_id  payload sha256:1a2b3c4d…9f0e

SpendGuard: 14 call(s) · $0.4210 · tokens 312,000 (in 280,000 / out 32,000) · 1 budget block(s)
  session $0.4210/$2.0000 (21.1%) · day $0.4210/$10.0000 (4.2%)
```

* **What it aggregates:** total events (and by event / source), block / warn / allow
  decisions, severity distribution, rule ids ranked by count (with the rule's category,
  severity and action from `rules.json`), the newest blocked cases, and SpendGuard totals
  (calls, cost, input/output/cache tokens, models, budget blocks and refused attempts,
  session/day budget burn %).
* **Masked by construction:** the ledger stores masked excerpts and a SHA-256 payload hash,
  never the raw secret; any `excerpt` field in a log is re-redacted through the engine
  before it can reach a report, and payload hashes are truncated (`sha256:1a2b3c4d…9f0e`).
* **`--format html`** is one complete dark-mode document with inline CSS: KPI cards,
  severity/rule bars, masked recent-blocks table, SpendGuard burn meters, optional repo audit
  section and a Pro/Team `#pricing` CTA. No CDN, no JavaScript, no network calls.
* **Empty state:** a missing log, an empty file or an empty window still produces a clean
  report (and exit 0) in every format.

## Policy presets & validation: `agentguard policy`

```bash
agentguard policy list                                 # 4 presets + one-line descriptions
agentguard policy show fintech-kr                      # print the preset policy as JSON
agentguard policy init --preset strict                 # writes ./.agentguard.json
agentguard policy init --preset ci-only --out ci/guard.json --dry-run
agentguard policy validate .agentguard.json            # exit 1 on any error
```

| Preset | What it does |
| --- | --- |
| `balanced` | Recommended default: secrets and destructive shell/SQL stay blocked; all 7 PII rules report a warning |
| `strict` | Production / enterprise: all 18 shipped `warn` rules promoted to `block`, `strict_warn: true`, `warn_permission: deny`, entropy blocks at 3.5, budgets $1 session / $5 day |
| `ci-only` | PR/CI gate: disables the 18 warning-level rules and the entropy heuristic, keeping every block-level secret, fatal SQL, destructive command and KR RRN/card rule |
| `fintech-kr` | Korean financial regulation: every secret and SQL rule blocks; KR RRN, card, business number, phone, US SSN and IBAN block, email warns; adds a `pii.kr_bank_account` extra detector (`110-123-456789`, `123456-01-234567`, `3333-01-2345678`, `123-123456-12345` block; 3-2-5 business numbers, `010` phones and `YYYY-MM-DD` dates do not match) |

Every rule id referenced by a preset is a real id from `rules.json` (plus the one declared
`extra_detectors` entry in `fintech-kr`). `agentguard policy validate [PATH]` checks JSON
syntax, known top-level keys, rule ids in `overrides`/`disabled`, `action`
(`allow|warn|block`), `severity` (`low|medium|high|critical`), `mask`, SpendGuard budgets
(`session_usd`/`daily_usd` >= 0, `0 < warn_at <= 1`), `hook.warn_permission`, entropy
values, pricing rates, compilable allowlist/extra-detector regexes and duplicate/conflicting
ids — and exits 1 listing every error. With no path it validates `./.agentguard.json`, then
`~/.agentguard/policy.json`.

`agentguard init --policy` still writes the original starter template; add
`--preset <name>` to start from a preset instead.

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
# .github/workflows/agentguard.yml  (or: agentguard init --github-action)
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
      - uses: rhrjgkrwk/agentguard@v0.7.0
        with:
          mode: scan                  # or diff (default, added PR lines only)
          scan-path: .
          format: text                # text | md | sarif | json
          fail-on: block              # block | warn | none
          summary: 'true'             # markdown grade/block card -> $GITHUB_STEP_SUMMARY
          # baseline: .agentguard-baseline.json
          # sarif-output: agentguard.sarif
      - name: Validate .agentguard.json policy
        if: hashFiles('.agentguard.json') != ''
        run: agentguard policy validate .agentguard.json
```

`action.yml` at the repository root is a composite action (v0.7.0, every 0.2.0 input kept):

* installs Python (`actions/setup-python`), then installs the CLI from the action's own
  pinned commit (`pip install ${{ github.action_path }}`),
* **`mode: diff` (default)** — auto-detects the base (PR base branch on `pull_request`,
  `github.event.before` on `push`, `HEAD~1`, or the initial commit via
  `git show HEAD | agentguard scan-diff --stdin`) and runs `agentguard scan-diff` on the
  added lines; exit code 2 fails the job,
* **`mode: scan`** — runs `agentguard scan <scan-path> --fail-on <fail-on>` for a
  whole-repository grade A–F; supports `baseline` (legacy debt ignored),
* **`summary: 'true'` (default)** — appends a markdown card (grade, block/warn counts, masked
  findings, next steps) to `$GITHUB_STEP_SUMMARY` on passing and failing runs alike,
* **`sarif-output: agentguard.sarif`** — also writes a SARIF 2.1.0 file for
  `github/codeql-action/upload-sarif`,
* exposes the `exit-code` output.

Inputs: `base`, `python-version` (default 3.11), `strict-warn`, `args` (0.2.0) plus `mode`,
`scan-path`, `format`, `baseline`, `fail-on`, `sarif-output`, `summary` (0.4.0).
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
* `agentguard policy init --preset balanced|strict|ci-only|fintech-kr` writes a complete
  policy from a built-in preset, and `agentguard policy validate [PATH]` checks a file
  before you commit it (exit 1 with every error).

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
  onboarding.py    init: Claude hook merge + Cursor/Windsurf/Gemini mcp.json wrapping + Codex TOML scan & safe in-place wrap + GitHub workflow + pre-commit merge
  diffscan.py      scan-diff: unified diff parser + added-line scanner + git driver
  reposcan.py      scan: repo walker (.gitignore), grading, SARIF 2.1.0, markdown, baseline
  report.py        report: audit/compliance report (text, markdown, single-file dark HTML, JSON)
  presets.py       policy presets (balanced, strict, ci-only, fintech-kr) + validation
  doctor.py        doctor: 11-check environment diagnosis + --fix auto-repair (before → after, --dry-run, --json)
  mcp_proxy.py     JSON-RPC stdio proxy with redaction and budget
  cli.py           command line surface
  data/rules.json  the rules (single source of truth)
action.yml         composite GitHub Action (referenced as uses: rhrjgkrwk/agentguard@v0.7.0)
.pre-commit-hooks.yaml  pre-commit hook definitions (agentguard-staged, agentguard-policy)
server.json        MCP Registry metadata draft (io.github.rhrjgkrwk/agentguard)
docs/              GitHub Pages landing page + demo video + interactive rule tester
examples/          ready-to-paste configs (action, Cursor mcp.json, policies, hook payload)
scripts/           build_site.py, verify_site_engine.py, make_demo_video.py
tests/             547 tests (pytest)
```

## Limitations (honest list)

* Rules are regex + checksum heuristics, not an AST or a taint analysis. Obfuscated secrets
  (`base64`, string concatenation) can pass; treat it as a safety net, not a proof.
* `scan` and `scan-diff` are line-oriented: a secret split across several added lines (other
  than a PEM header) or a multi-line `DELETE … FROM` is not always caught as one statement.
  `scan` reads every text file up to 1 MB — binaries and huge generated files are skipped.
* Local only. There is no team dashboard, central policy push, or SSO yet — that is the paid
  layer being built. `agentguard report` aggregates this machine's `audit.jsonl` (or `--log`).
* Token counts come from provider `usage` fields where present; the MCP proxy estimates
  (~4 chars/token) because MCP servers rarely report usage.
* Pricing defaults drift. Override `pricing.models` with your contract rates.
* Windows is untested (paths and shell parsing assume POSIX).

## License

MIT
