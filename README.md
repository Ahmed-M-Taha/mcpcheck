# mcpcheck

**`npm audit` for your MCP configurations.**

[![CI](https://github.com/Ahmed-M-Taha/mcpcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-M-Taha/mcpcheck/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](https://nodejs.org)
[![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#design-notes)

Your coding agents load tools from MCP servers. Those servers live in a growing pile of
JSON files: Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Cline, OpenCode.
Nobody reviews them. They accumulate `npx -y` installs that change under you,
API keys pasted in plain text, `--privileged` containers, and `autoApprove: ["*"]`.

`mcpcheck` reads every config it can find, applies 11 security rules, and explains
what to change. It runs **offline**, has **zero dependencies**, and never prints a
full secret.

```
CRITICAL MCP003 claude-desktop > postgres    | demo/claude_desktop_config.json
  AWS access key ID stored in plain text at env.AWS_ACCESS_KEY_ID - AKIA... (20 chars)
  fix: Reference an environment variable instead (${env:TOKEN}) and rotate the exposed value.
```

## Quick start

Requires **Node.js 18+**. Nothing to install:

```bash
npx @ahmed-m-taha/mcpcheck
```

To run the latest unreleased commit instead:

```bash
npx --yes github:Ahmed-M-Taha/mcpcheck
```

Or clone it and run the file directly:

```bash
git clone https://github.com/Ahmed-M-Taha/mcpcheck.git
node mcpcheck/bin/mcpcheck.js
```

On the deliberately broken [`demo/`](demo) fixtures, `mcpcheck` prints this
(`--min-severity high` used to keep the example short; the full run finds 15 issues):

```text
mcpcheck 0.1.1  |  5 configs  |  10 servers

  CRITICAL MCP003 claude-desktop > postgres    | demo/claude_desktop_config.json
    AWS access key ID stored in plain text at env.AWS_ACCESS_KEY_ID - AKIA... (20 chars)
    fix: Reference an environment variable instead (${env:TOKEN}) and rotate the exposed value.

  CRITICAL MCP003 claude-desktop > postgres    | demo/claude_desktop_config.json
    Credentialed URL stored in plain text at argument 3 - post... (41 chars)
    fix: Reference an environment variable instead (${env:TOKEN}) and rotate the exposed value.

  CRITICAL MCP005 cursor > docker-tools        | demo/.cursor/mcp.json
    Container runs --privileged, mounts the Docker socket
    fix: Drop --privileged and the socket mount; add only the capability you need.

  HIGH     MCP001 vscode > playwright          | demo/.vscode/mcp.json
    npx with -y (no install prompt) downloads @playwright/mcp@latest without a pinned version
    fix: Pin an exact version (for example pkg@1.2.3) and upgrade deliberately.

  HIGH     MCP001 claude-desktop > filesystem  | demo/claude_desktop_config.json
    npx with -y (no install prompt) downloads @modelcontextprotocol/server-filesystem without a pinned version
    fix: Pin an exact version (for example pkg@1.2.3) and upgrade deliberately.

  HIGH     MCP001 claude-desktop > github      | demo/claude_desktop_config.json
    npx with -y (no install prompt) downloads @modelcontextprotocol/server-github without a pinned version
    fix: Pin an exact version (for example pkg@1.2.3) and upgrade deliberately.

  HIGH     MCP001 claude-desktop > postgres    | demo/claude_desktop_config.json
    npx with -y (no install prompt) downloads @modelcontextprotocol/server-postgres without a pinned version
    fix: Pin an exact version (for example pkg@1.2.3) and upgrade deliberately.

  HIGH     MCP002 cursor > shell-tools         | demo/.cursor/mcp.json
    Runs inline bash code that downloads a remote script
    fix: Install the package and point the command at a local script you can review.

  HIGH     MCP004 claude-desktop > filesystem  | demo/claude_desktop_config.json
    Grants access to the filesystem root, which covers far more than this server needs
    fix: Scope the mount or allowed directory to the project folder it actually needs.

  HIGH     MCP007 claude-code > (config)       | demo/.claude/settings.json
    Auto-approves tools without review (enableAllProjectMcpServers is on)
    fix: Allowlist specific tools instead of auto-approving them.

  HIGH     MCP007 vscode > playwright          | demo/.vscode/mcp.json
    Auto-approves tools without review (autoApprove allows *)
    fix: Allowlist specific tools instead of auto-approving them.

  HIGH     MCP007 opencode > (config)          | demo/opencode.json
    Auto-approves tools without review (wildcard permission mcp_remote-docs_*)
    fix: Allowlist specific tools instead of auto-approving them.

  --------------------------------------------------------------
  15 findings in 5 configs (10 servers)
  Score 17/100 (F)   3 critical | 9 high | 2 medium | 1 low
  Showing 12 of 15 findings. The score uses all of them.
  Rules: https://github.com/Ahmed-M-Taha/mcpcheck/blob/main/docs/rules.md
```

## Why this exists

An MCP config is executable supply chain. One line installs code that runs with
your user's permissions and reads every file your agent can read:

```json
{ "mcpServers": { "fs": { "command": "npx", "args": ["-y", "some-server"] } } }
```

There is no version pin, no lockfile, no integrity check, and no review step.
Configs also get synced by dotfile repos, cloud drives, and screenshots in issues.
`mcpcheck` gives that layer a linter: fast enough for a pre-commit hook, strict
enough for CI, and readable enough to learn from.

## What it checks

| ID | Severity | Rule | Finds |
| --- | --- | --- | --- |
| [MCP001](docs/rules.md#mcp001-unpinned-package) | high | Unpinned package runner | `npx -y pkg`, `uvx pkg`, `pnpm dlx pkg` without an exact version |
| [MCP002](docs/rules.md#mcp002-inline-shell) | high | Inline shell execution | `bash -c "curl … \| sh"`, `python -c`, `node -e`, `wsl` |
| [MCP003](docs/rules.md#mcp003-literal-secret) | critical | Literal secret | Tokens, private keys, credentialed URLs in `env`, `headers`, `args`, or the URL |
| [MCP004](docs/rules.md#mcp004-broad-filesystem) | high | Overly broad filesystem | Roots, home directories, and whole drives exposed to a server |
| [MCP005](docs/rules.md#mcp005-privileged-container) | critical | Privileged container | `--privileged`, `SYS_ADMIN`, host namespaces, Docker socket mounts |
| [MCP006](docs/rules.md#mcp006-plaintext-http) | medium | Plaintext HTTP | Remote MCP endpoints on `http://` |
| [MCP007](docs/rules.md#mcp007-wildcard-permissions) | high | Wildcard permissions | `autoApprove: ["*"]`, `alwaysAllow`, `enableAllProjectMcpServers` |
| [MCP008](docs/rules.md#mcp008-config-drift) | low | Config drift | One server name, different commands across clients |
| [MCP009](docs/rules.md#mcp009-unpinned-image) | medium | Unpinned image | `:latest` or no tag instead of a digest |
| [MCP010](docs/rules.md#mcp010-unreadable-config) | info | Unreadable config | Broken JSON that was skipped |
| [MCP011](docs/rules.md#mcp011-loose-config-permissions) | medium | Loose file permissions | Config with secrets is group/world readable |

Every rule is documented with vulnerable and safe examples in
**[docs/rules.md](docs/rules.md)**.

## What it scans

With no arguments, `mcpcheck` looks for:

| Client | Locations |
| --- | --- |
| Claude Desktop | `…/Claude/claude_desktop_config.json` |
| Claude Code | `~/.claude.json` (including per-project servers), `~/.claude/settings.json`, `.mcp.json` |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json` |
| VS Code | `…/Code/User/mcp.json`, `.vscode/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Cline | `…/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| OpenCode | `~/.config/opencode/opencode.json(c)`, `opencode.json(c)` |
| Generic | `mcp.json`, `mcp_config.json` |

Windows and macOS app-data paths are resolved automatically. Pass files or
directories to scan exactly what you want (directories are searched four levels
deep):

```bash
mcpcheck .                       # scan this repo
mcpcheck ~/.cursor/mcp.json      # scan one file
mcpcheck demo --verbose          # show every file that was read
```

## Usage

```text
mcpcheck [paths...] [options]

  --format <pretty|json|sarif>   Output format (default: pretty)
  -o, --output <file>            Write the report to a file
  --fail-on <none|low|medium|high|critical>
                                 Exit 1 when a finding at this level exists (default: high)
  --min-severity <low|medium|high|critical>
                                 Hide findings below this level (score still counts them)
  --ignore <ids>                 Comma-separated rule ids to ignore (repeatable)
  --config <file>                Read options from a JSON file (default: .mcpcheck.json)
  --no-config                    Ignore .mcpcheck.json
  --no-color                     Disable ANSI colors
  --verbose                      List every config that was scanned
  --list-rules                   Print every rule and exit
  -V, --version                  Print the version and exit
  -h, --help                     Show this help
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage error.

### Configuration file

Drop a `.mcpcheck.json` next to your project to make CI and local runs agree:

```json
{
  "paths": [".mcp.json", ".cursor/mcp.json"],
  "ignore": ["MCP008"],
  "failOn": "high",
  "minSeverity": "low"
}
```

Command-line flags win over the file. `--ignore` adds to the file's list.

### GitHub Actions

```yaml
name: MCP config audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  mcpcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Audit MCP configs
        run: npx @ahmed-m-taha/mcpcheck@0.1.1 . --format sarif --output mcpcheck.sarif --fail-on high
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcpcheck.sarif
          category: mcpcheck
```

There is also a composite action in [`action.yml`](action.yml):

```yaml
- uses: Ahmed-M-Taha/mcpcheck@v0.1.1
  with:
    paths: .
    fail-on: high
```

### JSON output

```bash
mcpcheck --format json | jq '.summary'
```

```json
{
  "score": 17,
  "grade": "F",
  "counts": { "info": 0, "low": 1, "medium": 2, "high": 9, "critical": 3 },
  "findings": 15,
  "configs": 5,
  "servers": 10
}
```

Findings include `rule`, `severity`, `message`, `fix`, `client`, `server`, `file`,
and `line`. Secrets are redacted in every output format.

## Programmatic API

```js
import { audit } from 'mcpcheck';

const { summary, findings } = audit({ paths: ['/path/to/mcp.json'] });
if (summary.counts.critical > 0) {
  throw new Error('Unsafe MCP config');
}
```

## How the score works

Each rule has a weight (critical 25, high 12, medium 5, low 2). Repeated
occurrences of the same rule add 25% each, capped at twice the weight. The total
penalty is mapped through an exponential curve:

```text
score = round(100 × e^(−penalty / 75))
```

| Score | Grade | Meaning |
| --- | --- | --- |
| 90–100 | A | Nothing serious |
| 80–89 | B | Minor hygiene |
| 70–79 | C | Needs a pass |
| 60–69 | D | Fix before sharing |
| 0–59 | F | Do not ship this config |

The score is a communication tool, not a compliance certificate. A single
critical finding is still critical at 72/100.

## Design notes

- **Offline by design.** No network calls, no registry lookups, no telemetry.
  The only files it opens are the configs you point it at (or the standard
  locations above). The test suite runs with no network.
- **Zero dependencies.** The CLI is plain ESM on Node 18+. Nothing to audit
  before you audit.
- **Secrets stay secret.** Findings contain a four-character preview and the
  original length — never the value. Redaction is covered by tests.
- **Deterministic.** Same inputs, same findings, same order. No timestamps in
  report output, so diffs stay small.
- **Static analysis, not a sandbox.** `mcpcheck` reads configuration. It does not
  connect to servers, inspect their code, or judge tool descriptions for prompt
  injection. A clean report means "no known config smell", not "safe".
- **Heuristics have edges.** Pinned versions can still be malicious, and a
  legitimate admin script can look like MCP002. Rules are documented so you can
  tell a true positive from noise.

## Limitations

- Codex CLI (`config.toml`) and Zed are not parsed yet.
- MCP007 only understands common wildcard shapes; client schemas change.
- `MCP011` is POSIX-only and skips files inside the current project checkout
  (Windows ACLs are not checked).
- No auto-fix: pinning a version or rotating a key needs a human decision.

## Contributing

Issues and PRs are welcome. A new rule needs four things: an entry in
`src/rules.js`, a test in `test/rules.test.js`, a section in `docs/rules.md`, and
a one-line README table row. See [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
npm test        # run the whole suite, no install step needed
npm run demo    # audit the deliberately broken demo fixtures
```

Security reports: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Not affiliated with Anthropic, Microsoft, GitHub, or any MCP client.

If this saves you from a bad config, a star helps other people find it.
