# Contributing

Thanks for taking the time to open an issue or a pull request. This project is
small on purpose: zero dependencies, one job, tests for every rule.

## Development

Requirements: Node.js 18 or newer. There is nothing to install.

```bash
git clone https://github.com/Ahmed-M-Taha/mcpcheck.git
cd mcpcheck
npm test          # run the whole suite
npm run demo      # audit the deliberately broken demo fixtures
```

Useful entry points:

| Path | Purpose |
| --- | --- |
| `bin/mcpcheck.js` | Executable |
| `src/cli.js` | Argument parsing, discovery, exit codes |
| `src/discover.js` | Finds client configs per platform |
| `src/load.js` | JSON/JSONC parsing and shape normalization |
| `src/rules.js` | Rule metadata and checks |
| `src/report.js` | pretty / JSON / SARIF output |
| `src/score.js` | Score and grade |
| `docs/rules.md` | User-facing rule documentation |

## Adding a rule

1. Add metadata to `RULES` in `src/rules.js` (id, slug, severity, weight,
   category, summary, fix).
2. Implement a pure check that receives a normalized server or config. Never
   touch the network or execute config commands.
3. Add at least one positive and one negative test in `test/rules.test.js`.
4. Add a section to `docs/rules.md`. The heading must be
   `## MCP0XX: your-slug` so the SARIF `helpUri` anchor resolves.
5. Add a row to the rules table in `README.md`.
6. Run `npm test`.

Rule ids are permanent. If a check is wrong, change the check, not the meaning of
the id.

## What a good rule looks like

- **Explain the risk in one sentence.** If you cannot, the rule is probably a
  style preference.
- **Prefer precise over loud.** False positives train people to ignore the tool.
- **Never print a secret.** Use `redact()` for anything that came from a value.
- **Be deterministic.** No timestamps, no network, no randomness in output.
- **Test cross-platform.** Paths, Docker volume syntax, and line endings differ.

## Code style

- ESM, two-space indentation, single quotes, semicolons.
- No runtime dependencies. If a helper is missing, write it.
- Keep `analyze()` pure: it receives configs and returns findings.
- Update `src/version.js` and `package.json` together for releases.

## Commits

Conventional prefixes are appreciated but not enforced: `feat:`, `fix:`,
`docs:`, `test:`, `chore:`.

## Reporting security issues

Do not open a public issue for a vulnerability in `mcpcheck` itself. See
[SECURITY.md](SECURITY.md).
