# Changelog

## 0.1.1 — 2026-12-14

- Published to npm as `@ahmed-m-taha/mcpcheck`:
  `npx @ahmed-m-taha/mcpcheck`.
- Install docs and the CI example now use the registry package.

## 0.1.0 — 2026-12-14

First release.

- 11 rules: unpinned packages, inline shell, literal secrets, broad filesystem
  access, privileged containers, plaintext HTTP, wildcard permissions, config
  drift, unpinned images, unreadable configs, loose file permissions.
- Discovers Claude Desktop, Claude Code (including per-project servers), Cursor,
  VS Code, Windsurf, Cline, and OpenCode configs on Windows, macOS, and Linux.
- Supports standard, VS Code, OpenCode, Zed, and Claude Code config shapes, plus
  JSONC.
- Output: pretty terminal report, JSON, and SARIF 2.1.0.
- Secrets are redacted in every format; no network access; zero dependencies.
- Config file (`.mcpcheck.json`), severity threshold, rule ignores, and a
  composite GitHub Action.
- MCP011 reports home-directory configs only; checked-in project files are not
  flagged for being world-readable.
