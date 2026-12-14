# Demo fixtures

These configs are **intentionally insecure**. They exist so `npm run demo` can show
every rule firing, and so the README has a reproducible example.

Do not copy them. Do not point them at anything real. The AWS key is AWS's public
documentation example (`AKIAIOSFODNN7EXAMPLE`), and every hostname is fake.

```bash
node bin/mcpcheck.js demo --verbose
```

The set covers:

- `claude_desktop_config.json` — unpinned npx servers, a literal AWS key, a
  credentialed Postgres URL, and a filesystem server rooted at `/`
- `.cursor/mcp.json` — an inline `curl | sh`, a privileged container with the
  Docker socket mounted, and a second `github` server definition
- `opencode.json` — a plaintext HTTP endpoint and a wildcard permission
- `.vscode/mcp.json` — `@latest` plus `autoApprove: ["*"]`
- `.claude/settings.json` — `enableAllProjectMcpServers`

Windows and macOS app-data paths are resolved from the host, so the demo is not
affected by your real configuration.
