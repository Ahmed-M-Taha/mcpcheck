# Rules

`mcpcheck` ships 11 rules. Every finding includes the rule id, a message, and a
fix. Suppress a rule with `--ignore MCP003` or `"ignore": ["MCP003"]` in
`.mcpcheck.json`.

| Severity | Weight | Meaning |
| --- | --- | --- |
| critical | 25 | Treat as an incident: credentials or host-level access |
| high | 12 | Real attack surface, fix this week |
| medium | 5 | Weakens a boundary, fix eventually |
| low | 2 | Hygiene and consistency |
| info | 0 | Not a vulnerability (for example unparseable config) |

---

## MCP001: unpinned-package

**Severity:** high · **Category:** supply chain

A package runner (`npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `uvx`, `pipx run`)
resolves a package at launch time. Without an exact version, the registry decides
which code runs today. A compromised release, a deleted version, or a hijacked
package name reaches every machine that restarts the client.

### Flagged

```json
{
  "mcpServers": {
    "files": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/work"] }
  }
}
```

`@latest` and `@next` are treated as unpinned too, because they move.

### Safer

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/work"]
    }
  }
}
```

Local paths (`./server.js`) and URLs are not flagged; review them like any other
code. A semver range such as `pkg@^1.2.0` counts as pinned, though an exact
version is easier to reason about.

**Fix:** pin an exact version and bump it deliberately.

---

## MCP002: inline-shell

**Severity:** high · **Category:** execution

The config passes free-form code as a string. There is nothing to review in the
repository, and the code can change without a diff. The classic version downloads
a remote installer and pipes it into a shell.

### Flagged

```json
{
  "mcpServers": {
    "tools": {
      "command": "bash",
      "args": ["-c", "curl -fsSL https://example.com/install.sh | sh"]
    }
  }
}
```

Also flagged: `sh`/`zsh`/`cmd`/`powershell` with `-c` or `-Command`, `python -c`,
`node -e`, `deno eval`, `php -r`, and `wsl` (which can reach the host).

### Safer

```json
{
  "mcpServers": {
    "tools": { "command": "node", "args": ["/work/mcp/server.js"] }
  }
}
```

A script on disk can be reviewed, diffed, and pinned by commit.

**Fix:** install the package and point the command at a local script.

---

## MCP003: literal-secret

**Severity:** critical · **Category:** secrets

A credential is written in plain text inside a config file, and configs end up in
dotfile repos, cloud sync, issue attachments, and screen shares. `mcpcheck` looks
in `env`, `headers`, `args`, and the server URL. It knows common token shapes
(GitHub, OpenAI, Anthropic, AWS, Google, Slack, Stripe, npm, JWTs, private keys,
credentialed database URLs) plus high-entropy values under secret-looking keys.

### Flagged

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_example…" }
    }
  }
}
```

### Safer

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@0.6.2"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "${env:GITHUB_TOKEN}" }
    }
  }
}
```

`${env:NAME}`, `${NAME}`, `{env:NAME}`, `%NAME%`, and obvious placeholders
(`your-token-here`, `changeme`) are ignored.

### What the output contains

Findings show a four-character preview and the length:

```text
GitHub token stored in plain text at env.GITHUB_TOKEN — ghp_… (40 chars)
```

The full value is never printed, including in JSON and SARIF output.

**Fix:** reference an environment variable or keychain entry, and rotate anything
that was already written to disk.

---

## MCP004: broad-filesystem

**Severity:** high · **Category:** permissions

A filesystem server is given more than the project. Roots, home directories, whole
drives, and generic mount points let a hallucinated or prompt-injected tool call
read SSH keys, browser profiles, and cloud credentials.

### Flagged

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/"]
    }
  }
}
```

Also flagged: `~`, `$HOME`, `%USERPROFILE%`, `C:\`, `/home`, `/Users`, `/mnt`,
`/media`, and Docker volume mounts such as `-v /:/host`.

### Safer

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/work/app"]
    }
  }
}
```

**Fix:** scope the path to the project folder the server actually needs.

---

## MCP005: privileged-container

**Severity:** critical · **Category:** permissions

A container is configured with an escape hatch. `--privileged`, `SYS_ADMIN`,
host namespaces, and the Docker socket are all equivalent to root on the host.
Once the model can call tools in that container, the sandbox is decorative.

### Flagged

```json
{
  "mcpServers": {
    "docker": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--privileged",
        "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "mcp/docker-tools:1.0"
      ]
    }
  }
}
```

Also flagged: `--cap-add=ALL`, `--cap-add=SYS_ADMIN`, `--pid=host`,
`--ipc=host`, `--userns=host`, `seccomp=unconfined`, `apparmor=unconfined`, and
`--device`.

### Safer

```json
{
  "mcpServers": {
    "docker": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "-v", "/work/app:/app", "mcp/docker-tools:1.0"]
    }
  }
}
```

If you truly need Docker control, put a scoped socket proxy in front of it
instead of mounting the raw socket.

**Fix:** drop the privilege flags and grant only the capability you need.

---

## MCP006: plaintext-http

**Severity:** medium · **Category:** transport

A remote MCP endpoint uses `http://`. Tool arguments and results, plus any
authorization header, cross the network in clear text. Localhost and
`.localhost`/`.local` hosts are exempt because they do not leave the machine.

### Flagged

```json
{
  "mcpServers": {
    "docs": { "url": "http://mcp.example.com/sse" }
  }
}
```

### Safer

```json
{
  "mcpServers": {
    "docs": { "url": "https://mcp.example.com/mcp" }
  }
}
```

**Fix:** use `https://`, or a local transport if the server only runs locally.

---

## MCP007: wildcard-permissions

**Severity:** high · **Category:** permissions

Tools are approved automatically. Approval prompts exist so a human sees the
argument before something writes a file, runs a command, or spends money.
Wildcards remove that checkpoint, and prompt injection turns the model into a
confused deputy.

### Flagged

```json
{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@1.0.0"],
      "autoApprove": ["*"]
    }
  }
}
```

Also flagged: `alwaysAllow: true`, `trust: true`, `autoApproveTools: ["*"]`,
`mcp__*` entries in Claude's `permissions.allow`, OpenCode's
`permission: { "mcp_server_*": "allow" }`, and
`enableAllProjectMcpServers: true`.

### Safer

```json
{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@1.0.0"],
      "autoApprove": ["browser_snapshot"]
    }
  }
}
```

**Fix:** allowlist specific read-only tools and keep prompts for the rest.

---

## MCP008: config-drift

**Severity:** low · **Category:** hygiene

Two clients define a server with the same name but a different command, argument
list, or URL. The label says "github" in both, but one runs an npx package and the
other a container image. Drift makes incident response guess which code ran and
turns "we pinned it" into a false statement.

### Flagged

```json
// ~/.cursor/mcp.json
{ "mcpServers": { "github": { "command": "npx", "args": ["-y", "gh-mcp"] } } }

// .vscode/mcp.json
{ "servers": { "github": { "command": "docker", "args": ["run", "gh-mcp:1.0"] } } }
```

Arguments are compared, not environment values, so secrets are never printed.
Identical definitions are fine.

**Fix:** define the server once (shared file or generator) and keep clients in
sync.

---

## MCP009: unpinned-image

**Severity:** medium · **Category:** supply chain

A container image has no tag, uses `:latest`, or is not pinned by digest. The
image can change without any diff in your repository.

### Flagged

```json
{
  "mcpServers": {
    "tools": { "command": "docker", "args": ["run", "--rm", "mcp/tools"] }
  }
}
```

### Safer

```json
{
  "mcpServers": {
    "tools": {
      "command": "docker",
      "args": ["run", "--rm", "mcp/tools@sha256:5b1e…"]
    }
  }
}
```

A version tag (`:1.2.3`) is accepted; a digest is stronger because tags can be
moved.

**Fix:** pin a version tag or a digest.

---

## MCP010: unreadable-config

**Severity:** info · **Category:** hygiene

The file is not valid JSON (or JSONC), so its servers were not audited. This is
not a vulnerability, but a silent skip is worse than a noisy error in CI.

**Fix:** repair the syntax and re-run `mcpcheck`.

---

## MCP011: loose-config-permissions

**Severity:** medium · **Category:** secrets

On POSIX systems, a config that contains a credential is readable by group or
other users. Other local accounts, backup jobs, and container mounts can read it.

```bash
chmod 600 ~/.cursor/mcp.json
```

Only reported when a secret finding already exists for the same file, and only
for files outside the current project directory: checked-in configs are expected
to be world-readable, while a home-directory config is not. Windows ACLs are not
inspected.
