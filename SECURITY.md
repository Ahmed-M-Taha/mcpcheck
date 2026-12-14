# Security policy

## Supported versions

The latest `0.x` release receives fixes.

## Reporting a vulnerability in mcpcheck

Please use GitHub's private vulnerability reporting:

<https://github.com/Ahmed-M-Taha/mcpcheck/security/advisories/new>

Do not open a public issue. Include the version, the input that triggers the
problem, and the impact you expect. This is a volunteer project, so response
times are best effort; acknowledgement is the goal within a few days.

## Threat model

`mcpcheck` reads untrusted configuration files. It assumes:

- Config content is attacker-controlled JSON. It is parsed with `JSON.parse`,
  never evaluated. Config commands are never executed.
- No network access is performed at any point. There is no telemetry.
- Output may be pasted into tickets and CI logs, so findings must never contain a
  full credential. This is enforced by tests, but redaction is pattern-based and
  can miss unusual formats. Treat a report as sensitive anyway.

Out of scope for this tool, by design:

- Inspecting server source code, container images, or package contents.
- Connecting to an MCP server and evaluating its tool descriptions for prompt
  injection or tool poisoning.
- Sandboxing anything. `mcpcheck` is a linter, not a runtime control.

## If mcpcheck finds a secret

Rotate it. Deleting the line from the config does not remove it from shell
history, backups, cloud sync versions, or git history. Treat the credential as
compromised.
