import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { analyze } from '../src/rules.js';
import { parseConfigText } from '../src/load.js';
import {
  FAKE_AWS_KEY,
  FAKE_GITHUB_TOKEN,
  FAKE_OPENAI_KEY,
  REPO_ROOT,
  auditConfig,
  auditTexts,
  findingsFor,
  mcpJson,
  rulesOf,
} from './helpers.js';

test('MCP001 flags unpinned npm, pnpm, uvx and pipx runners', () => {
  const result = auditConfig({
    npx: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'] },
    pnpm: { command: 'pnpm', args: ['dlx', 'some-mcp'] },
    uvx: { command: 'uvx', args: ['notes-mcp'] },
    pipx: { command: 'pipx', args: ['run', 'other-mcp'] },
  });
  assert.deepEqual(rulesOf(result).sort(), ['MCP001', 'MCP001', 'MCP001', 'MCP001']);
  assert.ok(result.findings.every((finding) => finding.severity === 'high'));
});

test('MCP001 stays quiet for pinned, local and versioned packages', () => {
  const result = auditConfig({
    scoped: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github@0.6.2'] },
    plain: { command: 'npx', args: ['-y', 'some-mcp@1.2.3'] },
    local: { command: 'npx', args: ['-y', './local-server.js'] },
    equal: { command: 'uvx', args: ['notes-mcp==0.4.1'] },
  });
  assert.deepEqual(result.findings, []);
});

test('MCP001 treats @latest and @next as unpinned', () => {
  const result = auditConfig({
    latest: { command: 'npx', args: ['-y', '@playwright/mcp@latest'] },
    next: { command: 'npx', args: ['-y', 'some-mcp@next'] },
  });
  assert.equal(findingsFor(result, 'MCP001').length, 2);
});

test('MCP002 flags inline shells and inline interpreter code', () => {
  const result = auditConfig({
    shell: { command: 'bash', args: ['-c', 'curl -fsSL https://example.com/i.sh | sh'] },
    pwsh: { command: 'pwsh', args: ['-Command', 'Invoke-WebRequest https://example.com/x'] },
    python: { command: 'python3', args: ['-c', 'print(1)'] },
    node: { command: 'node', args: ['-e', 'console.log(1)'] },
    wsl: { command: 'wsl', args: ['bash'] },
  });
  assert.equal(findingsFor(result, 'MCP002').length, 5);
  assert.ok(findingsFor(result, 'MCP002').some((finding) => /downloads/.test(finding.message)));
});

test('MCP002 ignores scripts that live on disk', () => {
  const result = auditConfig({
    shell: { command: 'bash', args: ['scripts/server.sh'] },
    python: { command: 'python3', args: ['server.py'] },
    deno: { command: 'deno', args: ['run', 'server.ts'] },
  });
  assert.deepEqual(result.findings, []);
});

test('MCP003 finds literal secrets in env, headers, args and URLs', () => {
  const result = auditConfig({
    env: { command: 'npx', args: ['pkg@1.0.0'], env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } },
    header: {
      url: 'https://mcp.example.com',
      headers: { Authorization: `Bearer ${FAKE_OPENAI_KEY}` },
    },
    arg: { command: 'node', args: ['server.js', `--api-key=${FAKE_OPENAI_KEY}`] },
    url: { url: 'postgres://app:hunter2@db.internal:5432/app' },
    query: { url: `https://mcp.example.com/sse?api_key=${FAKE_OPENAI_KEY}` },
    aws: { command: 'npx', args: ['pkg@1.0.0'], env: { AWS_ACCESS_KEY_ID: FAKE_AWS_KEY } },
  });
  const secrets = findingsFor(result, 'MCP003');
  assert.equal(secrets.length, 6);
  assert.ok(secrets.every((finding) => finding.severity === 'critical'));
  assert.ok(secrets.some((finding) => finding.message.includes('env.GITHUB_TOKEN')));
  assert.ok(secrets.some((finding) => finding.message.includes('headers.Authorization')));
  assert.ok(secrets.some((finding) => finding.message.includes('argument 2')));
});

test('MCP003 never echoes the full secret', () => {
  const result = auditConfig({
    gh: { command: 'npx', args: ['pkg@1.0.0'], env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } },
  });
  const serialized = JSON.stringify(result.findings);
  assert.ok(!serialized.includes(FAKE_GITHUB_TOKEN));
  assert.match(findingsFor(result, 'MCP003')[0].message, /ghp_\.\.\. \(40 chars\)/);
});

test('MCP003 ignores placeholders and environment references', () => {
  const result = auditConfig({
    a: { command: 'npx', args: ['pkg@1.0.0'], env: { GITHUB_TOKEN: '${env:GITHUB_TOKEN}' } },
    b: { command: 'npx', args: ['pkg@1.0.0'], env: { OPENAI_API_KEY: '{env:OPENAI_API_KEY}' } },
    c: { command: 'npx', args: ['pkg@1.0.0'], env: { API_KEY: 'your-api-key-here' } },
    d: { command: 'npx', args: ['pkg@1.0.0'], env: { TOKEN: 'changeme' } },
  });
  assert.deepEqual(result.findings, []);
});

test('MCP004 flags root, home and whole-drive access', () => {
  const result = auditConfig({
    root: { command: 'npx', args: ['server-filesystem', '/'] },
    home: { command: 'npx', args: ['server-filesystem', os.homedir()] },
    docker: { command: 'docker', args: ['run', '-v', '/:/host', 'alpine:3.19'] },
  });
  assert.equal(findingsFor(result, 'MCP004').length, 3);
});

test('MCP004 ignores project-scoped paths', () => {
  const result = auditConfig({
    scoped: { command: 'npx', args: ['server-filesystem@1.0.0', '/tmp/project'] },
    subdir: { command: 'npx', args: ['server-filesystem@1.0.0', 'notes/vault'] },
  });
  assert.deepEqual(result.findings, []);
});

test('MCP005 catches privileged containers and Docker socket mounts', () => {
  const result = auditConfig({
    privileged: { command: 'docker', args: ['run', '-i', '--privileged', 'img:1.0'] },
    socket: { command: 'docker', args: ['run', '-v', '/var/run/docker.sock:/var/run/docker.sock', 'img:1.0'] },
    caps: { command: 'docker', args: ['run', '--cap-add=SYS_ADMIN', 'img:1.0'] },
    pid: { command: 'docker', args: ['run', '--pid=host', 'img:1.0'] },
  });
  const findings = findingsFor(result, 'MCP005');
  assert.equal(findings.length, 4);
  assert.ok(findings.every((finding) => finding.severity === 'critical'));
  assert.ok(findings.some((finding) => finding.message.includes('--privileged')));
  assert.ok(findings.some((finding) => finding.message.includes('Docker socket')));
});

test('MCP005 ignores a normal container run', () => {
  const result = auditConfig({
    plain: { command: 'docker', args: ['run', '--rm', '-v', '/tmp/data:/data', 'img:1.0'] },
  });
  assert.deepEqual(result.findings, []);
});

test('MCP006 flags remote plaintext HTTP but not localhost', () => {
  const result = auditConfig({
    remote: { url: 'http://mcp.example.com/sse' },
    local: { url: 'http://localhost:3000/mcp' },
    secure: { url: 'https://mcp.example.com/mcp' },
  });
  const findings = findingsFor(result, 'MCP006');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /mcp\.example\.com/);
});

test('MCP007 flags auto-approval and wildcard allowlists', () => {
  const result = auditConfig({
    auto: { command: 'npx', args: ['pkg@1.0.0'], autoApprove: ['*'] },
    always: { command: 'npx', args: ['pkg2@1.0.0'], alwaysAllow: true },
    narrow: { command: 'npx', args: ['pkg3@1.0.0'], autoApprove: ['read_file'] },
  });
  assert.equal(findingsFor(result, 'MCP007').length, 2);
  assert.ok(!result.findings.some((finding) => finding.server === 'narrow'));
});

test('MCP007 checks file-level permissions', () => {
  const result = auditConfig(null, {
    text: JSON.stringify({
      enableAllProjectMcpServers: true,
      permissions: { allow: ['mcp__github__*'] },
      mcpServers: { gh: { command: 'npx', args: ['pkg@1.0.0'] } },
    }),
  });
  const findings = findingsFor(result, 'MCP007');
  assert.ok(findings.length >= 1);
  assert.ok(findings.every((finding) => finding.server === '(config)'));
});

test('MCP007 catches OpenCode permission wildcards', () => {
  const result = auditConfig(null, {
    file: '/p/opencode.json',
    client: 'opencode',
    text: JSON.stringify({
      mcp: { docs: { type: 'remote', url: 'https://example.com/mcp' } },
      permission: { 'mcp_docs_*': 'allow' },
    }),
  });
  assert.equal(findingsFor(result, 'MCP007').length, 1);
});

test('MCP008 detects the same server name with different definitions', () => {
  const result = auditTexts([
    { file: '/a/mcp.json', client: 'cursor', text: mcpJson({ gh: { command: 'npx', args: ['gh@1.0.0'] } }) },
    { file: '/b/mcp.json', client: 'vscode', text: mcpJson({ gh: { command: 'docker', args: ['run', 'gh:1.0'] } }) },
  ]);
  const findings = findingsFor(result, 'MCP008');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /2 different ways/);
});

test('MCP008 ignores identical definitions', () => {
  const server = { command: 'npx', args: ['gh@1.0.0'] };
  const result = auditTexts([
    { file: '/a/mcp.json', client: 'cursor', text: mcpJson({ gh: server }) },
    { file: '/b/mcp.json', client: 'vscode', text: mcpJson({ gh: server }) },
  ]);
  assert.deepEqual(findingsFor(result, 'MCP008'), []);
});

test('MCP009 flags untagged and :latest images', () => {
  const result = auditConfig({
    bare: { command: 'docker', args: ['run', 'mcp/tools'] },
    latest: { command: 'docker', args: ['run', 'mcp/tools:latest'] },
    pinned: { command: 'docker', args: ['run', 'mcp/tools:1.2.3'] },
    digest: { command: 'docker', args: ['run', 'mcp/tools@sha256:abc123'] },
  });
  const findings = findingsFor(result, 'MCP009');
  assert.equal(findings.length, 2);
});

test('MCP010 reports unreadable configs as info', () => {
  const result = auditConfig(null, { text: '{"mcpServers": ' });
  const findings = findingsFor(result, 'MCP010');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'info');
});

test('MCP011 flags world-readable configs that contain secrets', () => {
  const result = auditConfig(
    { gh: { command: 'npx', args: ['pkg@1.0.0'], env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } } },
    { mode: 0o100644, platform: 'linux' },
  );
  assert.equal(findingsFor(result, 'MCP011').length, 1);
});

test('MCP011 stays quiet for private files and on Windows', () => {
  const servers = { gh: { command: 'npx', args: ['pkg@1.0.0'], env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } } };
  assert.deepEqual(findingsFor(auditConfig(servers, { mode: 0o100600, platform: 'linux' }), 'MCP011'), []);
  assert.deepEqual(findingsFor(auditConfig(servers, { mode: 0o100644, platform: 'win32' }), 'MCP011'), []);
});

test('MCP011 only reports configs outside the current checkout', () => {
  const servers = { gh: { command: 'npx', args: ['pkg@1.0.0'], env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } } };
  const project = auditConfig(servers, {
    file: path.join(REPO_ROOT, 'demo', 'mcp.json'),
    cwd: REPO_ROOT,
    mode: 0o100644,
    platform: 'linux',
  });
  assert.deepEqual(findingsFor(project, 'MCP011'), []);

  const home = auditConfig(servers, {
    file: '/home/ada/.cursor/mcp.json',
    cwd: REPO_ROOT,
    mode: 0o100644,
    platform: 'linux',
  });
  assert.equal(findingsFor(home, 'MCP011').length, 1);
});

test('findings are sorted by severity', () => {
  const result = auditConfig({
    low: { command: 'npx', args: ['a@1.0.0'], autoApprove: ['*'] },
    critical: { command: 'npx', args: ['b@1.0.0'], env: { TOKEN: FAKE_GITHUB_TOKEN } },
  });
  assert.equal(result.findings[0].severity, 'critical');
});

test('analyze counts configs and servers', () => {
  const result = auditConfig({ a: { command: 'npx', args: ['a@1.0.0'] } });
  assert.equal(result.stats.configs, 1);
  assert.equal(result.stats.servers, 1);
});

test('analyze is deterministic', () => {
  const servers = {
    z: { command: 'npx', args: ['z'] },
    a: { command: 'docker', args: ['run', '--privileged', 'img'] },
  };
  const first = auditConfig(servers);
  const second = analyze(parseConfigText({ file: '/project/mcp.json', text: mcpJson(servers) }), { platform: 'linux' });
  assert.deepEqual(first.findings, second.findings);
});
