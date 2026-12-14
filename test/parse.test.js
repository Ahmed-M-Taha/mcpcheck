import test from 'node:test';
import assert from 'node:assert/strict';
import { parseConfigText } from '../src/load.js';
import { mcpJson } from './helpers.js';

test('parses the standard mcpServers shape', () => {
  const [config] = parseConfigText({
    file: '/p/mcp.json',
    text: mcpJson({
      files: { command: 'npx', args: ['-y', 'pkg'], env: { A: '1' } },
      remote: { url: 'https://example.com/mcp', headers: { 'X-Key': 'k' } },
    }),
  });

  assert.equal(config.servers.length, 2);
  const [files, remote] = config.servers;
  assert.equal(files.command, 'npx');
  assert.deepEqual(files.args, ['-y', 'pkg']);
  assert.deepEqual(files.env, { A: '1' });
  assert.equal(files.transport, 'stdio');
  assert.equal(remote.transport, 'http');
  assert.deepEqual(remote.headers, { 'X-Key': 'k' });
});

test('parses VS Code servers with inputs present', () => {
  const [config] = parseConfigText({
    file: '/p/.vscode/mcp.json',
    client: 'vscode',
    text: JSON.stringify({
      inputs: [{ id: 'token', type: 'promptString', password: true }],
      servers: { gh: { type: 'stdio', command: 'npx', args: ['gh-mcp'] } },
    }),
  });
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0].name, 'gh');
});

test('parses OpenCode local and remote servers', () => {
  const [config] = parseConfigText({
    file: '/p/opencode.json',
    client: 'opencode',
    text: JSON.stringify({
      mcp: {
        local: { type: 'local', command: ['bun', 'x', 'pkg@1.0.0'], environment: { TOKEN: '{env:TOKEN}' } },
        remote: { type: 'remote', url: 'https://mcp.example.com', headers: { Authorization: 'Bearer {env:TOKEN}' } },
      },
    }),
  });
  assert.equal(config.servers.length, 2);
  assert.equal(config.servers[0].command, 'bun');
  assert.deepEqual(config.servers[0].args, ['x', 'pkg@1.0.0']);
  assert.equal(config.servers[0].env.TOKEN, '{env:TOKEN}');
  assert.equal(config.servers[1].transport, 'http');
});

test('parses Zed context_servers', () => {
  const [config] = parseConfigText({
    file: '/p/zed-settings.json',
    text: JSON.stringify({
      context_servers: {
        docs: { command: { path: 'uvx', args: ['docs-mcp'], env: { A: 'b' } } },
      },
    }),
  });
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0].command, 'uvx');
  assert.deepEqual(config.servers[0].args, ['docs-mcp']);
});

test('accepts JSONC comments and trailing commas', () => {
  const text = `{
    // a comment
    "mcp": {
      "notes": {
        "type": "local",
        "command": ["uvx", "notes-mcp"], /* block */
        "enabled": true,
      },
    },
  }`;
  const [config] = parseConfigText({ file: '/p/opencode.jsonc', client: 'opencode', text });
  assert.equal(config.parseError, null);
  assert.equal(config.servers.length, 1);
  assert.equal(config.servers[0].name, 'notes');
});

test('expands Claude Code per-project servers into scopes', () => {
  const text = JSON.stringify({
    mcpServers: { shared: { command: 'npx', args: ['shared@1.0.0'] } },
    projects: {
      '/work/app': { mcpServers: { db: { command: 'npx', args: ['db@2.0.0'] } } },
      '/work/docs': { mcpServers: {} },
    },
  });
  const configs = parseConfigText({ file: '/home/u/.claude.json', client: 'claude-code', text });
  assert.equal(configs.length, 2);
  assert.deepEqual(configs[0].servers.map((server) => server.name), ['shared']);
  assert.equal(configs[1].scope, 'project:/work/app');
  assert.deepEqual(configs[1].servers.map((server) => server.name), ['db']);
  assert.equal(configs[0].isPrimary, true);
  assert.equal(configs[1].isPrimary, false);
});

test('skips disabled servers', () => {
  const [config] = parseConfigText({
    file: '/p/mcp.json',
    text: mcpJson({
      off: { command: 'npx', args: ['x'], enabled: false },
      off2: { command: 'npx', args: ['y'], disabled: true },
      on: { command: 'npx', args: ['z'] },
    }),
  });
  assert.deepEqual(config.servers.map((server) => server.name), ['on']);
});

test('reports malformed JSON instead of throwing', () => {
  const [config] = parseConfigText({ file: '/p/mcp.json', text: '{ nope }' });
  assert.match(config.parseError, /Invalid JSON/);
  assert.deepEqual(config.servers, []);
});

test('reports a non-object root', () => {
  const [config] = parseConfigText({ file: '/p/mcp.json', text: '[]' });
  assert.match(config.parseError, /not a JSON object/);
});
