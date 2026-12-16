import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { VERSION } from '../src/version.js';
import { REPO_ROOT, tempDir, writeFile } from './helpers.js';

const BIN = path.join(REPO_ROOT, 'bin', 'mcpcheck.js');
const DEMO = path.join(REPO_ROOT, 'demo');

function run(args, options = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd: options.cwd ?? REPO_ROOT,
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1' },
    timeout: 30_000,
  });
}

test('cli exits 1 when the demo has findings at or above the threshold', () => {
  const result = run([DEMO, '--no-color']);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes(`mcpcheck ${VERSION}`));
  assert.match(result.stdout, /MCP005/);
  assert.match(result.stdout, /Score \d+\/100/);
  assert.ok(!result.stdout.includes('\u001b['));
});

test('cli --fail-on none always exits 0', () => {
  assert.equal(run([DEMO, '--fail-on', 'none']).status, 0);
});

test('cli --format json returns a valid report without leaking secrets', () => {
  const result = run([DEMO, '--format', 'json']);
  assert.equal(result.status, 1);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.tool, 'mcpcheck');
  assert.equal(payload.summary.configs, 5);
  assert.ok(payload.summary.findings >= 10);
  assert.ok(!result.stdout.includes('AKIAIOSFODNN7EXAMPLE'));
});

test('cli --ignore removes rules and can clear the failure', () => {
  const result = run([DEMO, '--ignore', 'MCP001,MCP002,MCP003,MCP004,MCP005,MCP006,MCP007,MCP008,MCP009', '--format', 'json']);
  assert.equal(result.status, 0);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.findings.length, 0);
});

test('cli --min-severity filters output but keeps the score and exit code', () => {
  const result = run([DEMO, '--min-severity', 'critical', '--no-color']);
  assert.equal(result.status, 1);
  assert.ok(!result.stdout.includes('MCP008'));
  assert.match(result.stdout, /Showing \d+ of \d+ findings/);
});

test('cli --format sarif writes valid JSON to --output', () => {
  const dir = tempDir();
  const output = path.join(dir, 'report.sarif');
  const result = run([DEMO, '--format', 'sarif', '--output', output, '--fail-on', 'none']);
  assert.equal(result.status, 0);
  assert.match(result.stderr, /wrote .*report\.sarif/);

  const payload = JSON.parse(fs.readFileSync(output, 'utf8'));
  assert.equal(payload.version, '2.1.0');
  assert.ok(payload.runs[0].results.length > 0);
});

test('cli reads .mcpcheck.json from the working directory', () => {
  const dir = tempDir();
  writeFile(dir, 'mcp.json', JSON.stringify({ mcpServers: { x: { command: 'npx', args: ['pkg'] } } }));
  writeFile(dir, '.mcpcheck.json', JSON.stringify({
    paths: ['mcp.json'],
    ignore: ['MCP001'],
    failOn: 'none',
  }));

  const result = run([], { cwd: dir });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /No findings/);
});

test('cli --config reports a missing file', () => {
  const result = run([DEMO, '--config', 'does-not-exist.json']);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /config file not found/);
});

test('cli --version and --list-rules work without scanning', () => {
  const version = run(['--version']);
  assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), `mcpcheck ${VERSION}`);

  const rules = run(['--list-rules']);
  assert.equal(rules.status, 0);
  assert.match(rules.stdout, /MCP001/);
  assert.match(rules.stdout, /MCP011/);
});

test('cli --help prints usage', () => {
  const result = run(['--help']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Usage:/);
  assert.match(result.stdout, /--fail-on/);
});

test('cli rejects unknown options, formats, rules and paths', () => {
  assert.equal(run(['--nope']).status, 2);
  assert.match(run(['--nope']).stderr, /unknown option/);
  assert.equal(run([DEMO, '--format', 'xml']).status, 2);
  assert.equal(run([DEMO, '--fail-on', 'sometimes']).status, 2);
  assert.equal(run([DEMO, '--ignore', 'MCP999']).status, 2);
  assert.equal(run(['no-such-directory']).status, 2);
});

test('cli --verbose lists scanned configs', () => {
  const result = run([DEMO, '--verbose', '--no-color', '--fail-on', 'none']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /demo\/\.cursor\/mcp\.json/);
});
