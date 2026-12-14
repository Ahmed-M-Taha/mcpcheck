import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { RULES } from '../src/rules.js';
import { REPO_ROOT } from './helpers.js';

test('README demo output matches the real CLI output', () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  const block = readme.match(/```text\n([\s\S]*?)```/);
  assert.ok(block, 'README is missing a ```text demo block');

  const result = spawnSync(
    process.execPath,
    [path.join(REPO_ROOT, 'bin', 'mcpcheck.js'), 'demo', '--no-color', '--min-severity', 'high', '--fail-on', 'none'],
    { cwd: REPO_ROOT, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } },
  );

  assert.equal(normalizeNewlines(block[1]), normalizeNewlines(result.stdout));
});

function normalizeNewlines(value) {
  return value.replace(/\r\n/g, '\n').trimEnd();
}

test('every rule has a docs heading that matches its SARIF helpUri anchor', () => {
  const docs = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'rules.md'), 'utf8');
  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');

  for (const rule of Object.values(RULES)) {
    const heading = `## ${rule.id}: ${rule.slug}`;
    assert.ok(docs.includes(heading), `docs/rules.md is missing heading "${heading}"`);

    // GitHub turns "## MCP001: unpinned-package" into #mcp001-unpinned-package,
    // which is what src/report.js emits as the SARIF helpUri.
    const link = `docs/rules.md#${rule.id.toLowerCase()}-${rule.slug}`;
    assert.ok(readme.includes(link), `README is missing a link to ${link}`);
  }
});
