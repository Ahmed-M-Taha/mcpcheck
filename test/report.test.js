import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { renderJson, renderPretty, renderRuleList, renderSarif } from '../src/report.js';
import { computeScore } from '../src/score.js';
import { RULES } from '../src/rules.js';
import { VERSION } from '../src/version.js';
import { FAKE_GITHUB_TOKEN, REPO_ROOT, auditConfig, findingsFor } from './helpers.js';

function sample() {
  const result = auditConfig({
    gh: { command: 'npx', args: ['-y', 'pkg'], env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } },
    priv: { command: 'docker', args: ['run', '--privileged', 'img'] },
  });
  return {
    ...result,
    version: VERSION,
    cwd: REPO_ROOT,
    allFindings: result.findings,
  };
}

test('package version matches src/version.js', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, VERSION);
});

test('computeScore returns 100/A for a clean report', () => {
  const score = computeScore([]);
  assert.deepEqual({ score: score.score, grade: score.grade }, { score: 100, grade: 'A' });
});

test('computeScore drops below A for a critical finding', () => {
  const result = auditConfig({
    gh: { command: 'npx', args: ['pkg@1.0.0'], env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } },
  });
  const score = computeScore(result.findings);
  assert.equal(score.counts.critical, 1);
  assert.ok(score.score < 80);
});

test('computeScore is monotonic', () => {
  const one = computeScore(auditConfig({ a: { command: 'npx', args: ['a'] } }).findings);
  const two = computeScore(auditConfig({
    a: { command: 'npx', args: ['a'] },
    b: { command: 'npx', args: ['b'] },
  }).findings);
  assert.ok(two.score < one.score);
});

test('renderJson is stable, redacted and machine readable', () => {
  const input = sample();
  const payload = JSON.parse(renderJson(input));

  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.tool, 'mcpcheck');
  assert.equal(payload.version, VERSION);
  assert.equal(payload.summary.configs, 1);
  assert.equal(payload.summary.servers, 2);
  assert.equal(payload.summary.findings, input.findings.length);
  assert.equal(payload.findings.length, input.findings.length);
  assert.equal(payload.configs.length, 1);
  assert.deepEqual(payload.configs[0].servers.sort(), ['gh', 'priv']);

  const secretFinding = payload.findings.find((finding) => finding.rule === 'MCP003');
  assert.ok(secretFinding);
  assert.equal(typeof secretFinding.line, 'number');
  assert.ok(!JSON.stringify(payload).includes(FAKE_GITHUB_TOKEN));
});

test('renderSarif produces valid SARIF 2.1.0 with resolvable rules', () => {
  const payload = JSON.parse(renderSarif(sample()));
  assert.equal(payload.version, '2.1.0');
  assert.equal(payload.runs.length, 1);

  const run = payload.runs[0];
  assert.equal(run.tool.driver.name, 'mcpcheck');
  assert.equal(run.tool.driver.rules.length, Object.keys(RULES).length);
  assert.ok(run.results.length > 0);

  for (const result of run.results) {
    assert.equal(typeof result.ruleId, 'string');
    assert.ok(run.tool.driver.rules[result.ruleIndex]);
    assert.ok(['error', 'warning', 'note'].includes(result.level));
    assert.ok(result.locations[0].physicalLocation.artifactLocation.uri);
  }

  const critical = run.results.find((result) => result.ruleId === 'MCP003');
  assert.equal(critical.level, 'error');
});

test('renderPretty omits ANSI codes when color is off', () => {
  const output = renderPretty({ ...sample(), color: false });
  assert.ok(!output.includes('\u001b['));
  assert.match(output, /Score \d+\/100 \([A-F]\)/);
  assert.match(output, /MCP003/);
});

test('renderPretty survives a fully filtered report', () => {
  const input = sample();
  const output = renderPretty({ ...input, findings: [], color: false });
  assert.match(output, /Showing 0 of/);
});

test('renderRuleList documents every rule', () => {
  const output = renderRuleList();
  for (const id of Object.keys(RULES)) {
    assert.match(output, new RegExp(id));
  }
});

test('renderPretty strips terminal escape sequences from config values', () => {
  const result = auditConfig({ '\u001b[31mevil': { command: 'npx', args: ['pkg'] } });
  const output = renderPretty({
    ...result,
    version: VERSION,
    cwd: REPO_ROOT,
    allFindings: result.findings,
    color: false,
  });
  assert.ok(!output.includes('\u001b'));
  assert.ok(!output.includes('\u202e'));
});

test('findings keep server and client context', () => {
  const result = auditConfig({ gh: { command: 'npx', args: ['gh'] } }, { client: 'cursor' });
  const finding = findingsFor(result, 'MCP001')[0];
  assert.equal(finding.server, 'gh');
  assert.equal(finding.client, 'cursor');
  assert.equal(finding.category, 'supply-chain');
});
