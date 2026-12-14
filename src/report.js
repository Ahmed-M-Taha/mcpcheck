import os from 'node:os';
import { RULES, SEVERITIES } from './rules.js';
import { computeScore } from './score.js';
import { displayPath, stripControlChars, truncate } from './util.js';

const REPO = 'https://github.com/Ahmed-M-Taha/mcpcheck';
const DOCS = `${REPO}/blob/main/docs/rules.md`;

const SEVERITY_LABEL = {
  info: 'INFO',
  low: 'LOW',
  medium: 'MEDIUM',
  high: 'HIGH',
  critical: 'CRITICAL',
};

const SARIF_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

export function buildSummary(findings, stats) {
  const score = computeScore(findings);
  return {
    score: score.score,
    grade: score.grade,
    counts: score.counts,
    findings: findings.length,
    configs: stats.configs,
    servers: stats.servers,
  };
}

function makeColors(enabled) {
  const wrap = (code) => (value) => (enabled ? `\u001b[${code}m${value}\u001b[0m` : String(value));
  return {
    bold: wrap('1'),
    dim: wrap('2'),
    red: wrap('31'),
    green: wrap('32'),
    yellow: wrap('33'),
    cyan: wrap('36'),
    gray: wrap('90'),
  };
}

function severityColor(colors, severity) {
  if (severity === 'critical' || severity === 'high') return colors.red;
  if (severity === 'medium') return colors.yellow;
  if (severity === 'low') return colors.cyan;
  return colors.gray;
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

function findingLocation(finding, cwd, home) {
  return displayPath(finding.file, cwd, home);
}

export function renderPretty({
  findings,
  allFindings = findings,
  stats,
  configs = [],
  version,
  color = false,
  verbose = false,
  cwd = process.cwd(),
  home = os.homedir(),
}) {
  const colors = makeColors(color);
  const summary = buildSummary(allFindings, stats);
  const lines = [];
  lines.push(colors.bold('mcpcheck') + colors.dim(` ${version}  |  ${plural(stats.configs, 'config')}  |  ${plural(stats.servers, 'server')}`));
  lines.push('');

  if (verbose) {
    for (const config of configs) {
      const path = stripControlChars(displayPath(config.file, cwd, home));
      const note = config.parseError
        ? colors.red('parse error')
        : colors.dim(plural(config.servers.length, 'server'));
      lines.push(`  ${colors.dim('-')} ${stripControlChars(config.client)}  ${path}  ${note}`);
    }
    if (configs.length > 0) lines.push('');
  }

  if (stats.configs === 0) {
    lines.push('  No MCP configurations found.');
    lines.push('');
    lines.push(colors.dim('  Pass a file or directory, e.g. mcpcheck ~/.cursor/mcp.json'));
    return `${lines.join('\n')}\n`;
  }

  if (allFindings.length === 0) {
    lines.push(`  ${colors.green('No findings.')} ${plural(stats.configs, 'config')} | ${plural(stats.servers, 'server')} | score ${summary.score}/100 (${summary.grade})`);
    return `${lines.join('\n')}\n`;
  }

  const width = findings.length === 0
    ? 0
    : Math.min(48, Math.max(...findings.map((finding) => `${finding.client} > ${finding.server}`.length)));
  for (const finding of findings) {
    const label = SEVERITY_LABEL[finding.severity].padEnd(8);
    const target = truncate(stripControlChars(`${finding.client} > ${finding.server}`), 44);
    const location = truncate(stripControlChars(findingLocation(finding, cwd, home)), 52);

    lines.push(
      `  ${severityColor(colors, finding.severity)(colors.bold(label))} ${colors.dim(finding.rule.padEnd(6))} ${colors.bold(target.padEnd(width))}  ${colors.dim(`| ${location}`)}`,
    );
    lines.push(`    ${stripControlChars(finding.message)}`);
    lines.push(`    ${colors.dim(`fix: ${stripControlChars(finding.fix)}`)}`);
    lines.push('');
  }

  const counted = SEVERITIES
    .filter((severity) => severity !== 'info' || summary.counts.info > 0)
    .reverse()
    .filter((severity) => summary.counts[severity] > 0)
    .map((severity) => `${summary.counts[severity]} ${severity}`)
    .join(' | ');

  const scoreColor = summary.score >= 90 ? colors.green : summary.score >= 70 ? colors.yellow : colors.red;
  lines.push(colors.dim('  ' + '-'.repeat(62)));
  lines.push(`  ${summary.findings === 0 ? 'No findings' : plural(summary.findings, 'finding')} in ${plural(stats.configs, 'config')} (${plural(stats.servers, 'server')})`);
  lines.push(`  ${scoreColor(colors.bold(`Score ${summary.score}/100 (${summary.grade})`))}${counted ? colors.dim(`   ${counted}`) : ''}`);
  if (findings.length < allFindings.length) {
    lines.push(colors.dim(`  Showing ${findings.length} of ${allFindings.length} findings. The score uses all of them.`));
  }
  lines.push(colors.dim(`  Rules: ${DOCS}`));

  return `${lines.join('\n')}\n`;
}

export function renderJson({
  findings,
  allFindings = findings,
  stats,
  configs = [],
  version,
  cwd = process.cwd(),
  home = os.homedir(),
}) {
  const payload = {
    schemaVersion: 1,
    tool: 'mcpcheck',
    version,
    summary: buildSummary(allFindings, stats),
    configs: configs.map((config) => ({
      file: displayPath(config.file, cwd, home),
      client: config.client,
      scope: config.scope,
      servers: config.servers.map((server) => server.name),
      error: config.parseError,
    })),
    findings: findings.map((finding) => ({
      rule: finding.rule,
      severity: finding.severity,
      category: finding.category,
      title: finding.title,
      message: finding.message,
      fix: finding.fix,
      server: finding.server,
      client: finding.client,
      scope: finding.scope,
      file: displayPath(finding.file, cwd, home),
      line: finding.line,
    })),
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

export function renderSarif({
  findings,
  stats,
  configs = [],
  version,
  cwd = process.cwd(),
  home = os.homedir(),
}) {
  const rules = Object.values(RULES).map((rule) => ({
    id: rule.id,
    name: rule.slug,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.summary },
    help: { text: `fix: ${rule.fix}`, markdown: `**Fix:** ${rule.fix}` },
    helpUri: `${DOCS}#${rule.id.toLowerCase()}-${rule.slug}`,
    defaultConfiguration: { level: SARIF_LEVEL[rule.severity] },
    properties: { severity: rule.severity, category: rule.category, weight: rule.weight },
  }));

  const results = findings.map((finding) => {
    const location = displayPath(finding.file, cwd, home);
    const physicalLocation = {
      artifactLocation: { uri: encodeURI(location) },
      ...(finding.line ? { region: { startLine: finding.line } } : {}),
    };
    return {
      ruleId: finding.rule,
      ruleIndex: rules.findIndex((rule) => rule.id === finding.rule),
      level: SARIF_LEVEL[finding.severity],
      message: { text: `${finding.message} [${finding.client} > ${finding.server}]` },
      locations: [{ physicalLocation }],
      properties: { severity: finding.severity, category: finding.category, scope: finding.scope },
    };
  });

  const payload = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcpcheck',
            informationUri: REPO,
            version,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: { configs: stats.configs, servers: stats.servers },
          },
        ],
        results,
      },
    ],
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

export function renderRuleList() {
  const lines = [];
  for (const rule of Object.values(RULES)) {
    lines.push(`${rule.id}  ${rule.severity.padEnd(8)}  ${rule.slug}`);
    lines.push(`  ${rule.title}`);
    lines.push(`  ${rule.summary}`);
    lines.push(`  fix: ${rule.fix}`);
    lines.push('');
  }
  return `${lines.join('\n').trimEnd()}\n`;
}
