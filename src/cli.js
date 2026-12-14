import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { discoverTargets, targetsFromPaths } from './discover.js';
import { loadTargets } from './load.js';
import { analyze, RULES, SEVERITIES, SEVERITY_RANK } from './rules.js';
import { renderJson, renderPretty, renderRuleList, renderSarif } from './report.js';
import { displayPath } from './util.js';
import { VERSION } from './version.js';

class UsageError extends Error {}

const HELP = `mcpcheck ${VERSION} - offline security linter for MCP configurations

Usage:
  mcpcheck [paths...] [options]

  With no paths, mcpcheck discovers configs for Claude Desktop, Claude Code,
  Cursor, VS Code, Windsurf, Cline and OpenCode, plus project-level files.

Options:
  --format <pretty|json|sarif>   Output format (default: pretty)
  -o, --output <file>            Write the report to a file
  --fail-on <none|low|medium|high|critical>
                                 Exit 1 when a finding at this level exists (default: high)
  --min-severity <low|medium|high|critical>
                                 Hide findings below this level (score still counts them)
  --ignore <ids>                 Comma-separated rule ids to ignore (repeatable)
  --config <file>                Read options from a JSON file (default: .mcpcheck.json)
  --no-config                    Ignore .mcpcheck.json
  --no-color                     Disable ANSI colors
  --verbose                      List every config that was scanned
  --list-rules                   Print every rule and exit
  -V, --version                  Print the version and exit
  -h, --help                     Show this help

Examples:
  mcpcheck                                   audit configs on this machine
  mcpcheck ~/.cursor/mcp.json --verbose      audit one file
  mcpcheck . --format sarif -o mcpcheck.sarif
  mcpcheck --fail-on critical --ignore MCP008

Exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage error

Docs: https://github.com/Ahmed-M-Taha/mcpcheck
`;

/**
 * Run the CLI.
 * @param {string[]} argv
 * @param {{stdout?: NodeJS.WritableStream, stderr?: NodeJS.WritableStream, cwd?: string, env?: object, platform?: string, home?: string}} io
 * @returns {number} process exit code
 */
export async function main(argv, io = {}) {
  const streams = {
    stdout: io.stdout ?? process.stdout,
    stderr: io.stderr ?? process.stderr,
    cwd: io.cwd ?? process.cwd(),
    env: io.env ?? process.env,
    platform: io.platform ?? process.platform,
    home: io.home ?? os.homedir(),
  };

  let opts;
  try {
    opts = parseArgs(argv);
    return run(opts, streams);
  } catch (error) {
    if (error instanceof UsageError) {
      streams.stderr.write(`mcpcheck: ${error.message}\n`);
      if (opts === undefined || opts.help) streams.stderr.write(`\n${HELP}`);
      return 2;
    }
    throw error;
  }
}

function parseArgs(argv) {
  const opts = {
    paths: [],
    ignore: [],
    format: 'pretty',
    failOn: 'high',
    minSeverity: 'low',
    color: undefined,
    verbose: false,
    help: false,
    version: false,
    listRules: false,
    output: null,
    config: null,
    noConfig: false,
    provided: new Set(),
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--') {
      opts.paths.push(...argv.slice(index + 1));
      break;
    }
    if (!arg.startsWith('-') || arg === '-') {
      opts.paths.push(arg);
      continue;
    }

    const equals = arg.indexOf('=');
    const flag = equals === -1 ? arg : arg.slice(0, equals);
    const inline = equals === -1 ? undefined : arg.slice(equals + 1);
    const value = () => {
      if (inline !== undefined) return inline;
      index += 1;
      if (index >= argv.length) throw new UsageError(`${flag} requires a value`);
      return argv[index];
    };

    switch (flag) {
      case '-h':
      case '--help':
        opts.help = true;
        break;
      case '-V':
      case '--version':
        opts.version = true;
        break;
      case '--list-rules':
        opts.listRules = true;
        break;
      case '--format':
        opts.format = value();
        opts.provided.add('format');
        break;
      case '-o':
      case '--output':
        opts.output = value();
        break;
      case '--fail-on':
        opts.failOn = value();
        opts.provided.add('failOn');
        break;
      case '--min-severity':
        opts.minSeverity = value();
        opts.provided.add('minSeverity');
        break;
      case '--ignore':
        opts.ignore.push(...value().split(',').map((entry) => entry.trim()).filter(Boolean));
        break;
      case '--config':
        opts.config = value();
        break;
      case '--no-config':
        opts.noConfig = true;
        break;
      case '--no-color':
        opts.color = false;
        break;
      case '--color':
        opts.color = true;
        break;
      case '--verbose':
        opts.verbose = true;
        break;
      default:
        throw new UsageError(`unknown option: ${flag}`);
    }
  }

  return opts;
}

function run(opts, streams) {
  const { cwd } = streams;

  if (opts.help) {
    streams.stdout.write(HELP);
    return 0;
  }
  if (opts.version) {
    streams.stdout.write(`mcpcheck ${VERSION}\n`);
    return 0;
  }
  if (opts.listRules) {
    streams.stdout.write(renderRuleList());
    return 0;
  }

  const config = readConfig(opts, cwd);

  if (!opts.provided.has('format') && config.format) opts.format = config.format;
  if (!opts.provided.has('failOn') && config.failOn) opts.failOn = config.failOn;
  if (!opts.provided.has('minSeverity') && config.minSeverity) opts.minSeverity = config.minSeverity;
  if (opts.paths.length === 0 && Array.isArray(config.paths)) opts.paths = config.paths;
  if (Array.isArray(config.ignore)) opts.ignore.push(...config.ignore);

  if (!['pretty', 'json', 'sarif'].includes(opts.format)) {
    throw new UsageError(`invalid --format "${opts.format}" (expected pretty, json or sarif)`);
  }
  if (opts.failOn !== 'none' && !SEVERITIES.includes(opts.failOn)) {
    throw new UsageError(`invalid --fail-on "${opts.failOn}" (expected none, ${SEVERITIES.join(', ')})`);
  }
  if (!SEVERITIES.includes(opts.minSeverity) || opts.minSeverity === 'info') {
    throw new UsageError(`invalid --min-severity "${opts.minSeverity}" (expected low, medium, high or critical)`);
  }

  const ignore = new Set();
  for (const rawId of opts.ignore) {
    const id = String(rawId).toUpperCase();
    if (!RULES[id]) throw new UsageError(`unknown rule id "${rawId}" (run --list-rules to see them)`);
    ignore.add(id);
  }

  let targets;
  let searched = [];
  if (opts.paths.length > 0) {
    const result = targetsFromPaths(opts.paths, cwd);
    if (result.missing.length > 0) {
      throw new UsageError(`path not found: ${result.missing.join(', ')}`);
    }
    targets = result.targets;
  } else {
    const result = discoverTargets({
      cwd,
      home: streams.home,
      env: streams.env,
      platform: streams.platform,
    });
    targets = result.targets;
    searched = result.searched;
  }

  const configs = loadTargets(targets);
  const { findings, stats } = analyze(configs, { platform: streams.platform, cwd });
  const kept = findings.filter((finding) => !ignore.has(finding.rule));
  const visible = kept.filter((finding) => SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[opts.minSeverity]);

  const renderOptions = {
    findings: visible,
    allFindings: kept,
    stats,
    configs,
    version: VERSION,
    cwd,
    home: streams.home,
  };

  let content;
  if (opts.format === 'json') {
    content = renderJson(renderOptions);
  } else if (opts.format === 'sarif') {
    content = renderSarif(renderOptions);
  } else {
    const color = opts.color ?? (Boolean(streams.stdout.isTTY) && !streams.env.NO_COLOR && !opts.output);
    content = renderPretty({ ...renderOptions, color, verbose: opts.verbose });
    if (targets.length === 0 && opts.verbose) {
      const lines = ['', 'Searched:'];
      for (const file of searched) lines.push(`  ${displayPath(file, cwd, streams.home)}`);
      content += `${lines.join('\n')}\n`;
    }
  }

  if (opts.output) {
    const outputPath = path.resolve(cwd, opts.output);
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, content, 'utf8');
    streams.stderr.write(`mcpcheck: wrote ${displayPath(outputPath, cwd, streams.home)} (${visible.length} findings)\n`);
  } else {
    streams.stdout.write(content);
  }

  if (opts.failOn === 'none') return 0;
  const threshold = SEVERITY_RANK[opts.failOn];
  return kept.some((finding) => SEVERITY_RANK[finding.severity] >= threshold) ? 1 : 0;
}

function readConfig(opts, cwd) {
  if (opts.noConfig) return {};
  const explicit = Boolean(opts.config);
  const file = explicit ? path.resolve(cwd, opts.config) : path.join(cwd, '.mcpcheck.json');
  if (!fs.existsSync(file)) {
    if (explicit) throw new UsageError(`config file not found: ${opts.config}`);
    return {};
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    throw new UsageError(`cannot parse ${path.basename(file)}: ${error.message}`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new UsageError(`${path.basename(file)} must contain a JSON object`);
  }
  return parsed;
}

export { HELP };
