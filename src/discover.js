import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { toPosix, uniqueBy } from './util.js';

const MAX_DEPTH = 4;
const MAX_FILE_BYTES = 20 * 1024 * 1024;

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  'target',
  'vendor',
  '.venv',
  'venv',
  'env',
  '__pycache__',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'coverage',
  '.cache',
  '.turbo',
  '.gradle',
]);

const PROJECT_CANDIDATES = [
  { rel: '.mcp.json', client: 'claude-code' },
  { rel: 'mcp.json', client: 'generic' },
  { rel: '.cursor/mcp.json', client: 'cursor' },
  { rel: '.vscode/mcp.json', client: 'vscode' },
  { rel: 'opencode.json', client: 'opencode' },
  { rel: 'opencode.jsonc', client: 'opencode' },
  { rel: '.claude/settings.json', client: 'claude-code' },
  { rel: 'claude_desktop_config.json', client: 'claude-desktop' },
];

const FILE_CANDIDATES = new Set([
  '.mcp.json',
  'mcp.json',
  'mcp_config.json',
  'claude_desktop_config.json',
  'cline_mcp_settings.json',
  'opencode.json',
  'opencode.jsonc',
]);

/** Guess which client a config belongs to from its path and file name. */
export function clientForFile(file) {
  const normalized = toPosix(file).toLowerCase();
  const base = path.basename(normalized);
  if (base === 'claude_desktop_config.json') return 'claude-desktop';
  if (base === '.claude.json') return 'claude-code';
  if (base === '.mcp.json') return 'claude-code';
  if (base === 'cline_mcp_settings.json') return 'cline';
  if (base === 'mcp_config.json' && normalized.includes('/windsurf/')) return 'windsurf';
  if (base === 'opencode.json' || base === 'opencode.jsonc') return 'opencode';
  if (normalized.includes('/.cursor/')) return 'cursor';
  if (normalized.includes('/.vscode/')) return 'vscode';
  if (normalized.includes('/.claude/')) return 'claude-code';
  return 'generic';
}

function isCandidateName(name, dir) {
  if (FILE_CANDIDATES.has(name)) return true;
  if (name === 'settings.json') {
    const parent = path.basename(dir);
    return parent === '.claude';
  }
  if (name === '.claude.json') return true;
  return false;
}

function walk(dir, out, depth = 0) {
  if (depth > MAX_DEPTH) return;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(full, out, depth + 1);
    } else if (entry.isFile() && isCandidateName(entry.name, dir)) {
      out.push(full);
    }
  }
}

function existingFile(file) {
  try {
    const stat = fs.statSync(file);
    return stat.isFile() && stat.size <= MAX_FILE_BYTES;
  } catch {
    return false;
  }
}

function canonical(file) {
  try {
    return fs.realpathSync.native(file);
  } catch {
    return path.resolve(file);
  }
}

function expand(dir) {
  const out = [];
  walk(dir, out);
  return out;
}

/**
 * Turn explicit CLI paths into config targets.
 * Accepts files and directories; directories are searched (depth 4).
 */
export function targetsFromPaths(paths, cwd = process.cwd()) {
  const targets = [];
  const missing = [];
  for (const input of paths) {
    const resolved = path.resolve(cwd, input);
    let stat;
    try {
      stat = fs.statSync(resolved);
    } catch {
      missing.push(input);
      continue;
    }
    const files = stat.isDirectory() ? expand(resolved) : [resolved];
    for (const file of files) {
      targets.push({ file: canonical(file), client: clientForFile(file), scope: 'explicit' });
    }
  }
  return {
    targets: dedupe(targets).sort((a, b) => a.file.localeCompare(b.file)),
    missing,
  };
}

/** Auto-discover user-level and project-level MCP configurations. */
export function discoverTargets({
  cwd = process.cwd(),
  home = os.homedir(),
  env = process.env,
  platform = process.platform,
} = {}) {
  const appData = platform === 'win32'
    ? env.APPDATA || path.join(home, 'AppData', 'Roaming')
    : platform === 'darwin'
      ? path.join(home, 'Library', 'Application Support')
      : env.XDG_CONFIG_HOME || path.join(home, '.config');

  const candidates = [
    { file: path.join(appData, 'Claude', 'claude_desktop_config.json'), client: 'claude-desktop', scope: 'user' },
    { file: path.join(home, '.claude.json'), client: 'claude-code', scope: 'user' },
    { file: path.join(home, '.claude', 'settings.json'), client: 'claude-code', scope: 'user' },
    { file: path.join(home, '.cursor', 'mcp.json'), client: 'cursor', scope: 'user' },
    { file: path.join(appData, 'Code', 'User', 'mcp.json'), client: 'vscode', scope: 'user' },
    { file: path.join(home, '.codeium', 'windsurf', 'mcp_config.json'), client: 'windsurf', scope: 'user' },
    {
      file: path.join(appData, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'),
      client: 'cline',
      scope: 'user',
    },
    { file: path.join(home, '.config', 'opencode', 'opencode.json'), client: 'opencode', scope: 'user' },
    { file: path.join(home, '.config', 'opencode', 'opencode.jsonc'), client: 'opencode', scope: 'user' },
    { file: path.join(appData, 'opencode', 'opencode.json'), client: 'opencode', scope: 'user' },
    ...PROJECT_CANDIDATES.map((c) => ({
      file: path.join(cwd, c.rel),
      client: c.client,
      scope: 'project',
    })),
  ];

  const searched = [];
  const found = [];
  for (const candidate of candidates) {
    searched.push(candidate.file);
    if (!existingFile(candidate.file)) continue;
    found.push({ file: canonical(candidate.file), client: candidate.client, scope: candidate.scope });
  }

  return {
    targets: dedupe(found).sort((a, b) => a.file.localeCompare(b.file)),
    searched: uniqueBy(searched, (file) => canonical(file)),
  };
}

function dedupe(targets) {
  return uniqueBy(targets, (target) => canonical(target.file).toLowerCase());
}
