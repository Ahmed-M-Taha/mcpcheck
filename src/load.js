import fs from 'node:fs';
import path from 'node:path';
import { asStringMap, isPlainObject, stripJsonc } from './util.js';

const MAX_BYTES = 20 * 1024 * 1024;

/**
 * Read and normalize one configuration file.
 * Returns an array because `~/.claude.json` can hold one server set per project.
 */
export function loadTarget({ file, client = 'generic', scope = 'user' }) {
  let stat;
  try {
    stat = fs.statSync(file);
  } catch (error) {
    return [errorConfig(file, client, scope, `Cannot read file: ${error.message}`)];
  }
  if (!stat.isFile()) {
    return [errorConfig(file, client, scope, 'Not a regular file')];
  }
  if (stat.size > MAX_BYTES) {
    return [errorConfig(file, client, scope, `File is too large (${stat.size} bytes)`)];
  }
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (error) {
    return [errorConfig(file, client, scope, `Cannot read file: ${error.message}`)];
  }
  return parseConfigText({ file, client, scope, text, mode: stat.mode });
}

export function loadTargets(targets) {
  return targets.flatMap((target) => loadTarget(target));
}

function errorConfig(file, client, scope, message) {
  return {
    file,
    client,
    scope,
    servers: [],
    permissions: null,
    raw: null,
    text: '',
    mode: null,
    isPrimary: true,
    parseError: message,
  };
}

/** Parse config text. Exported so rules can be tested without touching disk. */
export function parseConfigText({
  file,
  client = 'generic',
  scope = 'user',
  text,
  mode = null,
}) {
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (firstError) {
    try {
      raw = JSON.parse(stripJsonc(text));
    } catch {
      return [errorConfig(file, client, scope, `Invalid JSON: ${firstError.message}`)];
    }
  }
  if (!isPlainObject(raw)) {
    return [errorConfig(file, client, scope, 'Config root is not a JSON object')];
  }

  const base = {
    file,
    client,
    scope,
    raw,
    text,
    mode,
    permissions: isPlainObject(raw.permissions) ? raw.permissions : null,
    parseError: null,
  };

  // Claude Code keeps per-project server sets inside ~/.claude.json.
  if (isPlainObject(raw.projects) && (isPlainObject(raw.mcpServers) || hasProjectServers(raw.projects))) {
    const configs = [];
    const topLevel = isPlainObject(raw.mcpServers) ? raw.mcpServers : {};
    configs.push({
      ...base,
      scope,
      isPrimary: true,
      servers: normalizeAll(topLevel, 'standard', { ...base, scope }),
    });
    for (const [project, value] of Object.entries(raw.projects)) {
      if (!isPlainObject(value) || !isPlainObject(value.mcpServers)) continue;
      const projectScope = `project:${project}`;
      const projectBase = { ...base, scope: projectScope, permissions: null, isPrimary: false };
      const servers = normalizeAll(value.mcpServers, 'standard', projectBase);
      if (servers.length === 0) continue;
      configs.push({ ...projectBase, servers });
    }
    return configs;
  }

  const shape = detectShape(raw);
  const config = {
    ...base,
    isPrimary: true,
    servers: shape ? normalizeAll(shape.entries, shape.kind, base) : [],
  };
  return [config];
}

function hasProjectServers(projects) {
  return Object.values(projects).some(
    (value) => isPlainObject(value) && isPlainObject(value.mcpServers) && Object.keys(value.mcpServers).length > 0,
  );
}

function detectShape(raw) {
  if (isPlainObject(raw.mcpServers)) return { kind: 'standard', entries: raw.mcpServers };
  if (isPlainObject(raw.servers)) return { kind: 'vscode', entries: raw.servers };
  if (isPlainObject(raw.mcp)) return { kind: 'opencode', entries: raw.mcp };
  if (isPlainObject(raw.context_servers)) return { kind: 'zed', entries: raw.context_servers };
  return null;
}

function normalizeAll(entries, kind, config) {
  const servers = [];
  for (const [name, entry] of Object.entries(entries)) {
    if (!isPlainObject(entry)) continue;
    if (entry.enabled === false || entry.disabled === true) continue;
    const server = normalizeServer(name, entry, kind);
    if (!server) continue;
    servers.push({
      ...server,
      client: config.client,
      file: config.file,
      scope: config.scope,
      config,
    });
  }
  return servers;
}

export function normalizeServer(name, entry, kind) {
  let command = null;
  let args = [];
  let env = {};
  let headers = {};
  let url = null;
  let transport = 'stdio';

  if (kind === 'opencode') {
    if (Array.isArray(entry.command)) {
      command = entry.command.length > 0 ? String(entry.command[0]) : null;
      args = entry.command.slice(1).map((value) => String(value));
    } else if (typeof entry.command === 'string') {
      command = entry.command;
    }
    env = asStringMap(entry.environment ?? entry.env);
    headers = asStringMap(entry.headers);
    if (typeof entry.url === 'string') {
      url = entry.url;
      transport = 'http';
    }
  } else if (kind === 'zed') {
    if (isPlainObject(entry.command)) {
      command = typeof entry.command.path === 'string' ? entry.command.path : null;
      args = Array.isArray(entry.command.args) ? entry.command.args.map(String) : [];
      env = asStringMap(entry.command.env);
    }
    if (typeof entry.url === 'string') {
      url = entry.url;
      transport = 'http';
    }
  } else {
    if (typeof entry.command === 'string') command = entry.command;
    if (Array.isArray(entry.args)) args = entry.args.map(String);
    env = asStringMap(entry.env ?? entry.environment);
    headers = asStringMap(entry.headers);
    if (typeof entry.url === 'string') url = entry.url;
    const type = String(entry.type ?? entry.transport ?? '').toLowerCase();
    if (type === 'http' || type === 'streamable-http' || type === 'streamablehttp') transport = 'http';
    else if (type === 'sse') transport = 'sse';
    else if (url) transport = 'http';
  }

  if (!command && !url) return null;
  if (url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        if (transport === 'stdio') transport = 'http';
      }
    } catch {
      // Keep the raw URL; the URL rule reports malformed values.
    }
  }

  return {
    name,
    command,
    args,
    env,
    headers,
    url,
    transport,
    raw: entry,
  };
}

export function loadConfigFile(file, options = {}) {
  return loadTarget({ file: path.resolve(file), ...options });
}
