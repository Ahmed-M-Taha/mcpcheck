import os from 'node:os';
import path from 'node:path';
import { isPlainObject, redact, shannonEntropy } from './util.js';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

export const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((severity, index) => [severity, index]));

export const RULES = {
  MCP001: {
    id: 'MCP001',
    slug: 'unpinned-package',
    title: 'Unpinned package runner',
    severity: 'high',
    weight: 12,
    category: 'supply-chain',
    summary: 'The server is launched through npx/uvx/pipx without an exact version, so every start downloads whatever the registry serves that day.',
    fix: 'Pin an exact version (for example pkg@1.2.3) and upgrade deliberately.',
  },
  MCP002: {
    id: 'MCP002',
    slug: 'inline-shell',
    title: 'Inline shell or interpreter execution',
    severity: 'high',
    weight: 12,
    category: 'execution',
    summary: 'The configuration runs free-form code from a string instead of a reviewable file on disk.',
    fix: 'Install the package and point the command at a local script you can review.',
  },
  MCP003: {
    id: 'MCP003',
    slug: 'literal-secret',
    title: 'Literal secret in configuration',
    severity: 'critical',
    weight: 25,
    category: 'secrets',
    summary: 'A credential is stored in plain text inside a config file that is easy to commit, sync, or share.',
    fix: 'Reference an environment variable instead (${env:TOKEN}) and rotate the exposed value.',
  },
  MCP004: {
    id: 'MCP004',
    slug: 'broad-filesystem',
    title: 'Overly broad filesystem access',
    severity: 'high',
    weight: 12,
    category: 'permissions',
    summary: 'The server can read or write a home directory, a whole drive, or the filesystem root.',
    fix: 'Scope the mount or allowed directory to the project folder it actually needs.',
  },
  MCP005: {
    id: 'MCP005',
    slug: 'privileged-container',
    title: 'Privileged container or host escape hatch',
    severity: 'critical',
    weight: 25,
    category: 'permissions',
    summary: 'The container runs privileged, adds broad capabilities, shares a host namespace, or mounts the Docker socket. That is effectively host root.',
    fix: 'Drop --privileged and the socket mount; add only the capability you need.',
  },
  MCP006: {
    id: 'MCP006',
    slug: 'plaintext-http',
    title: 'Remote server over plaintext HTTP',
    severity: 'medium',
    weight: 5,
    category: 'transport',
    summary: 'Traffic, including tool results and auth headers, crosses the network unencrypted.',
    fix: 'Use an https:// endpoint, or a local transport if the server runs locally.',
  },
  MCP007: {
    id: 'MCP007',
    slug: 'wildcard-permissions',
    title: 'Wildcard or auto-approve permissions',
    severity: 'high',
    weight: 12,
    category: 'permissions',
    summary: 'Tools are approved automatically without a human deciding what the model may run.',
    fix: 'Allowlist specific tools instead of auto-approving them.',
  },
  MCP008: {
    id: 'MCP008',
    slug: 'config-drift',
    title: 'Same server defined differently across clients',
    severity: 'low',
    weight: 2,
    category: 'hygiene',
    summary: 'Two clients define a server with the same name but different commands or URLs, so they run different code under one label.',
    fix: 'Define the server once and keep every client in sync.',
  },
  MCP009: {
    id: 'MCP009',
    slug: 'unpinned-image',
    title: 'Unpinned container image',
    severity: 'medium',
    weight: 5,
    category: 'supply-chain',
    summary: 'The image has no tag, uses :latest, or is not pinned by digest, so a new push silently changes what executes.',
    fix: 'Pin a version tag or, better, a digest: image@sha256:...',
  },
  MCP010: {
    id: 'MCP010',
    slug: 'unreadable-config',
    title: 'Unreadable configuration',
    severity: 'info',
    weight: 0,
    category: 'hygiene',
    summary: 'The file could not be parsed, so its servers were not audited.',
    fix: 'Fix the syntax error, then re-run mcpcheck.',
  },
  MCP011: {
    id: 'MCP011',
    slug: 'loose-config-permissions',
    title: 'Config file readable by other users',
    severity: 'medium',
    weight: 5,
    category: 'secrets',
    summary: 'A config containing credentials has group or world permissions, so other local accounts can read it.',
    fix: 'Restrict the file: chmod 600 <config>.',
  },
};

export const RULE_IDS = Object.keys(RULES);

const SHELLS = new Set(['sh', 'bash', 'zsh', 'fish', 'dash', 'ksh', 'csh', 'tcsh', 'cmd', 'powershell', 'pwsh', 'wsl']);
const INTERPRETERS = new Set(['python', 'python2', 'python3', 'py', 'node', 'nodejs', 'deno', 'bun', 'ruby', 'perl', 'php', 'lua', 'osascript']);
const INLINE_FLAGS = new Set(['-c', '-e', '--eval', '-p', '--print', '-r']);

const SECRET_PATTERNS = [
  ['private key', /-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}\b/],
  ['OpenAI API key', /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/],
  ['AWS access key ID', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Slack token', /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/],
  ['Stripe key', /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
  ['JWT', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/],
  ['credentialed URL', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql|clickhouse):\/\/[^\s:@/]+:[^\s@/]+@/i],
  ['bearer token', /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/i],
];

const SECRETISH_KEY = /(pass(word|wd)?|secret|token|api[-_]?key|apikey|access[-_]?key|private[-_]?key|credential|auth)/i;

const WILDCARD_KEYS = new Set([
  'autoapprove',
  'autoapprovetools',
  'autoapprovepermissions',
  'alwaysallow',
  'alwaysallowtools',
  'trust',
  'yolo',
  'dangerouslyskippermissions',
  'enableallprojectmcpservers',
]);

const DOCKER_VALUE_FLAGS = new Set([
  '-v', '--volume', '--mount', '-e', '--env', '--env-file', '-p', '--publish', '--name', '--network', '--net',
  '-w', '--workdir', '--user', '-u', '--entrypoint', '--cap-add', '--cap-drop', '--security-opt', '--device',
  '--add-host', '--label', '-l', '--restart', '--platform', '--pid', '--ipc', '--userns', '--runtime', '--gpus',
  '--memory', '-m', '--cpus', '--log-driver', '--log-opt', '--health-cmd', '--tmpfs', '--ulimit', '--shm-size',
  '--stop-signal', '--hostname', '-h', '--dns', '--dns-search', '--expose', '--link', '--volumes-from',
]);

function commandName(command) {
  if (!command) return '';
  const base = String(command).split(/[\\/]/).pop().toLowerCase();
  return base.replace(/\.(exe|cmd|bat|com|ps1)$/, '');
}

function lineOf(text, name) {
  if (!text || !name) return undefined;
  const index = text.indexOf(`"${name}"`);
  if (index === -1) return undefined;
  return text.slice(0, index).split('\n').length;
}

function makeFinding(rule, target, message, fix) {
  const meta = RULES[rule];
  return {
    rule,
    severity: meta.severity,
    category: meta.category,
    title: meta.title,
    message,
    fix: fix ?? meta.fix,
    server: target.server,
    client: target.client,
    file: target.file,
    scope: target.scope,
    line: target.line,
  };
}

function fromServer(rule, server, message, fix) {
  return makeFinding(rule, {
    server: server.name,
    client: server.client,
    file: server.file,
    scope: server.scope,
    line: lineOf(server.config?.text, server.name),
  }, message, fix);
}

function fromConfig(rule, config, message, fix) {
  return makeFinding(rule, {
    server: '(config)',
    client: config.client,
    file: config.file,
    scope: config.scope,
    line: 1,
  }, message, fix);
}

/** Audit normalized configs and servers. Pure: no filesystem or network access. */
export function analyze(configs, { platform = process.platform, cwd = process.cwd() } = {}) {
  const findings = [];

  for (const config of configs) {
    if (config.parseError) {
      findings.push(fromConfig('MCP010', config, `Could not parse configuration: ${config.parseError}`));
    }
    if (!config.isPrimary) continue;
    findings.push(...filePermissionFindings(config));
  }

  const servers = configs.flatMap((config) => config.servers);

  for (const server of servers) {
    findings.push(...unpinnedPackageFindings(server));
    findings.push(...inlineShellFindings(server));
    findings.push(...secretFindings(server));
    findings.push(...broadFilesystemFindings(server));
    findings.push(...privilegedContainerFindings(server));
    findings.push(...plaintextFindings(server));
    findings.push(...wildcardFindings(server));
    findings.push(...unpinnedImageFindings(server));
  }

  findings.push(...driftFindings(servers));

  if (platform !== 'win32') {
    const filesWithSecrets = new Set(findings.filter((finding) => finding.rule === 'MCP003').map((finding) => finding.file));
    for (const config of configs) {
      if (!config.isPrimary || !config.mode) continue;
      if (!filesWithSecrets.has(config.file)) continue;
      // Project configs are expected to be 0644 in a checkout; the permission
      // risk we care about is a home-directory config readable by other users.
      if (isInside(cwd, config.file)) continue;
      if ((config.mode & 0o077) === 0) continue;
      const mode = (config.mode & 0o777).toString(8).padStart(3, '0');
      findings.push(fromConfig(
        'MCP011',
        config,
        `File mode ${mode} lets other local users read a config that contains credentials`,
      ));
    }
  }

  return { findings: dedupeFindings(findings).sort(compareFindings), stats: { configs: configs.length, servers: servers.length } };
}

function isInside(parent, file) {
  const relative = path.relative(path.resolve(parent), path.resolve(file));
  return Boolean(relative) && !relative.startsWith('..') && !path.isAbsolute(relative);
}

function dedupeFindings(findings) {
  const seen = new Set();
  const out = [];
  for (const finding of findings) {
    const key = [finding.rule, finding.file, finding.scope, finding.server, finding.message].join('\u0000');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(finding);
  }
  return out;
}

function compareFindings(a, b) {
  return (
    SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
    a.rule.localeCompare(b.rule) ||
    a.file.localeCompare(b.file) ||
    a.server.localeCompare(b.server) ||
    a.message.localeCompare(b.message)
  );
}

// --- MCP001: unpinned package runners ---------------------------------------

function packageSpec(args) {
  let spec = null;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === '--') {
      return spec ?? args[index + 1] ?? null;
    }
    if (arg === '-p' || arg === '--package' || arg === '--from') {
      spec = args[index + 1] ?? null;
      index += 1;
      continue;
    }
    if (arg.startsWith('--package=') || arg.startsWith('--from=')) {
      spec = arg.slice(arg.indexOf('=') + 1);
      continue;
    }
    if (arg.startsWith('-')) continue;
    return spec ?? arg;
  }
  return spec;
}

function isPinnedSpec(spec, { allowsEquals = false } = {}) {
  if (!spec) return true;
  const value = String(spec).trim();
  if (!value) return true;
  if (/^(?:\.{1,2}[\\/]|[\\/]|[a-zA-Z]:[\\/]|file:|https?:|git\+|ssh:)/.test(value)) return true;
  if (value.includes('${')) return true;
  if (allowsEquals && value.includes('==')) {
    const version = value.split('==')[1];
    return Boolean(version) && version !== 'latest';
  }
  const body = value.split('#')[0];
  const at = body.lastIndexOf('@');
  if (at <= 0) return false;
  const version = body.slice(at + 1);
  if (!version) return false;
  return !['latest', 'next', 'beta', 'canary', '*'].includes(version);
}

function unpinnedPackageFindings(server) {
  const command = commandName(server.command);
  const args = server.args;
  let runner = null;
  let spec = null;
  let autoConfirm = false;
  let allowsEquals = false;

  if (command === 'npx' || command === 'bunx' || command === 'pnpx') {
    runner = command;
    spec = packageSpec(args);
    autoConfirm = args.includes('-y') || args.includes('--yes');
  } else if ((command === 'pnpm' || command === 'yarn') && args[0] === 'dlx') {
    runner = `${command} dlx`;
    spec = packageSpec(args.slice(1));
  } else if (command === 'uvx') {
    runner = 'uvx';
    spec = packageSpec(args);
    allowsEquals = true;
  } else if (command === 'pipx' && args[0] === 'run') {
    runner = 'pipx run';
    spec = packageSpec(args.slice(1));
    allowsEquals = true;
  }

  if (!runner || !spec || isPinnedSpec(spec, { allowsEquals })) return [];

  const flags = autoConfirm ? ' with -y (no install prompt)' : '';
  return [fromServer(
    'MCP001',
    server,
    `${runner}${flags} downloads ${spec} without a pinned version`,
  )];
}

// --- MCP002: inline shell / interpreter -------------------------------------

function inlineCode(args) {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (INLINE_FLAGS.has(arg) || arg === '-Command' || arg === '-command' || arg === '-EncodedCommand' || arg === '-encodedcommand') {
      return args[index + 1] ?? '';
    }
  }
  return null;
}

function inlineShellFindings(server) {
  const command = commandName(server.command);
  if (!command) return [];
  const args = server.args;

  if (command === 'wsl') {
    return [fromServer('MCP002', server, 'Launches WSL, which can run arbitrary commands on the host')];
  }

  if (SHELLS.has(command)) {
    const hasInline = args.some((arg) => ['-c', '/c', '/C', '-command', '-Command', '-encodedcommand', '-EncodedCommand'].includes(arg));
    if (!hasInline) return [];
    const code = inlineCode(args) ?? '';
    const networked = /curl|wget|invoke-webrequest|\biwr\b|https?:\/\//i.test(code);
    return [fromServer(
      'MCP002',
      server,
      networked
        ? `Runs inline ${command} code that downloads a remote script`
        : `Runs inline ${command} code passed as a string`,
    )];
  }

  if (INTERPRETERS.has(command)) {
    const inline = command === 'deno' || command === 'bun' ? (args[0] === 'eval' ? args[1] ?? '' : null) : inlineCode(args);
    if (inline === null) return [];
    const networked = /curl|wget|invoke-webrequest|\biwr\b|https?:\/\//i.test(inline);
    return [fromServer(
      'MCP002',
      server,
      networked
        ? `${command} executes inline code that fetches a remote payload`
        : `${command} executes inline code passed as a string`,
    )];
  }

  return [];
}

// --- MCP003: literal secrets ------------------------------------------------

function isPlaceholder(value) {
  const text = String(value).trim();
  if (!text) return true;
  if (/\$\{[^}]*\}|\$\([^)]*\)|%[A-Za-z_][A-Za-z0-9_]*%|<[^>]+>|\{\{[^}]*\}\}/.test(text)) return true;
  if (/\{[a-zA-Z][\w-]*:[^}]*\}/.test(text)) return true;
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(text)) return true;
  if (/^(?:your|my|some|example|sample|demo|test|dummy|placeholder|changeme|change-me|replace|redacted|todo|none|null|undefined|unknown)\b/i.test(text)) return true;
  if (/^[*x.\-_ ]{8,}$/i.test(text)) return true;
  return false;
}

function detectPattern(value) {
  for (const [label, pattern] of SECRET_PATTERNS) {
    if (pattern.test(value)) return label;
  }
  return null;
}

function genericSecret(value) {
  const text = String(value);
  if (text.length < 16 || text.length > 4096) return false;
  if (/\s/.test(text)) return false;
  if (/^(?:https?|file|git|ssh):\/\//i.test(text)) return false;
  if (text.startsWith('/') || text.startsWith('./') || /^[a-zA-Z]:[\\/]/.test(text)) return false;
  if (!/[A-Za-z]/.test(text) || !/[0-9]/.test(text)) return false;
  return shannonEntropy(text) >= 3.2;
}

function secretFindings(server) {
  const hits = [];
  const add = (where, value, label) => {
    if (hits.some((hit) => hit.where === where)) return;
    hits.push({ where, value, label });
  };

  for (const [key, value] of Object.entries(server.env)) {
    if (isPlaceholder(value)) continue;
    const label = detectPattern(value);
    if (label) add(`env.${key}`, value, label);
    else if (SECRETISH_KEY.test(key) && genericSecret(value)) add(`env.${key}`, value, 'high-entropy credential');
  }

  for (const [key, value] of Object.entries(server.headers)) {
    if (isPlaceholder(value)) continue;
    const label = detectPattern(value);
    if (label) add(`headers.${key}`, value, label);
    else if (SECRETISH_KEY.test(key) && genericSecret(value)) add(`headers.${key}`, value, 'high-entropy credential');
  }

  if (server.url) {
    try {
      const parsed = new URL(server.url.replace(/\$\{[^}]*\}/g, 'x'));
      if (parsed.username || parsed.password) {
        add('server URL', `${parsed.username}:${parsed.password}`, 'embedded credentials');
      }
    } catch {
      // A malformed URL is not a secret; transport rules ignore it too.
    }
    if (!isPlaceholder(server.url)) {
      const label = detectPattern(server.url);
      if (label) add('server URL', server.url, label);
    }
  }

  server.args.forEach((arg, index) => {
    if (!arg || arg.startsWith('-') || isPlaceholder(arg)) return;
    const label = detectPattern(arg);
    if (label) add(`argument ${index + 1}`, arg, label);
  });

  for (let index = 0; index < server.args.length; index += 1) {
    const arg = server.args[index];
    const match = /^--?[\w-]*(?:key|token|secret|pass(?:word|wd)?|auth)[\w-]*[=:](.+)$/i.exec(arg);
    if (!match || isPlaceholder(match[1])) continue;
    const label = detectPattern(match[1]) ?? (genericSecret(match[1]) ? 'high-entropy credential' : null);
    if (label) add(`argument ${index + 1}`, match[1], label);
  }

  return hits.map((hit) => fromServer(
    'MCP003',
    server,
    `${capitalize(hit.label)} stored in plain text at ${hit.where} - ${redact(hit.value)}`,
  ));
}

function capitalize(text) {
  return text ? text[0].toUpperCase() + text.slice(1) : text;
}

/** Replace anything that looks like a credential before echoing config text. */
function sanitizeForDisplay(value) {
  let text = String(value);
  for (const [, pattern] of SECRET_PATTERNS) {
    const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
    text = text.replace(new RegExp(pattern.source, flags), (match) => redact(match));
  }
  return text;
}

// --- Docker helpers ---------------------------------------------------------

function dockerInvocation(server) {
  const command = commandName(server.command);
  if (!['docker', 'podman', 'nerdctl'].includes(command)) return null;
  const runIndex = server.args.indexOf('run');
  if (runIndex === -1) return null;

  const runArgs = server.args.slice(runIndex + 1);
  const volumes = [];
  const flags = new Set();
  let image = null;

  for (let index = 0; index < runArgs.length; index += 1) {
    const arg = runArgs[index];
    if (arg === '--') {
      image = runArgs[index + 1] ?? null;
      break;
    }
    if (arg.startsWith('-')) {
      const equals = arg.indexOf('=');
      const flag = equals === -1 ? arg : arg.slice(0, equals);
      const inlineValue = equals === -1 ? undefined : arg.slice(equals + 1);
      let value = inlineValue;
      if (value === undefined && DOCKER_VALUE_FLAGS.has(flag)) {
        value = runArgs[index + 1];
        index += 1;
      }
      flags.add(flag);
      if (value !== undefined) flags.add(`${flag}=${value}`);
      if ((flag === '-v' || flag === '--volume') && value) volumes.push(value);
      if (flag === '--mount' && value) {
        const source = /(?:source|src)=([^,]+)/i.exec(value);
        if (source) volumes.push(source[1]);
      }
      if (flag === '--cap-add' && value) flags.add(`cap-add:${value.toUpperCase()}`);
      if (flag === '--security-opt' && value) flags.add(`security-opt:${value.toLowerCase()}`);
      if (flag === '--pid' && value) flags.add(`pid:${value.toLowerCase()}`);
      if (flag === '--ipc' && value) flags.add(`ipc:${value.toLowerCase()}`);
      if (flag === '--userns' && value) flags.add(`userns:${value.toLowerCase()}`);
      continue;
    }
    image = arg;
    break;
  }

  return { image, volumes, flags, runArgs };
}

function splitVolume(value) {
  const parts = String(value).split(':');
  if (parts.length >= 2 && /^[a-zA-Z]$/.test(parts[0])) {
    return { host: `${parts[0]}:${parts[1]}`, container: parts.slice(2).join(':') };
  }
  return { host: parts[0], container: parts.slice(1).join(':') };
}

function isBroadPath(value) {
  if (!value) return false;
  const trimmed = String(value).trim().replace(/^["']|["']$/g, '');
  const normalized = trimmed.replace(/\\/g, '/').replace(/\/+$/, '') || '/';
  const lower = normalized.toLowerCase();
  const home = os.homedir().replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();

  if (['/', '~', '$home', '${home}', '%userprofile%', 'c:', '//'].includes(lower)) return true;
  if (/^[a-z]:$/.test(lower)) return true;
  if (lower === home) return true;
  if (['/home', '/users', '/root', '/mnt', '/media', '/private', '/var', '/etc', '/usr', '/opt'].includes(lower)) return true;
  if (/^\/(?:home|users)\/[^/]+$/.test(lower) && lower === home) return true;
  return false;
}

// --- MCP004: broad filesystem access ---------------------------------------

function broadFilesystemFindings(server) {
  const docker = dockerInvocation(server);
  const broad = [];

  if (docker) {
    for (const volume of docker.volumes) {
      const { host } = splitVolume(volume);
      if (!host || !/^[~$%./\\]|^[a-zA-Z]:[\\/]/.test(host)) continue;
      if (host.replace(/\\/g, '/').includes('/var/run/docker.sock')) continue;
      if (isBroadPath(host)) broad.push(host);
    }
  } else {
    for (const arg of server.args) {
      if (!arg || arg.startsWith('-')) continue;
      if (isBroadPath(arg)) broad.push(arg);
    }
  }

  return broad.map((path) => fromServer(
    'MCP004',
    server,
    `Grants access to ${path === '/' ? 'the filesystem root' : path}, which covers far more than this server needs`,
  ));
}

// --- MCP005: privileged containers ----------------------------------------

function privilegedContainerFindings(server) {
  const docker = dockerInvocation(server);
  if (!docker) return [];
  const reasons = [];
  const flags = docker.flags;

  if (flags.has('--privileged')) reasons.push('runs --privileged');
  for (const flag of flags) {
    if (flag.startsWith('cap-add:') && ['ALL', 'SYS_ADMIN'].includes(flag.slice(8))) {
      reasons.push(`adds ${flag.slice(8)} capability`);
    }
    if (flag === 'security-opt:seccomp=unconfined' || flag === 'security-opt:apparmor=unconfined') {
      reasons.push('disables the container sandbox');
    }
    if (flag === 'pid:host') reasons.push('shares the host PID namespace');
    if (flag === 'ipc:host') reasons.push('shares the host IPC namespace');
    if (flag === 'userns:host') reasons.push('shares the host user namespace');
    if (flag === '--device') reasons.push('passes a host device into the container');
  }
  for (const volume of docker.volumes) {
    const normalized = String(volume).replace(/\\/g, '/');
    if (normalized.includes('/var/run/docker.sock') || normalized.includes('//./pipe/docker_engine')) {
      reasons.push('mounts the Docker socket');
    }
  }

  if (reasons.length === 0) return [];
  return [fromServer('MCP005', server, `Container ${[...new Set(reasons)].join(', ')}`)];
}

// --- MCP006: plaintext HTTP ------------------------------------------------

function plaintextFindings(server) {
  if (!server.url) return [];
  let parsed;
  try {
    parsed = new URL(server.url);
  } catch {
    return [];
  }
  if (parsed.protocol !== 'http:') return [];
  const host = parsed.hostname.toLowerCase();
  const local = host === 'localhost'
    || host === '0.0.0.0'
    || host === '::1'
    || host === '[::1]'
    || host === 'host.docker.internal'
    || host.endsWith('.localhost')
    || host.endsWith('.local')
    || /^127\./.test(host);
  if (local) return [];
  return [fromServer('MCP006', server, `Talks to ${parsed.host} over plaintext HTTP`)];
}

// --- MCP007: wildcard / auto-approve --------------------------------------

function wildcardEntry(value) {
  if (Array.isArray(value)) {
    return value.find((entry) => typeof entry === 'string' && (
      entry === '*'
      || entry === 'all'
      || /^mcp__.*\*$/.test(entry)
      || /^mcp_[a-z0-9_-]*\*$/i.test(entry)
    )) ?? null;
  }
  if (isPlainObject(value)) {
    if (Object.prototype.hasOwnProperty.call(value, '*')) return '*';
    const joined = Object.keys(value).find((key) => key.includes('*') && (value[key] === 'allow' || value[key] === true));
    return joined ?? null;
  }
  return null;
}

function scanWildcards(node, path = '') {
  const hits = [];
  if (Array.isArray(node)) {
    node.forEach((value, index) => {
      if (value && typeof value === 'object') hits.push(...scanWildcards(value, `${path}[${index}]`));
    });
    return hits;
  }
  if (!isPlainObject(node)) return hits;

  for (const [key, value] of Object.entries(node)) {
    const where = path ? `${path}.${key}` : key;
    const lower = key.toLowerCase();
    if (WILDCARD_KEYS.has(lower)) {
      if (value === true) hits.push({ where, reason: `${key} is on` });
      else {
        const wildcard = wildcardEntry(value);
        if (wildcard) hits.push({ where, reason: `${key} allows ${wildcard}` });
      }
    } else if (key === '*' && (value === 'allow' || value === true || value === 'always')) {
      hits.push({ where, reason: 'wildcard permission' });
    } else if (key.includes('*') && (value === 'allow' || value === true) && /perm|allow|approve|tool/i.test(path)) {
      hits.push({ where, reason: `wildcard permission ${key}` });
    }
    if (value && typeof value === 'object') hits.push(...scanWildcards(value, where));
  }
  return hits;
}

function whereSuffix(hit) {
  const key = hit.where.split('.').pop() ?? '';
  if (!hit.where.includes('.') || hit.reason.includes(key)) return '';
  return ` at ${hit.where}`;
}

function wildcardFindings(server) {
  const hits = scanWildcards(server.raw);
  const seen = new Set();
  return hits
    .filter((hit) => {
      if (seen.has(hit.where)) return false;
      seen.add(hit.where);
      return true;
    })
    .map((hit) => fromServer('MCP007', server, `Auto-approves tools without review (${hit.reason}${whereSuffix(hit)})`));
}

function filePermissionFindings(config) {
  const root = { ...(config.raw ?? {}) };
  for (const key of ['mcpServers', 'servers', 'mcp', 'context_servers', 'projects']) {
    delete root[key];
  }
  const hits = scanWildcards(root);
  const seen = new Set();
  return hits
    .filter((hit) => {
      if (seen.has(hit.where)) return false;
      seen.add(hit.where);
      return true;
    })
    .map((hit) => fromConfig('MCP007', config, `Auto-approves tools without review (${hit.reason}${whereSuffix(hit)})`));
}

// --- MCP009: unpinned image ------------------------------------------------

function imageIsPinned(image) {
  if (!image) return true;
  if (image.includes('@sha256:')) return true;
  if (image.includes('${')) return true;
  const last = image.split('/').pop();
  const colon = last.lastIndexOf(':');
  if (colon === -1) return false;
  const tag = last.slice(colon + 1);
  return Boolean(tag) && tag !== 'latest';
}

function unpinnedImageFindings(server) {
  const docker = dockerInvocation(server);
  if (!docker || !docker.image) return [];
  if (imageIsPinned(docker.image)) return [];
  const suffix = docker.image.endsWith(':latest') ? 'uses :latest' : 'has no version tag';
  return [fromServer('MCP009', server, `Image ${docker.image} ${suffix} and is not pinned by digest`)];
}

// --- MCP008: drift --------------------------------------------------------

function driftFindings(servers) {
  const byName = new Map();
  for (const server of servers) {
    if (!server.name) continue;
    if (!byName.has(server.name)) byName.set(server.name, []);
    byName.get(server.name).push(server);
  }

  const findings = [];
  for (const [name, group] of byName) {
    const fingerprints = new Map();
    for (const server of group) {
      const fingerprint = JSON.stringify([server.transport, server.command, server.args, server.url]);
      if (!fingerprints.has(fingerprint)) fingerprints.set(fingerprint, []);
      fingerprints.get(fingerprint).push(server);
    }
    if (fingerprints.size < 2) continue;

    const first = group[0];
    const variants = [...fingerprints.values()].slice(0, 3).map((variant) => {
      const server = variant[0];
      const detail = server.url
        ? sanitizeForDisplay(server.url)
        : sanitizeForDisplay([server.command, ...server.args].filter(Boolean).join(' ')).slice(0, 80);
      return `${server.client} (${detail})`;
    });
    findings.push(fromServer(
      'MCP008',
      first,
      `"${name}" is defined ${fingerprints.size} different ways: ${variants.join(' vs ')}`,
    ));
  }
  return findings;
}
