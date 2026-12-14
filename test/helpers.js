import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseConfigText } from '../src/load.js';
import { analyze } from '../src/rules.js';

export const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

// Built by concatenation so the repository never contains a token-shaped literal.
export const FAKE_GITHUB_TOKEN = ['ghp', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('_');
export const FAKE_OPENAI_KEY = ['sk', 'proj', 'Zx9'.repeat(10)].join('-');
export const FAKE_AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';

export function mcpJson(servers) {
  return JSON.stringify({ mcpServers: servers }, null, 2);
}

export function auditConfig(servers, options = {}) {
  const text = options.text ?? mcpJson(servers);
  const configs = parseConfigText({
    file: options.file ?? '/project/mcp.json',
    client: options.client ?? 'generic',
    text,
    mode: options.mode ?? null,
  });
  const result = analyze(configs, { platform: options.platform ?? 'linux', cwd: options.cwd });
  return { ...result, configs };
}

export function auditTexts(texts, options = {}) {
  const configs = texts.flatMap((entry, index) => parseConfigText({
    file: entry.file ?? `/project/${index}/mcp.json`,
    client: entry.client ?? 'generic',
    text: entry.text,
  }));
  return { ...analyze(configs, { platform: options.platform ?? 'linux' }), configs };
}

export function rulesOf(result) {
  return result.findings.map((finding) => finding.rule);
}

export function findingsFor(result, rule) {
  return result.findings.filter((finding) => finding.rule === rule);
}

export function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mcpcheck-test-'));
}

export function writeFile(dir, name, content) {
  const file = path.join(dir, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, 'utf8');
  return file;
}
