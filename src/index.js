import { discoverTargets, targetsFromPaths } from './discover.js';
import { loadTargets, parseConfigText } from './load.js';
import { analyze, RULES, SEVERITY_RANK } from './rules.js';
import { buildSummary } from './report.js';
import { VERSION } from './version.js';

export { discoverTargets, targetsFromPaths, parseConfigText, loadTargets, analyze, RULES, SEVERITY_RANK, VERSION };

/**
 * Programmatic entry point.
 * @param {{paths?: string[], cwd?: string, ignore?: string[], platform?: string}} options
 */
export function audit({
  paths = [],
  cwd = process.cwd(),
  ignore = [],
  platform = process.platform,
} = {}) {
  const discovered = paths.length > 0
    ? targetsFromPaths(paths, cwd)
    : { targets: discoverTargets({ cwd, platform }).targets, missing: [] };

  const configs = loadTargets(discovered.targets);
  const { findings, stats } = analyze(configs, { platform, cwd });
  const ignored = new Set(ignore.map((id) => String(id).toUpperCase()));
  const kept = findings.filter((finding) => !ignored.has(finding.rule));

  return {
    findings: kept,
    configs,
    stats,
    missing: discovered.missing,
    summary: buildSummary(kept, stats),
  };
}
