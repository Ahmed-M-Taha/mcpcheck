import { RULES } from './rules.js';

/** Penalty per distinct rule, with diminishing escalation for repeats. */
export function computeScore(findings) {
  const counts = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  const perRule = new Map();

  for (const finding of findings) {
    counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    if (finding.severity === 'info') continue;
    perRule.set(finding.rule, (perRule.get(finding.rule) || 0) + 1);
  }

  let penalty = 0;
  for (const [rule, occurrences] of perRule) {
    const weight = RULES[rule]?.weight ?? 5;
    penalty += Math.min(weight * 2, weight * (1 + 0.25 * (occurrences - 1)));
  }

  const score = Math.max(0, Math.min(100, Math.round(100 * Math.exp(-penalty / 75))));
  return {
    score,
    grade: score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F',
    counts,
    total: findings.length,
  };
}
