#!/usr/bin/env node
// Multi-seed feature-sufficiency benchmark. Writes docs/results.json and prints a table.
// Usage: node docs/bench.mjs [--seeds 5] [--duration 1800] [--out docs/results.json]
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { evaluate, contaminationOnCleanTraffic, ATTACKS, FEATURE_SETS } from './engine.mjs';

const arg = (name, dflt) => { const i = process.argv.indexOf(`--${name}`); return i > 0 ? process.argv[i + 1] : dflt; };
const seeds = Number(arg('seeds', 5));
const duration = Number(arg('duration', 1800));
const out = arg('out', join(dirname(fileURLToPath(import.meta.url)), 'results.json'));

const runs = [];
for (let s = 1; s <= seeds; s++) runs.push(evaluate({ seed: s, duration }));
const contamination = [];
for (let s = 1; s <= seeds; s++) contamination.push(contaminationOnCleanTraffic({ seed: s, duration }));

const stat = (xs) => ({ mean: xs.reduce((a, b) => a + b, 0) / xs.length, min: Math.min(...xs), max: Math.max(...xs) });
const summary = {};
for (const name of Object.keys(FEATURE_SETS)) {
  const rs = runs.map((r) => r.results[name]);
  summary[name] = { about: rs[0].about, level: rs[0].level, detector: rs[0].detector,
    falseAlarmsPerHour: stat(rs.map((r) => r.falseAlarmsPerHour)), perKind: {} };
  for (const k of ATTACKS) {
    const firedBy = {};
    for (const r of rs) for (const [f, n] of Object.entries(r.perKind[k].firedBy || {})) firedBy[f] = (firedBy[f] || 0) + n;
    summary[name].perKind[k] = { auc: stat(rs.map((r) => r.perKind[k].auc)), recall: stat(rs.map((r) => r.perKind[k].recall)),
      ...(Object.keys(firedBy).length ? { firedBy } : {}) };
  }
  const fa = {};
  for (const r of rs) for (const [f, n] of Object.entries(r.perKind._falseAlarms?.firedBy || {})) fa[f] = (fa[f] || 0) + n;
  if (Object.keys(fa).length) summary[name].falseAlarmsFiredBy = fa;
}
const result = {
  generated_by: 'node docs/bench.mjs', seeds, duration_s: duration, false_alarm_budget: 0.01,
  note: 'Synthetic traffic from docs/engine.mjs. A feature-sufficiency check, not a detection benchmark.',
  summary,
  contamination_on_clean_traffic: { per_seed: contamination, flaggedPerHour: stat(contamination.map((c) => c.flaggedPerHour)) },
};
writeFileSync(out, JSON.stringify(result, null, 2) + '\n');

const pct = (x) => `${Math.round(100 * x.mean)}%`;
console.log(`seeds=${seeds} duration=${duration}s, threshold = 99th pct of clean-training scores\n`);
console.log(`| detector | ${ATTACKS.map((k) => `${k} recall (AUC)`).join(' | ')} | false alarms / h |`);
console.log(`|---|${ATTACKS.map(() => '---').join('|')}|---|`);
for (const [name, v] of Object.entries(summary)) {
  console.log(`| ${name} | ${ATTACKS.map((k) => `${pct(v.perKind[k].recall)} (${v.perKind[k].auc.mean.toFixed(2)})`).join(' | ')} | ${Math.round(v.falseAlarmsPerHour.mean)} |`);
}
const c = result.contamination_on_clean_traffic.flaggedPerHour;
console.log(`\nRepo recipe (contamination=0.1) on traffic with zero attacks: ${Math.round(c.mean)} packets flagged per hour (range ${Math.round(c.min)}-${Math.round(c.max)}).`);
console.log(`Wrote ${out}`);
