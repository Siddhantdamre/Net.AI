import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  rng, generateNormal, injectAttacks, packetFeatures, windowFeatures, destinations, periodicityScore,
  cFactor, fitIsolationForest, scoreIsolationForest, fitTailMax, explainTailMax, rocAuc, quantile, evaluate,
  contaminationOnCleanTraffic, WINDOW_FEATURES,
} from './engine.mjs';

test('rng is deterministic and in [0,1)', () => {
  const a = rng(42), b = rng(42);
  for (let i = 0; i < 1000; i++) { const x = a(); assert.equal(x, b()); assert.ok(x >= 0 && x < 1); }
});

test('cFactor matches the Isolation Forest paper normaliser', () => {
  assert.equal(cFactor(1), 0);
  assert.equal(cFactor(2), 1);
  // c(256) = 2 H(255) - 2*255/256, H(i) ~ ln(i) + 0.5772
  assert.ok(Math.abs(cFactor(256) - 10.2448) < 1e-3, String(cFactor(256)));
});

test('Isolation Forest scores an isolated point above a dense cluster', () => {
  const r = rng(7);
  const X = Array.from({ length: 500 }, () => [r(), r()]);
  const m = fitIsolationForest(X, { seed: 3 });
  const [inlier, outlier] = scoreIsolationForest(m, [[0.5, 0.5], [5, 5]]);
  assert.ok(outlier > 0.6 && inlier < 0.5, `inlier=${inlier} outlier=${outlier}`);
});

test('Isolation Forest cannot use a feature that is constant in training', () => {
  // Feature 1 is always 0 in training. A test point that differs ONLY there gets the
  // same score as an ordinary point: the forest never split on it.
  const r = rng(9);
  const X = Array.from({ length: 400 }, () => [r(), 0]);
  const m = fitIsolationForest(X, { seed: 1 });
  const [a, b] = scoreIsolationForest(m, [[0.5, 0], [0.5, 1000]]);
  assert.equal(a, b);
  // The tail detector does see it, and says which feature fired.
  const t = fitTailMax(X);
  const e = explainTailMax(t, [0.5, 1000]);
  assert.equal(e.feature, 1);
  assert.ok(e.p <= 1 / 401 + 1e-12);
});

test('rocAuc: perfect, inverted, and tied', () => {
  assert.equal(rocAuc([3, 4], [1, 2]), 1);
  assert.equal(rocAuc([1, 2], [3, 4]), 0);
  assert.equal(rocAuc([1, 1], [1, 1]), 0.5);
  assert.equal(quantile([1, 2, 3, 4, 5], 0.5), 3);
});

test('periodicity: metronome ~1, Poisson low, too few starts 0', () => {
  assert.ok(periodicityScore(Array.from({ length: 12 }, (_, i) => 30 * i)) > 0.99);
  assert.equal(periodicityScore([0, 30, 60]), 0);
  const r = rng(5); let t = 0; const p = [];
  for (let i = 0; i < 200; i++) { t += -Math.log(1 - r()) * 20; p.push(t); }
  assert.ok(periodicityScore(p) < 0.3, String(periodicityScore(p)));
});

test('generator is deterministic and attacks are labelled', () => {
  const a = generateNormal(11, { duration: 300 }), b = generateNormal(11, { duration: 300 });
  assert.deepEqual(a, b);
  assert.ok(a.every((p) => p.label === null));
  const { packets, episodes } = injectAttacks(1, a, { duration: 300 });
  assert.equal(episodes.length, 10); // 3 each of the burst attacks + 1 beacon host
  for (const k of ['portscan', 'beacon', 'exfil', 'dnstunnel']) assert.ok(packets.some((p) => p.label === k), k);
  for (let i = 1; i < packets.length; i++) assert.ok(packets[i].t >= packets[i - 1].t);
});

test('repo features carry no direction: exfil uploads equal normal download packets', () => {
  // Structural point behind the per-packet result: a 1514-byte outbound exfil packet and
  // a 1514-byte inbound download packet have identical [packet_length, time_delta] rows.
  const pk = packetFeatures([{ t: 0, src: '10.0.0.10', dst: 'drop-0', len: 1514 }, { t: 0.004, src: 'ext-1', dst: '10.0.0.10', len: 1514 }]);
  assert.equal(pk[1].x[0], 1514);
  assert.equal(pk.length, 2);
  assert.ok(!('src' in pk[0]));
});

test('window features: a port scan window has wide port fan-out', () => {
  const normal = generateNormal(21, { duration: 600 });
  const { packets } = injectAttacks(2, normal, { duration: 600, kinds: ['portscan'], episodesPerKind: 1 });
  const rows = windowFeatures(packets, { knownDst: destinations(normal) });
  const scan = rows.filter((r) => r.label === 'portscan');
  const port = WINDOW_FEATURES.indexOf('unique_dport');
  assert.ok(scan.length > 0);
  assert.ok(Math.max(...scan.map((r) => r.x[port])) > 50);
  assert.ok(Math.max(...rows.filter((r) => !r.label).map((r) => r.x[port])) <= 3);
});

test('repo contamination recipe flags 10% of a capture with no attacks', () => {
  const c = contaminationOnCleanTraffic({ seed: 1, duration: 300, trees: 20 });
  assert.equal(c.attacks, 0);
  assert.ok(Math.abs(c.flagged / c.packets - 0.1) < 0.01);
});

test('headline holds on a short run: per-packet misses scans, window-tail catches them', () => {
  const r = evaluate({ seed: 1, duration: 900, trees: 50 });
  assert.ok(r.results.packet.perKind.portscan.auc < 0.5);
  assert.ok(r.results['window-full-tail'].perKind.portscan.recall > 0.8);
});

test('results.json is the committed output of bench.mjs', () => {
  const res = JSON.parse(readFileSync(new URL('./results.json', import.meta.url), 'utf8'));
  assert.equal(res.generated_by, 'node docs/bench.mjs');
  const first = evaluate({ seed: 1, duration: res.duration_s });
  // The committed mean must include seed 1's exact value within the reported range.
  const r = res.summary.packet.perKind.portscan.auc;
  const v = first.results.packet.perKind.portscan.auc;
  assert.ok(v >= r.min - 1e-12 && v <= r.max + 1e-12);
});
