// Net.AI feature-sufficiency lab: a dependency-free engine that runs in Node and the browser.
//
// It answers one question about this repository's detector: can an Isolation Forest
// on the repo's per-packet features [packet_length, time_delta] see common attack
// shapes at all, and what does it take to see them?
//
// Everything here is synthetic and seeded. The traffic generator is a model written
// for this lab, not a capture of real traffic; see README "Limitations".

// ---------- seeded randomness ----------
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const expo = (r, mean) => -Math.log(1 - r()) * mean;
const randint = (r, lo, hi) => lo + Math.floor(r() * (hi - lo + 1));

// ---------- synthetic traffic ----------
export const RESOLVER = '10.0.0.53';
export const ATTACKS = ['portscan', 'beacon', 'exfil', 'dnstunnel'];
export const clientHosts = (n) => Array.from({ length: n }, (_, i) => `10.0.0.${i + 10}`);

function zipfPicker(r, n, s = 1.1) {
  const w = Array.from({ length: n }, (_, k) => 1 / Math.pow(k + 1, s));
  const tot = w.reduce((a, b) => a + b, 0);
  return () => {
    let u = r() * tot;
    for (let k = 0; k < n; k++) { u -= w[k]; if (u <= 0) return k; }
    return n - 1;
  };
}

// Normal clients: each browses (DNS lookup, small request, download burst with ACKs)
// at its own Poisson rate; 5% of sessions go to a destination never seen before (the
// long tail of real browsing). Each client also emits background chatter: single small
// request/response pairs (telemetry, push, keep-alive) to popular servers at random times.
export function generateNormal(seed, { duration = 1800, hosts = 12, servers = 40 } = {}) {
  const r = rng(seed);
  const pick = zipfPicker(r, servers);
  const out = [];
  const push = (t, src, dst, dport, len, label = null) => out.push({ t, src, dst, dport, len, label });
  for (const host of clientHosts(hosts)) {
    const meanGap = 8 + r() * 22;
    let t = expo(r, meanGap);
    while (t < duration) {
      const server = r() < 0.05 ? `new-${Math.floor(r() * 1e9)}` : `ext-${pick()}`;
      push(t, host, RESOLVER, 53, randint(r, 70, 110));
      push(t + 0.01 + r() * 0.02, RESOLVER, host, 50000, randint(r, 90, 170));
      let tt = t + 0.04 + r() * 0.03;
      push(tt, host, server, 443, randint(r, 60, 600));
      const k = randint(r, 3, 30);
      for (let j = 0; j < k; j++) {
        tt += expo(r, 0.004);
        push(tt, server, host, 50000, r() < 0.8 ? randint(r, 1414, 1514) : randint(r, 54, 66));
        if (j % 2 === 1) push(tt + 0.0005, host, server, 443, 54);
      }
      t += expo(r, meanGap);
    }
    const chatterGap = 3 + r() * 6;
    for (let tc = expo(r, chatterGap); tc < duration; tc += expo(r, chatterGap)) {
      const server = `ext-${pick()}`;
      push(tc, host, server, 443, randint(r, 54, 320));
      push(tc + 0.03 + r() * 0.1, server, host, 50000, randint(r, 54, 260));
    }
  }
  return out.sort((a, b) => a.t - b.t);
}

// Inject one episode of each requested attack. Returns { packets, episodes }.
export function injectAttacks(seed, packets, { duration = 1800, hosts = 12, kinds = ATTACKS, episodesPerKind = 3 } = {}) {
  const r = rng(seed ^ 0x9e3779b9);
  const clients = clientHosts(hosts);
  const out = packets.slice();
  const episodes = [];
  const push = (t, src, dst, dport, len, label) => { if (t < duration) out.push({ t, src, dst, dport, len, label }); };
  const used = new Set();
  const pickHost = () => { let h; do { h = clients[Math.floor(r() * clients.length)]; } while (used.has(h) && used.size < clients.length); used.add(h); return h; };
  const plan = [];
  for (const kind of kinds) for (let e = 0; e < (kind === 'beacon' ? 1 : episodesPerKind); e++) plan.push(kind);
  for (const kind of plan) {
    const host = pickHost();
    const start = duration * (0.1 + 0.6 * r());
    let t = start;
    if (kind === 'portscan') {
      const target = clients[(clients.indexOf(host) + 1 + Math.floor(r() * (clients.length - 1))) % clients.length];
      for (let i = 0; i < 250; i++) {
        t += expo(r, 0.008);
        push(t, host, target, randint(r, 1, 1024), 60, kind);
        if (r() < 0.5) push(t + 0.0003, target, host, 50000, 54, kind);
      }
    } else if (kind === 'beacon') {
      t = r() * 30;
      while (t < duration) {
        push(t, host, 'c2-1', 443, randint(r, 120, 300), kind);
        push(t + 0.08, 'c2-1', host, 50000, randint(r, 60, 160), kind);
        t += 30 + (r() - 0.5);
      }
    } else if (kind === 'exfil') {
      for (let i = 0; i < 400; i++) {
        t += expo(r, 0.01);
        push(t, host, `drop-${episodes.length}`, 443, 1514, kind);
        if (i % 4 === 3) push(t + 0.0004, `drop-${episodes.length}`, host, 50000, 54, kind);
      }
    } else if (kind === 'dnstunnel') {
      for (let i = 0; i < 200; i++) {
        t += 0.2 + r() * 0.1;
        push(t, host, RESOLVER, 53, randint(r, 180, 255), kind);
        push(t + 0.02, RESOLVER, host, 50000, randint(r, 120, 220), kind);
      }
    } else throw new Error(`unknown attack ${kind}`);
    episodes.push({ kind, host, start: kind === 'beacon' ? 0 : start });
  }
  return { packets: out.sort((a, b) => a.t - b.t), episodes };
}

// ---------- features ----------
// The repository's features (data_preprocessor.py): packet length and the time gap to
// the previous packet in the whole capture.
export function packetFeatures(packets) {
  return packets.map((p, i) => ({ x: [p.len, i === 0 ? 0 : p.t - packets[i - 1].t], label: p.label }));
}

export const WINDOW_FEATURES = ['packets', 'bytes_out', 'mean_len', 'unique_dst', 'unique_dport', 'dns_queries',
  'max_out_len', 'novel_dst_frac', 'periodicity'];
export const FEATURE_SETS = {
  packet: { level: 'packet', cols: null, detector: 'iforest', about: "repo recipe: Isolation Forest on per-packet [packet_length, time_delta]" },
  'window-volume': { level: 'window', cols: [0, 1, 2, 3, 4, 5], detector: 'iforest', about: 'Isolation Forest on per-host 10 s windows: counts, bytes, fan-out' },
  'window-full': { level: 'window', cols: [0, 1, 2, 3, 4, 5, 6, 7, 8], detector: 'iforest', about: '+ outbound size, destination novelty, periodicity' },
  'window-full-tail': { level: 'window', cols: [0, 1, 2, 3, 4, 5, 6, 7, 8], detector: 'tail', about: 'same 9 features, per-feature tail detector (explains each alarm)' },
};

// Coefficient-of-variation periodicity of burst starts: 1 for a metronome, ~0 for Poisson.
export function periodicityScore(starts, minStarts = 8) {
  if (starts.length < minStarts) return 0;
  const gaps = [];
  for (let i = 1; i < starts.length; i++) gaps.push(starts[i] - starts[i - 1]);
  const m = gaps.reduce((a, b) => a + b, 0) / gaps.length;
  if (m <= 0) return 0;
  const sd = Math.sqrt(gaps.reduce((a, g) => a + (g - m) ** 2, 0) / gaps.length);
  return 1 - Math.min(sd / m, 1);
}

// One unit per (client host, window). Only outbound packets of known clients count.
// Novelty is online: a packet is novel if its destination was not in knownDst and has
// not appeared earlier in this trace. knownDst is copied, never mutated.
export function windowFeatures(packets, { hosts = 12, window = 10, horizon = 600, burstGap = 2, knownDst = null } = {}) {
  const clients = new Set(clientHosts(hosts));
  const units = new Map();
  const pairLast = new Map();
  const pairStarts = new Map();
  const seen = new Set(knownDst || []);
  for (const p of packets) {
    if (!clients.has(p.src)) continue;
    const w = Math.floor(p.t / window);
    const key = `${p.src}|${w}`;
    let u = units.get(key);
    if (!u) { u = { host: p.src, w, n: 0, bytes: 0, dst: new Set(), dport: new Set(), dns: 0, maxLen: 0, novel: 0, pairs: new Set(), label: null }; units.set(key, u); }
    u.n++; u.bytes += p.len; u.dst.add(p.dst); u.dport.add(p.dport); u.pairs.add(p.dst);
    if (p.dport === 53) u.dns++;
    if (p.len > u.maxLen) u.maxLen = p.len;
    if (!seen.has(p.dst)) { u.novel++; seen.add(p.dst); }
    if (p.label && !u.label) u.label = p.label;
    const pk = `${p.src}|${p.dst}`;
    const last = pairLast.get(pk);
    if (last === undefined || p.t - last > burstGap) {
      if (!pairStarts.has(pk)) pairStarts.set(pk, []);
      pairStarts.get(pk).push(p.t);
    }
    pairLast.set(pk, p.t);
  }
  const rows = [];
  for (const u of units.values()) {
    const end = (u.w + 1) * window;
    let per = 0;
    for (const d of u.pairs) {
      const s = (pairStarts.get(`${u.host}|${d}`) || []).filter((t) => t <= end && t > end - horizon);
      per = Math.max(per, periodicityScore(s));
    }
    rows.push({ host: u.host, w: u.w, label: u.label,
      x: [u.n, u.bytes, u.bytes / u.n, u.dst.size, u.dport.size, u.dns, u.maxLen, u.novel / u.n, per] });
  }
  return rows.sort((a, b) => a.w - b.w || (a.host < b.host ? -1 : 1));
}

export function destinations(packets, hosts = 12) {
  const clients = new Set(clientHosts(hosts));
  return new Set(packets.filter((p) => clients.has(p.src)).map((p) => p.dst));
}

// ---------- Isolation Forest (Liu, Ting & Zhou, 2008) ----------
export function cFactor(n) {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

export function fitIsolationForest(X, { trees = 100, sample = 256, seed = 1 } = {}) {
  const r = rng(seed);
  const psi = Math.min(sample, X.length);
  const limit = Math.ceil(Math.log2(Math.max(psi, 2)));
  const d = X[0].length;
  const build = (rows, depth) => {
    if (depth >= limit || rows.length <= 1) return { size: rows.length };
    const usable = [];
    for (let f = 0; f < d; f++) {
      let lo = Infinity, hi = -Infinity;
      for (const i of rows) { const v = X[i][f]; if (v < lo) lo = v; if (v > hi) hi = v; }
      if (hi > lo) usable.push([f, lo, hi]);
    }
    if (!usable.length) return { size: rows.length };
    const [f, lo, hi] = usable[Math.floor(r() * usable.length)];
    const split = lo + r() * (hi - lo);
    const L = [], R = [];
    for (const i of rows) (X[i][f] < split ? L : R).push(i);
    return { f, split, left: build(L, depth + 1), right: build(R, depth + 1) };
  };
  const forest = [];
  for (let t = 0; t < trees; t++) {
    const idx = [];
    for (let k = 0; k < psi; k++) idx.push(Math.floor(r() * X.length));
    forest.push(build(idx, 0));
  }
  return { forest, psi };
}

export function pathLength(node, x, depth = 0) {
  while (node.f !== undefined) { node = x[node.f] < node.split ? node.left : node.right; depth++; }
  return depth + cFactor(node.size);
}

// Anomaly score in (0, 1]; higher is more anomalous (0.5 ~ average).
export function scoreIsolationForest(model, X) {
  const c = cFactor(model.psi);
  return X.map((x) => {
    let s = 0;
    for (const tree of model.forest) s += pathLength(tree, x);
    return Math.pow(2, -(s / model.forest.length) / c);
  });
}

// ---------- per-feature tail detector ----------
// Each feature gets an empirical upper-tail p-value against training,
// p = (1 + #train >= x) / (n + 1). A unit's score is -log10 of its smallest p, and the
// feature that produced it is the explanation. Unlike Isolation Forest it extrapolates
// beyond the training range and is not diluted by features that are irrelevant to an
// attack. The price: it only sees "too high" (upper tail), never odd combinations.
export function fitTailMax(X) {
  const cols = X[0].map((_, f) => X.map((x) => x[f]).sort((a, b) => a - b));
  return { cols, n: X.length };
}
function countAtLeast(sorted, v) {
  let lo = 0, hi = sorted.length;
  while (lo < hi) { const m = (lo + hi) >> 1; if (sorted[m] < v) lo = m + 1; else hi = m; }
  return sorted.length - lo;
}
export function explainTailMax(model, x) {
  let best = 1, arg = 0;
  x.forEach((v, f) => { const p = (1 + countAtLeast(model.cols[f], v)) / (model.n + 1); if (p < best) { best = p; arg = f; } });
  return { score: -Math.log10(best), feature: arg, p: best };
}
export function scoreTailMax(model, X) { return X.map((x) => explainTailMax(model, x).score); }

// ---------- metrics ----------
// ROC-AUC via the Mann-Whitney U statistic with ties counted as half.
export function rocAuc(pos, neg) {
  if (!pos.length || !neg.length) return NaN;
  const all = pos.map((s) => [s, 1]).concat(neg.map((s) => [s, 0])).sort((a, b) => a[0] - b[0]);
  let rankSumPos = 0;
  for (let i = 0; i < all.length;) {
    let j = i;
    while (j < all.length && all[j][0] === all[i][0]) j++;
    const avgRank = (i + j + 1) / 2;
    for (let k = i; k < j; k++) if (all[k][1]) rankSumPos += avgRank;
    i = j;
  }
  return (rankSumPos - (pos.length * (pos.length + 1)) / 2) / (pos.length * neg.length);
}

export function quantile(xs, q) {
  const s = xs.slice().sort((a, b) => a - b);
  const pos = (s.length - 1) * q;
  const lo = Math.floor(pos), hi = Math.ceil(pos);
  return s[lo] + (s[hi] - s[lo]) * (pos - lo);
}

const pickCols = (rows, cols) => (cols ? rows.map((r) => ({ ...r, x: cols.map((c) => r.x[c]) })) : rows);

// Train on a clean trace, evaluate on an attacked trace. Threshold = 99th percentile of
// training scores, i.e. a 1% false-alarm budget chosen without looking at attacks.
export function evaluate({ seed = 1, duration = 1800, hosts = 12, trees = 100, falseAlarmBudget = 0.01, kinds = ATTACKS } = {}) {
  const warmup = generateNormal(seed * 2 + 3, { duration, hosts });
  const train = generateNormal(seed * 2 + 1, { duration, hosts });
  const { packets: test, episodes } = injectAttacks(seed, generateNormal(seed * 2 + 2, { duration, hosts }), { duration, hosts, kinds });
  const known0 = destinations(warmup, hosts);
  const known1 = new Set([...known0, ...destinations(train, hosts)]);
  const units = {
    packet: { train: packetFeatures(train), test: packetFeatures(test) },
    window: { train: windowFeatures(train, { hosts, knownDst: known0 }), test: windowFeatures(test, { hosts, knownDst: known1 }) },
  };
  const results = {};
  for (const [name, fs] of Object.entries(FEATURE_SETS)) {
    const tr = pickCols(units[fs.level].train, fs.cols);
    const te = pickCols(units[fs.level].test, fs.cols);
    const Xtr = tr.map((u) => u.x), Xte = te.map((u) => u.x);
    let trScores, teScores, tail = null;
    if (fs.detector === 'tail') {
      tail = fitTailMax(Xtr);
      trScores = scoreTailMax(tail, Xtr); teScores = scoreTailMax(tail, Xte);
    } else {
      const model = fitIsolationForest(Xtr, { trees, seed: seed + 7 });
      trScores = scoreIsolationForest(model, Xtr); teScores = scoreIsolationForest(model, Xte);
    }
    const thr = quantile(trScores, 1 - falseAlarmBudget);
    const normal = [], byKind = {};
    te.forEach((u, i) => { if (u.label) (byKind[u.label] ||= []).push(teScores[i]); else normal.push(teScores[i]); });
    const perKind = {};
    for (const k of kinds) {
      const s = byKind[k] || [];
      perKind[k] = { units: s.length, auc: rocAuc(s, normal), recall: s.filter((v) => v > thr).length / (s.length || 1) };
    }
    if (tail) {
      // Which feature fired, for flagged units, per attack kind (and for false alarms).
      te.forEach((u, i) => {
        if (teScores[i] <= thr) return;
        const f = WINDOW_FEATURES[fs.cols[explainTailMax(tail, Xte[i]).feature]];
        const bucket = u.label ? perKind[u.label] : (perKind._falseAlarms ||= {});
        (bucket.firedBy ||= {})[f] = ((bucket.firedBy || {})[f] || 0) + 1;
      });
    }
    const fa = normal.filter((v) => v > thr).length;
    results[name] = { level: fs.level, detector: fs.detector, about: fs.about, testUnits: te.length, falseAlarmsPerHour: fa / (duration / 3600), testFalseAlarmRate: fa / normal.length, perKind };
  }
  return { seed, duration, hosts, episodes, results };
}

// What the repository's recipe does on traffic with no attack at all: fit with
// contamination=0.1 on the capture itself and flag the top 10% of scores.
export function contaminationOnCleanTraffic({ seed = 1, duration = 1800, hosts = 12, contamination = 0.1, trees = 100 } = {}) {
  const pk = packetFeatures(generateNormal(seed * 2 + 2, { duration, hosts }));
  const X = pk.map((u) => u.x);
  const s = scoreIsolationForest(fitIsolationForest(X, { trees, seed }), X);
  const thr = quantile(s, 1 - contamination);
  const flagged = s.filter((v) => v > thr).length;
  return { packets: X.length, flagged, attacks: 0, flaggedPerHour: flagged / (duration / 3600) };
}
