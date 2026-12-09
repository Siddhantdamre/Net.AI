import { evaluate, generateNormal, injectAttacks, destinations, windowFeatures, fitTailMax, scoreTailMax,
  explainTailMax, quantile, ATTACKS, FEATURE_SETS, WINDOW_FEATURES } from './engine.mjs';

const $ = (id) => document.getElementById(id);
const COLORS = { packet: '#cf222e', 'window-volume': '#9a6700', 'window-full': '#0969da', 'window-full-tail': '#1a7f37' };
const pct = (x) => `${Math.round(100 * x)}%`;
const cls = (x) => (x >= 0.8 ? 'good' : x < 0.2 ? 'bad' : '');

function table(rows) {
  const head = `<tr><th>detector</th>${ATTACKS.map((k) => `<th class="num">${k}</th>`).join('')}<th class="num">false alarms / h</th></tr>`;
  return `<table>${head}${rows.map((r) => `<tr><td title="${r.about}">${r.name}</td>${ATTACKS.map((k) => {
    const v = r.perKind[k];
    return `<td class="num"><span class="${cls(v.recall)}">${pct(v.recall)}</span> <span class="note">(${v.auc.toFixed(2)})</span></td>`;
  }).join('')}<td class="num">${Math.round(r.fa)}</td></tr>`).join('')}</table>`;
}

async function loadCommitted() {
  try {
    const res = await (await fetch('results.json')).json();
    const rows = Object.entries(res.summary).map(([name, v]) => ({ name, about: v.about, fa: v.falseAlarmsPerHour.mean,
      perKind: Object.fromEntries(ATTACKS.map((k) => [k, { recall: v.perKind[k].recall.mean, auc: v.perKind[k].auc.mean }])) }));
    const c = res.contamination_on_clean_traffic.flaggedPerHour;
    $('committed').innerHTML = table(rows) + `<p class="note">Mean over ${res.seeds} seeds; recall (AUC). The repo's own recipe,
      <code>IsolationForest(contamination=0.1)</code> fit on the capture itself, flags <b>${Math.round(c.mean).toLocaleString()}</b>
      packets per hour on traffic containing no attack at all: <code>contamination</code> sets the alarm rate, it does not detect.</p>`;
  } catch (e) {
    $('committed').textContent = 'Could not load results.json (open this page through a web server: npm run demo).';
  }
}

function chart(results) {
  const svg = $('chart');
  const names = Object.keys(results);
  const W = 960, H = 240, padL = 40, padB = 28, gw = (W - padL) / ATTACKS.length, bw = (gw - 24) / names.length;
  let s = '';
  for (let t = 0; t <= 4; t++) {
    const y = H - padB - (t / 4) * (H - padB - 10);
    s += `<line x1="${padL}" x2="${W}" y1="${y}" y2="${y}" stroke="#d0d7de"/><text x="${padL - 6}" y="${y + 4}" font-size="11" text-anchor="end" fill="#59636e">${t * 25}%</text>`;
  }
  ATTACKS.forEach((k, gi) => {
    names.forEach((n, ni) => {
      const v = results[n].perKind[k].recall, h = v * (H - padB - 10);
      const x = padL + gi * gw + 12 + ni * bw;
      s += `<rect x="${x}" y="${H - padB - h}" width="${bw - 3}" height="${Math.max(h, 1)}" fill="${COLORS[n]}"><title>${n} / ${k}: ${pct(v)}</title></rect>`;
    });
    s += `<text x="${padL + gi * gw + gw / 2}" y="${H - 8}" font-size="12" text-anchor="middle" fill="#1f2328">${k}</text>`;
  });
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('height', String(H));
  svg.innerHTML = s;
  $('legend').innerHTML = names.map((n) => `<span><i style="background:${COLORS[n]}"></i>${n}</span>`).join('');
}

function explain(seed, duration) {
  // Recompute the tail detector to list the top alarms with the feature that fired.
  const warm = destinations(generateNormal(seed * 2 + 3, { duration }));
  const train = generateNormal(seed * 2 + 1, { duration });
  const { packets } = injectAttacks(seed, generateNormal(seed * 2 + 2, { duration }), { duration });
  const tr = windowFeatures(train, { knownDst: warm });
  const te = windowFeatures(packets, { knownDst: new Set([...warm, ...destinations(train)]) });
  const m = fitTailMax(tr.map((u) => u.x));
  const thr = quantile(scoreTailMax(m, tr.map((u) => u.x)), 0.99);
  const flagged = te.map((u) => ({ u, e: explainTailMax(m, u.x) })).filter((r) => r.e.score > thr).sort((a, b) => b.e.score - a.e.score);
  const rows = flagged.slice(0, 14).map(({ u, e }) => {
    const f = WINDOW_FEATURES[e.feature];
    return `<tr><td>${(u.w * 10 / 60).toFixed(1)} min</td><td>${u.host}</td><td>${f} = ${+u.x[e.feature].toFixed(3)}</td>
      <td class="num">${e.p.toExponential(1)}</td><td>${u.label ? `<span class="good">${u.label}</span>` : '<span class="bad">false alarm</span>'}</td></tr>`;
  }).join('');
  $('explain').innerHTML = `<p>${flagged.length} windows flagged; strongest 14 shown. Each alarm names the single feature whose
    value was rarest relative to clean training (p = share of training windows at least that high).</p>
    <table><tr><th>time</th><th>host</th><th>fired on</th><th class="num">p</th><th>truth</th></tr>${rows}</table>`;
}

$('run').addEventListener('click', () => {
  const seed = Math.max(1, Number($('seed').value) | 0), duration = Number($('duration').value);
  $('run').disabled = true; $('status').textContent = 'Running (a few seconds)…';
  setTimeout(() => {
    const t0 = performance.now();
    const r = evaluate({ seed, duration });
    const rows = Object.entries(r.results).map(([name, v]) => ({ name, about: v.about, fa: v.falseAlarmsPerHour, perKind: v.perKind }));
    $('live').innerHTML = table(rows);
    chart(r.results);
    explain(seed, duration);
    $('status').textContent = `Done in ${((performance.now() - t0) / 1000).toFixed(1)} s · ${r.results.packet.testUnits.toLocaleString()} packets, ${r.results['window-full'].testUnits} host-windows.`;
    $('run').disabled = false;
  }, 30);
});

loadCommitted();
