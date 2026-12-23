// Queue logic for the replay page: no DOM, so node can test it against the Python benchmark.

/** Machines at or above `level` by the end of window `now`, most urgent first. */
export function queue(capture, level, now = Infinity) {
  const out = [];
  for (const m of capture.rows) {
    let first = -1, best = -Infinity;
    for (let i = 0; i < m.w.length && m.w[i] <= now; i++) {
      if (m.score[i] >= level) { if (first < 0) first = m.w[i]; best = Math.max(best, m.score[i]); }
    }
    if (first >= 0) out.push({ machine: m, first, best });
  }
  return out.sort((a, b) => b.best - a.best || a.first - b.first);
}

/** The sign furthest over its limit by window `now`. */
export function reason(m, limits, now = Infinity) {
  let top = null;
  for (const [sign, limit] of Object.entries(limits))
    for (let i = 0; i < m.w.length && m.w[i] <= now; i++) {
      const ratio = m[sign][i] / limit;
      if (!top || ratio > top.ratio) top = { sign, value: m[sign][i], limit, ratio };
    }
  return top;
}

export const clock = (windows) => {
  const min = windows * 5;
  return min < 60 ? `${min} min` : `${Math.floor(min / 60)} h ${String(min % 60).padStart(2, '0')} min`;
};
