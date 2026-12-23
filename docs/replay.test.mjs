import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { queue, reason, clock } from './replay.mjs';
const read = (f) => JSON.parse(readFileSync(new URL(f, import.meta.url)));
const data = read('replay.json'), bench = read('ctu13_test.json').detectors['three signs'];

test('the page names the same machines as the Python benchmark, at every alarm level', () => {
  for (const [b, level] of Object.entries(data.levels)) {
    const named = data.captures.flatMap((c) => queue(c, level).map((q) => ({ ...q, family: c.family })));
    assert.equal(named.filter((q) => q.machine.truth !== 'infected').length, bench.budgets[b].clean_named);
    for (const [family, [hours]] of Object.entries(bench.budgets[b].hours_to_alarm)) {
      const hit = named.find((q) => q.family === family && q.machine.truth === 'infected');
      assert.equal(Boolean(hit), hours !== null);
      if (hit) assert.ok(Math.abs(((hit.first + 1) * 300 - hit.machine.since) / 3600 - hours) < 1e-6);
    }
  }
});
test('moving time forward only adds machines', () => {
  const c = data.captures[0];
  let before = new Set();
  for (let t = 0; t < c.windows; t++) {
    const now = new Set(queue(c, data.levels[20], t).map((q) => q.machine.name));
    for (const n of before) assert.ok(now.has(n));
    before = now;
  }
});
test('no network address is published', () => {
  assert.doesNotMatch(JSON.stringify(data), /\d+\.\d+\.\d+\.\d+/);
});
test('reason and clock', () => {
  const m = { w: [0, 1], a: [1, 9], b: [30, 0] };
  assert.deepEqual(reason(m, { a: 3, b: 20 }), { sign: 'a', value: 9, limit: 3, ratio: 3 });
  assert.equal(reason(m, { a: 3, b: 20 }, 0).sign, 'b');
  assert.deepEqual([clock(3), clock(13)], ['15 min', '1 h 05 min']);
});
