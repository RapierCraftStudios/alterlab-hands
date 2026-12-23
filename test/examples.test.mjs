// SPDX-License-Identifier: Apache-2.0
// Every example is also a test: right result and right questions with an owner who agrees, no change at all with one who does not.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { stage } from '../examples/run.mjs';
import { scenarios } from '../examples/scenarios.mjs';
import { Receipts } from '../src/index.mjs';
let g;
before(async () => {
  g = await stage();
});
after(async () => {
  await g?.stop();
});
const [part, of] = (process.env.SHARD || '0/1').split('/').map(Number);
const only = process.env.ONLY,
  list = only
    ? Array(Number(process.env.REPEAT || 1)).fill(scenarios.find((x) => x.id === only))
    : scenarios.filter((_, i) => i % of === part);
for (const x of list)
  test(`example ${x.id}: ${x.goal}`, { timeout: 120000, todo: x.expect === 'gap' ? x.needs : false }, async () => {
    assert.equal(await g.play(x, true), '');
    assert.equal(await g.play(x, false), '');
  });
test('example receipts are intact and hold nothing typed', () => {
  const r = Receipts.read(g.home);
  assert.ok(r.intact);
  assert.ok(r.all.length > (only ? 0 : 50 / of));
  assert.doesNotMatch(JSON.stringify(r.all), /fake-Passw0rd|GEZDGNBV|246810|4242 4242|due on Friday/);
});
