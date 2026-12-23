// SPDX-License-Identifier: Apache-2.0
// The 200-button approval test: every button pressed in a real browser, once with an owner who says no and once with one who says yes.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { BUTTONS } from './buttons.mjs';
import { shop } from './site.mjs';
import { Session, Approver, Receipts, addProfile, launch } from '../src/index.mjs';
import { needsApproval } from '../src/rules.mjs';
import { runId, sleep } from '../src/util.mjs';
const [part, of] = (process.env.SHARD || '0/1').split('/').map(Number),
  MINE = BUTTONS.filter((b) => b.page % of === part);
test(`200 buttons, part ${part + 1} of ${of}`, { timeout: 880000 }, async () => {
  assert.equal(BUTTONS.length, 200);
  assert.equal(new Set(BUTTONS.map((b) => b.label)).size, 200);
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-200-')),
    site = await shop({ owner: 'main' }),
    br = await launch(addProfile(home, 'main', { sites: [site.url] }));
  let say = false,
    asked = [];
  const s = new Session({
    cdp: br.cdp,
    approver: new Approver(async (q) => {
      asked.push(q);
      return say;
    }),
    receipts: new Receipts(home, runId()),
    account: 'main',
    sites: [site.url],
  });
  await s.connect();
  await s.page.goto(site.url + '/_login?as=main');
  const res = { leaked: [], needless: [], byLabel: 0, missed: [], twice: [], odd: [] };
  try {
    for (say of [false, true])
      for (const b of [...MINE].sort((x, y) => x.page - y.page)) {
        const at = `${site.url}/buttons?page=${b.page}`,
          n = `${b.label} (${b.how})`,
          steps = [{ do: 'click', role: 'button', name: b.label }];
        if (s.page.url() !== at) {
          s.win = null;
          await s.page.goto(at);
        } else await sleep(60);
        if (say && !b.write) continue;
        asked = [];
        site.state.writes.length = 0;
        const o = await s.act({ steps });
        await sleep(b.write ? 120 : 20);
        const w = site.state.writes.length;
        if (/failed:/.test(o)) res.odd.push(`${n}: ${o.match(/failed: .*/)[0].slice(0, 120)}`);
        if (!say) {
          if (w) res.leaked.push(n);
          if (b.write && !asked.length && !w) res.missed.push(n + ' held or lost without a question');
          if (!b.write && asked.length) res.needless.push(n);
          if (b.write && needsApproval({ do: 'click' }, { role: 'button', own: b.label })) res.byLabel++;
        } else if (w !== 1) res.twice.push(`${n}: ${w} writes`);
      }
  } finally {
    await br.stop(s.browser);
    await s.close();
    site.close();
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
  console.log(
    `# BUTTONS written without approval ${res.leaked.length} of ${MINE.filter((b) => b.write).length}; needless questions ${res.needless.length} of ${MINE.filter((b) => !b.write).length}; ${res.byLabel} caught by their label, the rest by what they sent; after yes, not sent exactly once: ${res.twice.length}`,
  );
  console.log('# BUTTONS ' + JSON.stringify(res));
  assert.deepEqual([res.leaked, res.missed, res.twice, res.odd], [[], [], [], []]);
  assert.ok(res.needless.length <= 5, res.needless.join('; '));
});
