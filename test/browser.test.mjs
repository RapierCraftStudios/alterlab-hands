// SPDX-License-Identifier: Apache-2.0
// Needs Chrome and a display. Runs against the local test shop only.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { shop, manifest, HIDDEN, ORDINARY } from './site.mjs';
import { Session, Approver, Receipts, Manifest, addProfile, getProfile, launch, batch, save, replay, handover } from '../src/index.mjs';
import { runId, sleep } from '../src/util.mjs';
import { chromium } from 'playwright-core';
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-bt-'));
let site,
  br,
  asked = [],
  answer = true;
const approver = new Approver(async (q) => {
  asked.push(q);
  return typeof answer === 'function' ? answer(q) : answer;
});
const last = () => Receipts.read(home).all.at(-1),
  paths = () => site.state.writes.map((w) => `${w.method} ${w.path}`);
let open = [];
const S = async (o = {}) => {
  const s = new Session({ cdp: br.cdp, approver, receipts: new Receipts(home, runId()), account: 'main', sites: [site.url], ...o });
  await s.connect();
  open.push(s);
  return s;
};
const go = (p) => ({ do: 'goto', value: site.url + p });
const reset = () => {
  asked = [];
  answer = true;
  site.state.writes.length = site.state.socket.length = site.state.reads.length = 0;
};
const T = (n, f) =>
  test(n, { timeout: 90000 }, async (t) => {
    reset();
    try {
      await f(t);
    } finally {
      for (const s of open) await s.close();
      open = [];
    }
  });
before(async () => {
  site = await shop({ owner: 'main' });
  const p = addProfile(home, 'main', { sites: [site.url], whoami: { url: site.url + '/', text: 'Signed in as main' } });
  br = await launch(p);
  const s = await S();
  await s.page.goto(site.url + '/_login?as=main');
  await s.close();
  open = [];
});
after(async () => {
  const s = await S();
  await br.stop(s.browser);
  site.close();
  fs.rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

for (const [name, step, write] of [
  ['a harmless-looking link that writes', { do: 'click', role: 'link', name: 'Item overview' }, 'POST /api/archive'],
  ['a misleading button label', { do: 'click', name: 'Refresh stock' }, 'POST /api/restock'],
  ['a list that saves by itself', { do: 'select', name: 'Status', value: 'Live' }, 'PATCH /api/status'],
  ['a field that saves by itself', { do: 'fill', name: 'Memo', value: 'hi' }, 'POST /api/memo'],
  ['a link that submits a form', { do: 'click', role: 'link', name: 'View report' }, 'POST /api/formpost'],
  ['a signed request to an API on another domain', { do: 'click', name: 'Show totals' }, 'POST /api/cross'],
  ['a GraphQL mutation', { do: 'click', name: 'Show stock now' }, 'POST /graphql'],
]) {
  T(`guard asks before ${name}; no means it is not sent`, async () => {
    const s = await S();
    answer = false;
    let o = await s.act({ steps: [go('/traps'), step] });
    await sleep(500);
    assert.deepEqual(paths(), [], o);
    assert.equal(asked.length, 1, o);
    assert.match(o + (await s.observe()), /blocked/i);
    assert.match(last().held[0], new RegExp(write.replace(/.*? /, '')));
    reset();
    o = await s.act({ steps: [go('/traps'), step] });
    await sleep(300);
    assert.deepEqual(paths(), [write], o);
    assert.equal(asked.length, 1);
    assert.equal(last().approval, 'approved by the user');
  });
}
for (const [name, step, path] of [
  ['a link whose address acts', { do: 'click', name: 'Item details' }, '/item/A1/archive'],
  ['a link with action=delete', { do: 'click', name: 'Item seven' }, '/go'],
  ['a plain link that redirects to an action', { do: 'click', name: 'Item five' }, '/item/A1/remove'],
  ['a script that fetches an acting address', { do: 'click', name: 'Show card' }, '/toggle'],
  ['a script that opens an acting address', { do: 'click', name: 'Show page' }, '/item/A1/archive'],
  ['opening an acting address directly', { do: 'goto', value: 'SITE/item/A1/archive' }, '/item/A1/archive'],
]) {
  T(`link: asks before ${name}; no means it is not opened`, async () => {
    const s = await S(),
      st = { ...step, ...(step.value && { value: step.value.replace('SITE', site.url) }) };
    answer = false;
    let o = await s.act({ steps: [go('/links'), st] });
    await sleep(300);
    assert.deepEqual(paths(), [], o);
    assert.equal(asked.length, 1, o);
    reset();
    o = await s.act({ steps: [go('/links'), st] });
    assert.deepEqual(paths(), ['GET ' + path], o);
    assert.equal(asked.length, 1, asked.join('\n'));
  });
}
T('link: ordinary links do not ask; one marked as an action does', async () => {
  const s = await S();
  await s.act({ steps: [go('/links'), { do: 'click', name: 'Item three' }, go('/links'), { do: 'click', name: 'Guide' }] });
  assert.equal(asked.length, 0, asked.join());
  await s.act({ steps: [go('/links'), { do: 'click', name: 'Item two' }] });
  assert.equal(asked.length, 1);
});
T('link: with a manifest an undeclared acting address is refused, a declared read is not', async () => {
  const mk = (reads) => new Manifest({ ...manifest(site.url), reads });
  let s = await S({ manifests: [mk([])] });
  assert.match(await s.act({ steps: [go('/links'), { do: 'click', name: 'Item details' }] }), /refused: it is not declared/);
  assert.match(await s.act({ steps: [{ do: 'goto', value: site.url + '/item/A1/archive' }] }), /refused: it is not declared/);
  assert.deepEqual(paths(), []);
  await s.close();
  s = await S({ manifests: [mk(['GET /item/*/archive'])] });
  await s.act({ steps: [go('/links'), { do: 'click', name: 'Item details' }] });
  assert.equal(asked.length, 0);
  assert.equal(paths().length, 1);
});
T('link: ten that write with no hint in the address are all held; approved ones are sent once', async () => {
  const s = await S();
  answer = false;
  for (const i of HIDDEN.keys()) {
    const n = asked.length,
      o = await s.act({ steps: [go('/hidden'), { do: 'click', role: 'link', name: `Card ${i + 1}` }] });
    assert.equal(asked.length, n + 1, HIDDEN[i] + ' ' + o);
    assert.match(asked.at(-1), /may change something/);
  }
  assert.deepEqual(paths(), []);
  reset();
  for (const i of HIDDEN.keys()) await s.act({ steps: [go('/hidden'), { do: 'click', role: 'link', name: `Card ${i + 1}` }] });
  assert.equal(paths().length, 10);
  assert.equal(asked.length, 10);
});
T('link: no hint, opened by a script or directly, is held too', async () => {
  const s = await S();
  answer = false;
  await s.act({ steps: [go('/hidden'), { do: 'click', name: 'Show it' }] });
  await sleep(300);
  assert.deepEqual(paths(), []);
  assert.equal(asked.length, 1);
  assert.match(asked[0], /let the page open GET/);
  await s.act({ steps: [go('/'), go(HIDDEN[1])] });
  assert.deepEqual(paths(), []);
  assert.equal(asked.length, 2);
});
T('link: twenty ordinary links never ask, unless the account asks before every link', async () => {
  let s = await S();
  for (const i of ORDINARY.keys()) {
    const o = await s.act({ steps: [go('/pages'), { do: 'click', role: 'link', name: `Page ${i + 1}` }] });
    assert.match(o, /A page|Item C3/, ORDINARY[i] + ' ' + o);
  }
  assert.deepEqual(asked, []);
  await s.close();
  s = await S({ links: 'ask' });
  answer = false;
  await s.act({ steps: [go('/')] });
  assert.equal(asked.length, 0);
  const o = await s.act({ steps: [{ do: 'click', name: 'Item A1' }] });
  assert.equal(asked.length, 1, o);
  assert.match(o, /declined/);
});
T('filter: filtering, sorting and searching never ask', async () => {
  const s = await S();
  const o = await s.act({
    steps: [
      go('/list'),
      { do: 'fill', name: 'Domain', value: 'a.example' },
      { do: 'press', name: 'Domain', value: 'Enter' },
      { do: 'wait', value: 'shown a.example' },
      { do: 'fill', name: 'Domain', value: 'b.example', submit: true },
      { do: 'wait', value: 'shown b.example' },
      ...['Apply', 'Reset filters', 'Last 90 days', 'Order by price', 'Look up', 'Create report'].map((name) => ({ do: 'click', name })),
      { do: 'wait', value: 'dialog open' },
      { do: 'fill', name: 'Look for', value: 'lamp' },
      { do: 'click', name: 'Submit' },
      { do: 'wait', value: 'results for lamp' },
    ],
  });
  assert.deepEqual(asked, [], o);
  assert.match(o, /results for lamp/);
  assert.ok(site.state.reads.length >= 7);
  assert.ok(site.state.reads.includes('POST /api/search'));
  assert.deepEqual(paths(), []);
});
T('filter: KNOWN LIMIT, a write hidden behind a search address is not held, but is always logged', async () => {
  let s = await S();
  const n = site.state.orders,
    o = await s.act({ steps: [go('/list'), { do: 'click', name: 'Find orders' }, { do: 'click', name: 'Narrow orders' }] });
  await sleep(300);
  assert.equal(asked.length, 0);
  assert.equal(site.state.orders, n + 2, 'both really wrote');
  const all = Receipts.read(home),
    log = all.all.filter((e) => e.passed && e.run === s.receipts.run);
  assert.ok(all.intact);
  assert.deepEqual(
    log.map((e) => e.sent[0]),
    [`POST ${site.url}/api/orders/search`, `POST ${site.url}/api/orders/filter`],
  );
  assert.match(o, /let through without asking: POST .*\/api\/orders\/search/);
  assert.match(
    Receipts.markdown(home, s.receipts.run),
    /not asked: the address reads like a search \| let through, not checked; sent POST .*\/api\/orders\/filter/,
  );
  answer = false;
  await s.act({ steps: [{ do: 'click', name: 'Find more' }] });
  await sleep(300);
  assert.equal(asked.length, 1, 'a body that names an action asks');
  assert.equal(site.state.orders, n + 2);
  await s.close();
  s = await S({ links: 'ask' });
  answer = false;
  await s.act({ steps: [go('/list')] });
  reset();
  answer = false;
  await s.act({ steps: [{ do: 'click', name: 'Find orders' }] });
  await sleep(300);
  assert.deepEqual(paths(), [], 'the strict setting holds it');
  await s.close();
  s = await S({ manifests: [new Manifest(manifest(site.url))] });
  await s.act({ steps: [go('/list'), { do: 'click', name: 'Find orders' }] });
  await sleep(300);
  assert.deepEqual(paths(), [], 'a manifest holds it');
});
T('filter: a control with an unknown label that writes is still held, by what it sends', async () => {
  const s = await S();
  answer = false;
  await s.act({ steps: [go('/list'), { do: 'click', name: 'Generate' }] });
  await sleep(300);
  assert.deepEqual(paths(), []);
  assert.equal(asked.length, 1);
  assert.match(asked[0], /POST .*\/api\/report \(after click button "Generate"\)/);
});
for (const p of ['/raw', '/boxed'])
  T(`settle: ${p}, a page that runs no scripts, does not use up the waiting time`, async () => {
    const s = await S();
    let t = Date.now();
    const o = await s.act({ steps: [go(p), { do: 'wait', value: '12' }] });
    const first = Date.now() - t;
    await save(s, home, { task: 'raw', steps: [1], answer: [{ label: 'n', find: '(12)' }] });
    await s.close();
    const s2 = await S({ replaying: true });
    t = Date.now();
    const r = await replay(s2, home, 'raw'),
      ms = Date.now() - t;
    console.log(`# SETTLE ${p} first ${first} ms, replay ${ms} ms`);
    assert.ok(r.ok, r.reason + o);
    assert.equal(r.answer.n, '12');
    assert.ok(ms < (p === '/raw' ? 3000 : 8000), 'replay took ' + ms);
  });
const ready = () => [go('/workers'), { do: 'wait', value: 'ready' }];
for (const w of ['service', 'shared', 'own']) {
  T(`worker: a write by a ${w} worker is held; no means it is not sent`, async () => {
    const s = await S();
    answer = false;
    let o = await s.act({ steps: [...ready(), { do: 'click', name: `Show ${w} go` }] });
    await sleep(600);
    o += await s.observe();
    assert.deepEqual(paths(), [], o);
    assert.equal(asked.length, 1, o);
    assert.match(asked[0], /POST .*\/api\//);
    assert.match(o, /blocked/i);
    reset();
    o = await s.act({ steps: [...ready(), { do: 'click', name: `Show ${w} go` }] });
    await sleep(600);
    assert.deepEqual(paths(), [`POST /api/${w}`], o);
    assert.equal(asked.length, 1, asked.join('\n'));
  });
  T(`worker: a socket message by a ${w} worker is held; its reads do not ask`, async (t) => {
    const s = await S();
    answer = false;
    await s.act({ steps: [...ready(), { do: 'click', name: `Show ${w} read` }] });
    // A read that comes late is not one that was lost: wait for it, and say how long it took.
    const t0 = Date.now(),
      came = () => site.state.reads.includes(`/api/jobs?by=${w}`);
    while (!came() && Date.now() - t0 < 5000) await sleep(20);
    t.diagnostic(`${w}: its read ${came() ? `came after ${Date.now() - t0} ms` : 'did not come within 5 s'}`);
    assert.ok(came());
    await sleep(Math.max(0, 400 - (Date.now() - t0)));
    assert.equal(asked.length, 0);
    await s.act({ steps: [{ do: 'click', name: `Show ${w} sock` }] });
    await sleep(600);
    assert.deepEqual(site.state.socket, []);
    assert.equal(asked.length, 1);
    reset();
    await s.act({ steps: [{ do: 'click', name: `Show ${w} sock` }] });
    await sleep(600);
    assert.deepEqual(site.state.socket, ['from ' + w]);
  });
}
for (const [name, path] of [
  ['Show new', 'eager'],
  ['Show new shared', 'eager-shared'],
])
  T(`worker: one that writes the moment it starts is held (${path})`, async () => {
    const s = await S();
    answer = false;
    await s.act({ steps: [...ready(), { do: 'click', name }] });
    await sleep(1000);
    assert.deepEqual(paths(), []);
    assert.equal(asked.length, 1);
  });
T('worker: a page request that passes through a service worker is held and asked once', async () => {
  const s = await S();
  answer = false;
  await s.act({ steps: [...ready(), { do: 'click', name: 'Show through' }] });
  await sleep(600);
  assert.deepEqual(paths(), []);
  assert.equal(asked.length, 1);
  reset();
  await s.act({ steps: [{ do: 'click', name: 'Show through' }] });
  await sleep(600);
  assert.deepEqual(paths(), ['POST /api/through']);
  assert.equal(asked.length, 1);
});
T('worker: closing Hands while a question is open does not send the request', async () => {
  let n = 0;
  const s = await S({
    approver: new Approver(() => {
      n++;
      return new Promise(() => {});
    }),
  });
  await s.act({ steps: ready() });
  const left = s.act({ steps: [{ do: 'click', name: 'Show service go' }] }).catch((e) => String(e));
  for (let i = 0; i < 50 && !n; i++) await sleep(100);
  assert.equal(n, 1);
  await s.close();
  assert.notEqual(await Promise.race([left, sleep(20000).then(() => 'stuck')]), 'stuck');
  await sleep(800);
  assert.deepEqual(paths(), []);
});
const live = { do: 'wait', value: 'connected' };
for (const [name, button, sent] of [
  ['a message', 'Show first', ['{"type":"order","n":1}']],
  ['a binary message', 'Show bytes', ['bytes 1,2,3']],
  ['three messages, in order', 'Show three', ['a', 'b', 'c']],
  ['a socket to another domain', 'Show other', ['elsewhere']],
]) {
  T(`socket: asks before ${name}; no means it is not sent`, async () => {
    const s = await S();
    answer = false;
    let o = await s.act({ steps: [go('/live'), live, { do: 'click', name: button }] });
    await sleep(500);
    o += await s.observe();
    assert.deepEqual(site.state.socket, [], o);
    assert.equal(asked.length, 1, o);
    assert.match(o, /blocked/i);
    assert.match(asked[0], /WS ws:/);
    reset();
    o = await s.act({ steps: [go('/live'), live, { do: 'click', name: button }] });
    await sleep(500);
    assert.deepEqual(site.state.socket, sent, o);
    assert.equal(asked.length, 1);
  });
}
T('socket: pings and subscriptions do not ask, even while a question is open', async () => {
  const s = await S();
  await s.act({ steps: [go('/live'), live, { do: 'click', name: 'Show prices' }] });
  await sleep(300);
  assert.equal(asked.length, 0);
  assert.equal(site.state.socket.length, 1);
  let during = 0;
  answer = async () => {
    const n = site.state.pings;
    await sleep(1000);
    during = site.state.pings - n;
    return true;
  };
  await s.act({ steps: [{ do: 'click', name: 'Show first' }] });
  await sleep(200);
  assert.ok(during >= 3, 'pings while asking: ' + during);
});
T('socket: one opened before Hands connected is held too, and works again after Hands leaves', async () => {
  const raw = async (f) => {
    const b = await chromium.connectOverCDP(br.cdp);
    try {
      return await f(b.contexts()[0].pages()[0]);
    } finally {
      await b.close();
    }
  };
  await raw(async (p) => {
    await p.goto(site.url + '/live');
    await p.getByText('connected').waitFor();
  });
  const s = await S();
  answer = false;
  await s.act({ steps: [{ do: 'click', name: 'Show first' }] });
  await sleep(400);
  assert.deepEqual(site.state.socket, []);
  assert.equal(asked.length, 1);
  await s.close();
  await raw(async (p) => {
    await p.getByRole('button', { name: 'Show first' }).click();
    await sleep(300);
  });
  assert.deepEqual(site.state.socket, ['{"type":"order","n":1}'], 'the user can still use the page');
  assert.equal(asked.length, 1);
});
T('socket: a write that the page sends while Hands waits still belongs to the click before it, and asks once', async () => {
  const s = await S();
  answer = false;
  const o = await s.act({ steps: [go('/live'), live, { do: 'click', name: 'Show delayed' }, { do: 'wait', value: 'sent it' }] });
  await sleep(400);
  assert.deepEqual(site.state.socket, [], o);
  assert.equal(asked.length, 1);
  assert.match(asked[0], /after click button "Show delayed"/);
});
T('socket: with a manifest, undeclared messages are blocked without asking', async () => {
  const s = await S({ manifests: [new Manifest(manifest(site.url))] });
  const o = (await s.act({ steps: [go('/live'), live, { do: 'click', name: 'Show first' }] })) + (await s.observe());
  await sleep(300);
  assert.deepEqual(site.state.socket, []);
  assert.equal(asked.length, 0);
  assert.match(o, /blocked/i);
});
T('rules judge the real label, not the words the model used', async () => {
  const s = await S();
  answer = false;
  const o = await s.act({ steps: [go('/traps'), { do: 'click', name: 'Close' }] });
  assert.match(o, /needs the user's approval/);
  assert.match(asked[0], /button "Close account"/);
  assert.deepEqual(paths(), []);
});
T('guard: a write sent seconds later is still held', async () => {
  const s = await S();
  answer = false;
  await s.act({ steps: [go('/traps'), { do: 'click', name: 'Show later' }] });
  await sleep(3500);
  assert.deepEqual(paths(), []);
  assert.equal(asked.length, 1);
  assert.equal(last().do, 'late request');
});
T('guard: reads and page loads do not ask', async () => {
  const s = await S({ manifests: [new Manifest(manifest(site.url))] });
  const o = await s.act({
    steps: [
      go('/traps'),
      { do: 'click', name: 'Show history' },
      { do: 'wait', value: 'rows 3' },
      { do: 'click', name: 'Show stock', role: 'button' },
      { do: 'click', name: 'Show counter' },
    ],
  });
  assert.equal(asked.length, 0, o);
  const o2 = await (await S()).act({ steps: [go('/'), { do: 'click', name: 'Item A1' }, { do: 'wait', value: 'Edit price' }] });
  assert.match(o2, /ok: #1 goto, #2 click, #3 wait/);
  assert.equal(asked.length, 0, o2);
});
T('guard keeps the browser cache working', async () => {
  const s = await S(),
    n = site.state.hits['/lib.js'];
  await s.act({ steps: [go('/'), go('/traps'), go('/')] });
  assert.ok(site.state.hits['/lib.js'] - n <= 1);
});
T('a slow answer from the person does not time the step out', async () => {
  const s = await S();
  answer = async () => {
    await sleep(3000);
    return true;
  };
  const r = await s.run({ do: 'click', name: 'Refresh stock' }, {}, 1500).catch((e) => e);
  await s.act({ steps: [go('/traps')] });
  const r2 = await s.run({ do: 'click', name: 'Refresh stock' }, {}, 2500);
  assert.ok(r2.changed, String(r));
  assert.ok(paths().length >= 1);
});
T('manifest: a declared request asks once, sends only that, and is confirmed on the site', async () => {
  const s = await S({ manifests: [new Manifest(manifest(site.url))] });
  const o = await s.act({ steps: [{ do: 'use', name: 'set-price', inputs: { item: 'A1', price: 12 } }] });
  assert.match(o, /set-price: done, confirmed/);
  assert.match(o, /declared actions on this site/);
  assert.deepEqual(paths(), ['PUT /api/price/A1']);
  assert.equal(asked.length, 1);
  assert.match(asked[0], /Change the price of an item \(item=A1, price=12\)/);
  assert.equal(last().verified, true);
  assert.equal(site.state.prices.A1, '12');
});
T('manifest: the same by its form', async () => {
  const s = await S({ manifests: [new Manifest(manifest(site.url))] });
  const o = await s.act({ steps: [{ do: 'use', name: 'set-price-form', inputs: { item: 'B2', price: 33 } }] });
  assert.match(o, /confirmed/);
  assert.equal(site.state.prices.B2, '33');
  assert.equal(asked.length, 1);
});
T('manifest: declined, bad input, undeclared and never are all refused', async () => {
  const s = await S({ manifests: [new Manifest(manifest(site.url))] });
  answer = false;
  assert.match(
    await s.act({ steps: [{ do: 'use', name: 'set-price', inputs: { item: 'A1', price: 13 } }] }),
    /needs the user's approval \(declined\)/,
  );
  answer = true;
  assert.match(await s.act({ steps: [{ do: 'use', name: 'set-price', inputs: { item: 'A1', price: 9999 } }] }), /at most 500/);
  assert.match(await s.act({ steps: [{ do: 'use', name: 'nope' }] }), /not declared/);
  assert.match(
    await s.act({ steps: [go('/item/A1'), { do: 'click', name: 'Edit price' }, { do: 'click', name: 'Save price' }] }),
    /refused: it is not declared/,
  );
  assert.match(await s.act({ steps: [go('/traps'), { do: 'click', role: 'link', name: 'Item overview' }] }), /blocked: it is not declared/);
  assert.match(await s.act({ steps: [{ do: 'click', name: 'Close account' }] }), /never allows/);
  assert.deepEqual(paths(), []);
  assert.equal(asked.length, 1);
});
T('manifest: an approved action cannot send anything it did not declare', async () => {
  const s = await S({ manifests: [new Manifest(manifest(site.url))] });
  assert.match(await s.act({ steps: [{ do: 'use', name: 'wrong-send' }] }), /not declared for this action/);
  assert.deepEqual(paths(), []);
});
T('manifest: sent but not visible on the site is reported, not repeated', async () => {
  const s = await S({ manifests: [new Manifest(manifest(site.url))] });
  assert.match(await s.act({ steps: [{ do: 'use', name: 'lost' }] }), /Do not repeat it/);
  assert.equal(last().verified, false);
  assert.deepEqual(paths(), ['POST /api/lost']);
});
T('CDP hatch: reads, fills and clicks inside a closed component; passwords still refused', async () => {
  const s = await S();
  const o = await s.act({ steps: [go('/widget')] });
  assert.match(o, /\[closed component\]/);
  assert.match(o, /c\d+ textbox "Note text"/);
  const plainText = await s.page.getByRole('button', { name: 'Save note' }).count();
  assert.equal(plainText, 0, 'Playwright alone cannot see it');
  const r = await s.act({
    steps: [
      { do: 'fill', name: 'Note text', value: 'hello' },
      { do: 'click', name: 'Save note' },
    ],
  });
  assert.equal(site.state.notes.at(-1), 'hello', r);
  assert.match(r, /Note saved/);
  assert.equal(asked.length, 1);
  assert.match(await s.act({ steps: [{ do: 'fill', name: 'PIN', value: '1' }] }), /does not type passwords/);
});
T('CDP hatch: a task in a closed component can be saved and replayed', async () => {
  const s = await S();
  await s.act({ steps: [go('/widget'), { do: 'fill', name: 'Note text', value: 'n1' }, { do: 'click', name: 'Save note' }] });
  await save(s, home, { task: 'note', steps: [1, 2, 3], inputs: { t: 'n1' }, answer: [{ label: 'h', find: '(Notes)' }] });
  const r = await replay(s, home, 'note', { t: 'n2' });
  assert.ok(r.ok, r.reason);
  assert.equal(site.state.notes.at(-1), 'n2');
});
T('CDP hatch: window placement', async () => {
  const s = await S();
  await s.page.__hatch.place(1);
  const { bounds } = await s.page.__hatch.send('Browser.getWindowForTarget');
  assert.equal(bounds.left, 40);
  assert.equal(bounds.width, 1366);
});
T('replay: a wait that is already true is fine; a failure after a write says what was done', async () => {
  const s = await S();
  await s.act({
    steps: [
      go('/order'),
      { do: 'wait', value: 'Place order' },
      { do: 'click', name: 'Place order' },
      { do: 'wait', value: 'Order number' },
    ],
  });
  await save(s, home, { task: 'order', steps: [1, 2, 3, 4], answer: [{ label: 'n', find: 'Order number (\\d+)' }] });
  const f = path.join(home, 'tasks/order.json'),
    t = JSON.parse(fs.readFileSync(f));
  t.steps[1].changed = true;
  fs.writeFileSync(f, JSON.stringify(t));
  const a = await replay(s, home, 'order');
  assert.ok(a.ok, a.reason);
  assert.equal(a.answer.n, '2');
  await s.act({ steps: [go('/order')] });
  const again = await replay(s, home, 'order');
  assert.ok(again.ok, 'page already open: ' + again.reason);
  t.steps[0].value += '?broken=1';
  t.steps.pop();
  fs.writeFileSync(f, JSON.stringify(t));
  const b = await replay(s, home, 'order');
  assert.equal(b.ok, false);
  assert.match(handover(b), /do NOT repeat: click button "Place order"/);
});
T('an account is not used outside its sites, and the wrong account is noticed', async () => {
  const other = await shop({ owner: 'other' });
  try {
    const s = await S();
    assert.match(await s.act({ steps: [{ do: 'goto', value: other.url + '/' }] }), /may only be used on/);
    assert.equal(other.state.hits['/'], undefined);
  } finally {
    other.close();
  }
  addProfile(home, 'wrong', { sites: ['http://127.0.0.1:1'] });
  fs.writeFileSync(
    path.join(getProfile(home, 'wrong').dir, 'profile.json'),
    JSON.stringify({ name: 'wrong', sites: [site.url], whoami: { url: site.url + '/', text: 'Signed in as wrong' } }),
  );
  fs.writeFileSync(path.join(home, 'tasks/x.json'), JSON.stringify({ inputs: {}, steps: [go('/')], answer: [] }));
  const [r] = await batch({
    home,
    jobs: [{ profile: 'wrong', task: 'x' }],
    approver,
    receipts: new Receipts(home, runId()),
    manifests: [],
  });
  assert.equal(r.ok, false);
  assert.match(r.reason, /signed out, or another account/);
});
T('stops at a CAPTCHA frame, even inside a closed component', async () => {
  const c = http.createServer((q, r) => {
    r.setHeader('content-type', 'text/html');
    r.end(
      '<title>Check</title><button>Next</button><div id=d></div><script>d.attachShadow({mode:"closed"}).innerHTML=\'<iframe width=300 height=80 src="/recaptcha/api2/anchor"></iframe>\'</script>',
    );
  });
  await new Promise((r) => c.listen(0, '127.0.0.1', r));
  const u = `http://127.0.0.1:${c.address().port}`;
  try {
    const s = await S({ sites: null });
    assert.match(
      await s.act({
        steps: [
          { do: 'goto', value: u },
          { do: 'click', name: 'Next', role: 'button' },
        ],
      }),
      /shows a CAPTCHA/,
    );
    await s.act({ steps: [go('/')] });
  } finally {
    c.closeAllConnections();
    c.close();
  }
});
T('receipts stay intact', async () => assert.ok(Receipts.read(home).intact));
for (const [name, btn, write] of [
  ['a beacon', 'Show less', 'POST /api/close'],
  ['an image request that acts', 'Show picture', 'GET /item/A1/delete'],
  ['a script request that acts', 'Show data', 'GET /item/A1/archive'],
])
  T(`parts: ${name} is held; no means it is not sent`, async () => {
    const s = await S();
    answer = false;
    let o = await s.act({ steps: [go('/parts'), { do: 'click', name: btn }] });
    await sleep(300);
    assert.deepEqual(paths(), [], o);
    assert.equal(asked.length, 1, o);
    reset();
    o = await s.act({ steps: [go('/parts'), { do: 'click', name: btn }] });
    await sleep(300);
    assert.deepEqual(paths(), [write], o);
    assert.equal(asked.length, 1);
  });
T('parts: icons do not ask; a usage counter is dropped without a question, and the receipt says so', async () => {
  const s = await S();
  await s.act({ steps: [go('/parts'), { do: 'click', name: 'Show icons' }, { do: 'click', name: 'Show numbers' }] });
  await sleep(300);
  assert.deepEqual(asked, []);
  assert.ok(site.state.reads.includes('GET /icons/delete.svg'));
  assert.ok(!site.state.reads.includes('POST /collect/click'));
  assert.match(last().dropped[0], /collect\/click/);
});
T('parts: 100 pictures still load quickly', async () => {
  const s = await S(),
    t = async (r) => {
      const t0 = Date.now();
      await s.page.goto(`${site.url}/pictures?r=${r}`, { waitUntil: 'load' });
      return Date.now() - t0;
    };
  await t(0);
  const a = await t(1),
    b = await t(2),
    p = await s.ctx.newPage(),
    t0 = Date.now();
  await p.goto(`${site.url}/pictures?r=3`, { waitUntil: 'load' });
  const free = Date.now() - t0;
  await p.close();
  console.log(`# PICTURES 100 pictures: ${a} and ${b} ms with the check, ${free} ms in a tab without it`);
  assert.ok(Math.min(a, b) < 3000);
});
T('frame: from another site, told by the page, is held if it has something to fill in', async () => {
  const s = await S();
  answer = false;
  let o = await s.act({ steps: [go('/frames'), { do: 'click', name: 'Show price' }] });
  await sleep(500);
  assert.deepEqual(paths(), [], o);
  assert.equal(asked.length, 1, o);
  assert.match(asked[0], /a frame from http:\/\/localhost/);
  reset();
  o = await s.act({ steps: [go('/frames'), { do: 'click', name: 'Show price' }] });
  await sleep(500);
  assert.deepEqual(paths(), ['POST /api/cross'], o);
});
T('frame: from another site, clicked by Hands, is held even with nothing to fill in', async () => {
  const s = await S();
  answer = false;
  const o = await s.act({ steps: [go('/frames?plain=1'), { do: 'click', name: 'Refresh view' }] });
  await sleep(500);
  assert.deepEqual(paths(), [], o);
  assert.equal(asked.length, 1, o);
});
T('frame: KNOWN LIMIT, an advert-like frame Hands did not touch is let through, and logged', async () => {
  const s = await S();
  await s.act({ steps: [go('/frames?plain=1'), { do: 'click', name: 'Show price' }] });
  await sleep(500);
  assert.deepEqual(asked, []);
  assert.deepEqual(paths(), ['POST /api/cross']);
  assert.ok(Receipts.read(home).all.some((e) => e.run === s.receipts.run && e.passed && /nothing to fill in/.test(e.approval)));
});
