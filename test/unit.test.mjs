// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import {
  PASSKEY,
  SENT_CODE,
  needsApproval,
  SIGNIN,
  sameSite,
  graphqlRead,
  signedRequest,
  actingUrl,
  socketRead,
  unclear,
  hasToken,
  lookupPost,
  devSocket,
  actingAsset,
  counter,
} from '../src/rules.mjs';
import { Receipts } from '../src/receipts.mjs';
import { Approver } from '../src/approver.mjs';
import { Manifest, validate, covers, loadManifests, installManifest } from '../src/manifest.mjs';
import { ALLOWED, Hatch } from '../src/cdp.mjs';
import { addProfile, batch, checkBatch, lockProfile, openForUser, pool } from '../src/profiles.mjs';
import { applyRules, handover, load, swap, taskFile } from '../src/tasks.mjs';
import { serve, tools } from '../src/server.mjs';
import { Next } from '../src/field.mjs';
import { hook } from '../src/sockets.mjs';
import { Relay } from '../src/relay.mjs';
import { BRACE, BRACE_FRAMES, OFFLINE, ONLINE, UNBRACE, WORKER_ALLOWED, Workers } from '../src/workers.mjs';
import { hash, plain, sleep } from '../src/util.mjs';
import { manifest, HIDDEN, ORDINARY } from './site.mjs';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-unit-')),
  S = 'https://shop.example',
  M = () => manifest(S),
  btn = (own) => ({ role: 'button', own }),
  click = { do: 'click' };

test('rules: unknown and risky buttons ask, plain navigation does not', () => {
  for (const b of [
    'Save',
    'Place order',
    'Close account',
    'Close my account',
    'Cancel subscription',
    'View and delete',
    'Refresh and send',
    'Save filter',
    'Submit order',
    'Reset password',
  ])
    assert.equal(needsApproval(click, btn(b)), true, b);
  for (const b of [
    'Close',
    'Cancel',
    'Next',
    'Show more',
    '90d',
    'Search',
    'Apply',
    'Apply filters',
    'Reset filters',
    'Remove filter',
    'Order by price',
    'Sort order',
    'Frobnicate',
  ])
    assert.equal(needsApproval(click, btn(b)), false, b);
  assert.equal(needsApproval(click, { role: 'link', own: 'Pricing' }), false);
  assert.equal(needsApproval(click, { role: 'link', own: 'Order history' }), false);
  assert.equal(needsApproval(click, { role: 'link', own: 'Archive' }), true);
  assert.equal(needsApproval(click, { role: 'link', own: 'Delete item' }), true);
  assert.equal(needsApproval({ do: 'press', value: 'Enter' }), false);
  assert.equal(needsApproval({ do: 'press', value: 'Enter' }, { role: 'button', own: 'Pay now' }), true);
  assert.equal(needsApproval({ do: 'press', value: 'Control+Enter' }), true);
  assert.equal(needsApproval({ do: 'fill', submit: true }, { role: 'textbox', own: 'x' }), false);
  assert.equal(needsApproval({ do: 'fill', submit: true }, { role: 'searchbox', own: 'x' }), false);
  for (const b of ['Sign in', 'Create an account', 'Continue with Google', 'Sign up free', 'Join', 'Join now']) assert.match(b, SIGNIN);
  for (const b of ['Join group', 'Join the call']) assert.doesNotMatch(b, SIGNIN);
});
test('rules: same site errs towards asking; only real GraphQL queries count as reads', () => {
  assert.ok(sameSite('https://api.shop.example/x', S));
  assert.ok(sameSite('http://localhost:8000/a', 'http://localhost:3000'));
  assert.ok(!sameSite('https://stats.other.com', S));
  assert.ok(!sameSite('http://10.0.0.1/', 'http://10.0.0.2/'));
  assert.ok(signedRequest({ Authorization: 'x' }));
  assert.ok(signedRequest({ 'X-CSRF-Token': 'x' }));
  assert.ok(!signedRequest({ 'Content-Type': 'x' }));
  const g = (q) => graphqlRead(S + '/graphql', JSON.stringify(q));
  assert.ok(g({ query: 'query { a }' }));
  assert.ok(g({ query: '{ a(x: "mutation") }' }));
  assert.ok(!g({ query: 'mutation { a }' }));
  assert.ok(!g([{ query: '{a}' }, { query: 'mutation {b}' }]));
  assert.ok(!g({ id: 'persisted' }));
  assert.ok(!graphqlRead(S + '/api', '{"query":"{a}"}'));
  assert.ok(!graphqlRead(S + '/graphql', 'junk'));
});
test('addresses that act ask; ordinary ones do not', () => {
  for (const y of [
    '/item/5/delete',
    '/cart/add?id=3',
    '/item.php?id=3&action=delete',
    '/go?do=unknownthing',
    '/logout',
    '/log-out',
    '/users/sign_out',
    '/remove_from_cart/3',
    '/?add-to-cart=99',
    '/post.php?_wpnonce=ab',
    '/vote?id=1',
    '/deleteItem?id=2',
    '/x?op=frob',
    '/newsletter/unsubscribe/abc',
    '/x?action=view_and_delete',
    '/x?_method=PUT',
    '/%64elete/3',
  ])
    assert.ok(actingUrl(S + y), y);
  for (const n of [
    '/',
    '/catalogue/category/books/travel_2/index.html',
    '/wiki/Mount_Kilimanjaro',
    '/w/index.php?search=x&title=Special:Search',
    '/w/index.php?title=X&action=history',
    '/sindresorhus/slugify/blob/v2.1.0/package.json',
    '/dashboard/keys',
    '/jobs?range=90d&status=failed',
    '/blog/how-to-delete-your-account-for-good',
    '/settings',
    '/updates',
    '/products?sort=price&page=2',
    '/post/123',
    '/new',
    '/edit/5',
    '/address',
    '/search?q=delete',
    '/checkout',
    '/orders/55',
  ])
    assert.equal(actingUrl(S + n), '', n);
});
test('page scripts: an unknown action is a read, a verb still asks; the dev reload channel only on this computer', () => {
  assert.equal(actingUrl(S + '/w/api.php?action=cirrus-config-dump', true), '');
  assert.ok(actingUrl(S + '/w/api.php?action=cirrus-config-dump'));
  assert.ok(actingUrl(S + '/x?action=delete', true));
  assert.ok(actingUrl(S + '/toggle?id=1', true));
  assert.ok(devSocket('ws://localhost:3000/_next/webpack-hmr?id=x'));
  for (const n of [
    'wss://shop.example/_next/webpack-hmr',
    'ws://localhost:3000/live',
    'ws://localhost.evil.example/_next/webpack-hmr',
    'ws://localhost:3000/a?/_next/webpack-hmr',
  ])
    assert.ok(!devSocket(n), n);
});
test('a search sent as a POST is a read; anything that keeps something is not', () => {
  for (const y of ['/api/search', '/jobs/filter', '/v1/items/query', '/user-search']) assert.ok(lookupPost('POST', S + y), y);
  for (const n of [
    '/api/save-search',
    '/api/search/save',
    '/api/searches',
    '/api/new-filter',
    '/api/history',
    '/api/keys',
    '/',
    '/delete/search',
  ])
    assert.ok(!lookupPost('POST', S + n), n);
  assert.ok(!lookupPost('PUT', S + '/api/search'));
  assert.ok(lookupPost('POST', S + '/api/search', '{"q":"lamp","sort":"price"}'));
  for (const b of ['{"action":"create"}', 'q=x&op=delete']) assert.ok(!lookupPost('POST', S + '/api/search', b), b);
});
test('links with no hint: only what looks like a page passes', () => {
  for (const y of HIDDEN) assert.ok(unclear(S + y) || actingUrl(S + y), y);
  for (const n of ORDINARY) assert.equal(unclear(S + n) || actingUrl(S + n), '', n);
  assert.ok(hasToken(S + '/u/Zx8Kq1mPz0Lr7TbQ'));
  assert.ok(!hasToken(S + '/wiki/Mount_Kilimanjaro'));
  assert.ok(!hasToken(S + '/sindresorhus/slugify'));
  assert.ok(!hasToken(S + '/InternationalBusiness'));
});
test('socket messages: keep-alive and subscriptions pass, everything else may be a write', () => {
  for (const y of [
    'ping',
    '',
    '2',
    '{"type":"ping","t":1}',
    '{"type":"subscribe","topic":"x"}',
    '{"type":"connection_init"}',
    '{"id":"1","type":"subscribe","payload":{"query":"subscription { a }"}}',
    '[null,"5","phoenix","heartbeat",{}]',
  ])
    assert.ok(socketRead(y), y);
  for (const n of [
    null,
    undefined,
    'hello',
    '{"type":"message","text":"ping"}',
    '42["chat","hi"]',
    '{"type":"subscribe","payload":{"query":"mutation { a }"}}',
    '{"a":1}',
    '[1,2]',
    '{"type":"order","query":"{a}"}',
  ])
    assert.equal(socketRead(n), false, String(n));
});
test('approver: one question at a time, only a clear yes counts, nobody means no', async () => {
  assert.deepEqual(await new Approver().request({ site: S, what: 'x' }), { ok: false, by: 'nobody available to approve' });
  let now = 0,
    max = 0;
  const order = [],
    a = new Approver(async (q) => {
      max = Math.max(max, ++now);
      await sleep(5);
      now--;
      order.push(q);
      return q.includes('yes') ? true : q.includes('throw') ? Promise.reject(new Error('gone')) : 'yes';
    });
  const r = await Promise.all(['yes 1', 'throw', 'other', 'yes 2'].map((what, i) => a.request({ account: 'acc' + i, site: S, what })));
  assert.deepEqual(
    r.map((x) => x.ok),
    [true, false, false, true],
  );
  assert.equal(max, 1);
  assert.match(order[0], /^\[acc0\] Hands wants to yes 1\non https/);
});
test('page text cannot draw in the terminal', () => assert.equal(plain('Save\u001b[2J\u202e\nnow'), 'Save [2J now'));
test('receipts: chained, tampering shows, several processes can write at once', async () => {
  const h = tmp();
  new Receipts(h, 'r0').add({ do: 'click', url: S, done: true });
  const w = (n) =>
    new Promise((ok, no) =>
      spawn(
        process.execPath,
        [
          '--input-type=module',
          '-e',
          `import {Receipts} from ${JSON.stringify(new URL('../src/receipts.mjs', import.meta.url).href)}; const r=new Receipts(${JSON.stringify(h)},'p${n}'); for(let i=0;i<20;i++) r.add({do:'click',target:'t'+i,url:'${S}',done:true})`,
        ],
        { stdio: 'inherit' },
      ).on('exit', (c) => (c ? no(new Error('exit ' + c)) : ok())),
    );
  await Promise.all([w(1), w(2), w(3), w(4)]);
  let r = Receipts.read(h);
  assert.equal(r.all.length, 81);
  assert.ok(r.intact);
  const f = path.join(h, 'receipts.jsonl');
  fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace('"t7"', '"t8"'));
  assert.equal(Receipts.read(h).intact, false);
  assert.match(Receipts.markdown(h), /ALTERED/);
});
test('manifest: valid example passes, mistakes are named, typos are errors', () => {
  assert.deepEqual(validate(M()), []);
  const bad = (f, re) => {
      const m = M();
      f(m);
      assert.match(validate(m).join('\n'), re);
    },
    a = 'set-price-form';
  bad((m) => {
    m.sendz = 1;
  }, /unknown field "sendz"/);
  bad((m) => {
    m.site = S + '/x';
  }, /must be an origin/);
  bad((m) => {
    m.site = 'http://shop.example';
  }, /plain http/);
  bad((m) => {
    m.other = 'allow';
  }, /other: one of read, ask/);
  bad((m) => {
    delete m.actions[a].sends;
  }, /must list what it sends/);
  bad((m) => {
    delete m.actions[a].check;
  }, /how to confirm/);
  bad((m) => {
    m.actions[a].steps[0].value = '/{{nope}}';
  }, /does not declare it/);
  bad((m) => {
    m.actions[a].approval = 'none';
  }, /unknown field "approval"/);
  bad((m) => {
    m.actions['set-price'].risk = 'read';
  }, /cannot be declared as read/);
  bad((m) => {
    m.actions['set-price'].risk = 'read';
    m.actions['set-price'].request = { method: 'GET', path: '/item/{{item}}/delete?p={{price}}' };
  }, /its risk must be write/);
  bad((m) => {
    m.actions['set-price'].request.path = '//evil.example/x';
  }, /a path on this site/);
  bad((m) => {
    m.actions[a].steps.push({ do: 'eval' });
  }, /steps: a list using/);
  assert.deepEqual(validate(null), ['not a JSON object']);
});
test('manifest: inputs are checked and cannot change the address', () => {
  const m = new Manifest(M()),
    f = (i, n = 'set-price') => m.fill(n, i);
  assert.deepEqual(f({ item: 'A1', price: '12' }).request, { method: 'PUT', path: '/api/price/A1', body: { price: 12 } });
  assert.deepEqual(f({ item: 'A1', price: 12 }).sends, ['PUT /api/price/A1']);
  assert.equal(f({ item: '../x?y', price: 12 }).request.path, '/api/price/..%2Fx%3Fy');
  assert.throws(() => f({ item: '..', price: 12 }), /cannot be used in an address/);
  assert.equal(f({ item: '*', price: 12 }).sends[0], 'PUT /api/price/%2A');
  for (const [i, re] of [
    [{ item: 'A1' }, /"price" is missing/],
    [{ item: 'A1', price: 501 }, /at most 500/],
    [{ item: 'A1', price: '1e9' }, /must be a number/],
    [{ item: 'A1', price: 5, x: 1 }, /unknown input "x"/],
    [{ item: 'A12345678901', price: 5 }, /longer than 10/],
  ])
    assert.throws(() => f(i), re);
  assert.throws(() => f({}, 'constructor'), /not declared/);
  assert.equal(f({ item: 'A1', price: 5 }, 'set-price-form').steps[0].value, S + '/item/A1');
});
test('manifest: request rules, never rules, pages', () => {
  const m = new Manifest({ ...M(), pages: ['/', '/item/*'] });
  assert.ok(covers('PUT /api/price/*', S, 'PUT', S + '/api/price/A1?x=1'));
  assert.ok(!covers('PUT /api/price/*', S, 'POST', S + '/api/price/A1'));
  assert.ok(!covers('* /api/*', S, 'PUT', 'https://evil.example/api/x'));
  assert.ok(!covers('PUT /api/price', S, 'PUT', S + '/api/price/A1'));
  assert.ok(covers('POST https://api.shop.example/v1/*', S, 'POST', 'https://api.shop.example/v1/a'));
  assert.equal(m.isNever('Close account'), 'close account');
  assert.equal(m.isNever('Close accounting tab'), undefined);
  assert.equal(m.isNever('', 'DELETE', S + '/api/x'), 'DELETE /api/*');
  assert.ok(m.isRead('POST', S + '/api/history'));
  assert.ok(covers('WS /live', S, 'WS', 'wss://shop.example/live'));
  assert.ok(!covers('WS /live', S, 'WS', 'wss://evil.example/live'));
  assert.ok(m.pageOk(S + '/item/A1'));
  assert.ok(!m.pageOk(S + '/admin'));
});
test('manifest: a broken or duplicate file stops Hands instead of loosening the rules', () => {
  const h = tmp();
  installManifest(h, M());
  assert.equal(loadManifests(h).length, 1);
  fs.writeFileSync(path.join(h, 'sites', 'z.json'), JSON.stringify(M()));
  assert.throws(() => loadManifests(h), /both for/);
  fs.writeFileSync(path.join(h, 'sites', 'z.json'), '{');
  assert.throws(() => loadManifests(h), /z\.json/);
});
test('CDP hatch: only listed commands, none that changes identity', async () => {
  const sent = [],
    h = new Hatch({
      send: async (m) => {
        sent.push(m);
        return {};
      },
    });
  await h.send('DOM.focus');
  for (const m of [
    'Emulation.setUserAgentOverride',
    'Network.setUserAgentOverride',
    'Network.setExtraHTTPHeaders',
    'Page.addScriptToEvaluateOnNewDocument',
    'Emulation.setTimezoneOverride',
    'Runtime.evaluate',
    'Network.getCookies',
    'Storage.getCookies',
  ])
    assert.throws(() => h.send(m), /not allowed/, m);
  assert.deepEqual(sent, ['DOM.focus']);
  // One exception, and only in its two exact forms: see the next test.
  const rest = WORKER_ALLOWED.filter((m) => m !== 'Network.emulateNetworkConditions');
  assert.equal(rest.length, WORKER_ALLOWED.length - 1);
  assert.ok(![...ALLOWED, ...rest].some((m) => /^(Emulation|Network|Storage|WebAuthn)\.|UserAgent|addScript|Cookie/.test(m)));
  assert.throws(() => ALLOWED.push('x'));
  assert.ok(!JSON.stringify(tools).match(/cdp/i), 'the model is never offered raw CDP');
});
test('of Chrome\'s network commands only "offline" and "online again" can be sent', () => {
  const sent = [],
    w = new Workers();
  w.ws = { readyState: 1, send: (x) => sent.push(JSON.parse(x)) };
  const h = new Hatch({ send: async (m) => sent.push(m) }),
    // Every one that Chrome has, from the list that comes with Playwright.
    list = fs.readFileSync(new URL('types/protocol.d.ts', import.meta.resolve('playwright-core/package.json')), 'utf8'),
    all = [...new Set([...list.matchAll(/"(Network\.\w+)": Network\.\w+Parameters/g)].map((m) => m[1]))],
    one = 'Network.emulateNetworkConditions';
  assert.ok(all.length > 30 && all.includes(one) && all.includes('Network.setExtraHTTPHeaders'), `${all.length} commands`);
  for (const m of all) {
    assert.throws(() => h.send(m, OFFLINE), /not allowed/, m);
    if (m !== one) for (const p of [undefined, {}, OFFLINE]) assert.throws(() => w.send(m, p, 'x'), /not allowed/, m);
  }
  for (const p of [
    undefined,
    {},
    { ...OFFLINE },
    { ...OFFLINE, latency: 100 },
    { ...ONLINE, downloadThroughput: 1000 },
    { ...ONLINE, connectionType: 'cellular3g' },
  ])
    assert.throws(() => w.send(one, p, 'x'), /not allowed/, JSON.stringify(p));
  assert.throws(() => (OFFLINE.latency = 5));
  for (const p of [undefined, { url: 'about:blank' }, { url: 'https://shop.example' }])
    assert.throws(() => w.send('Page.navigate', p, 'x'), /not allowed/);
  // Those that stop code for a moment, too: only in the places they are for.
  for (const [m, p] of [
    ['Debugger.setInstrumentationBreakpoint', { instrumentation: 'beforeScriptExecution' }],
    ['Debugger.setBreakpointByUrl', { url: 'https://shop.example/app.js', lineNumber: 0 }],
    ['Debugger.evaluateOnCallFrame', { callFrameId: '1', expression: 'document.cookie' }],
    ['DOMDebugger.setDOMBreakpoint', { nodeId: 1, type: 'subtree-modified' }],
    ['DOMDebugger.setDOMBreakpoint', { nodeId: 7, type: 'subtree-modified' }],
  ])
    assert.throws(() => w.send(m, p, 'x'), /not allowed/, m);
  assert.equal(sent.length, 0);
  for (const p of [OFFLINE, ONLINE]) w.send(one, p, 'x').catch(() => {});
  assert.deepEqual(
    sent.map((x) => [x.method, x.params]),
    [
      [one, { offline: true, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }],
      [one, { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }],
    ],
  );
  w.ws.readyState = 3;
});
test('CDP hatch: the guard blocks when the decision fails', async () => {
  const on = {},
    sent = [],
    h = new Hatch({
      on: (e, f) => {
        on[e] = f;
      },
      send: async (m) => {
        sent.push(m);
        return {};
      },
    });
  await h.guard(
    async () => {
      throw new Error('x');
    },
    () => {},
  );
  await on['Fetch.requestPaused']({ requestId: '1', request: { method: 'POST', url: S }, resourceType: 'XHR' });
  assert.equal(sent.at(-1), 'Fetch.failRequest');
  await on['Fetch.requestPaused']({ requestId: '2', request: { method: 'GET', url: S }, resourceType: 'XHR' });
  assert.equal(sent.at(-1), 'Fetch.continueRequest');
});
test('profiles: need a site, one task at a time, stale locks are cleared', () => {
  const h = tmp();
  assert.throws(() => addProfile(h, 'a', { sites: [] }), /at least one/);
  assert.throws(() => addProfile(h, '../a', { sites: [S] }), /profile name/);
  assert.throws(() => addProfile(h, 'a', { sites: [S], whoami: { url: 'https://other.example/', text: 'x' } }), /whoami/);
  const p = addProfile(h, 'a', { sites: [S] }),
    un = lockProfile(p);
  assert.throws(() => lockProfile(p), /already in use/);
  un();
  lockProfile(p)();
  fs.writeFileSync(path.join(p.dir, 'in-use'), '999999999');
  lockProfile(p)();
});
test('batch: parallel across accounts, one at a time inside each, same-site accounts refused, order kept', async () => {
  const h = tmp();
  for (const n of ['a', 'b', 'c']) addProfile(h, n, { sites: [`https://${n}.example`] });
  addProfile(h, 'a2', { sites: ['https://a.example'] });
  const jobs = ['a', 'b', 'a', 'c', 'b'].map((profile, i) => ({ profile, task: 't' + i }));
  let now = 0,
    max = 0;
  const busy = new Set();
  const r = await batch({
    home: h,
    jobs,
    parallel: 2,
    run: async ({ profile, task }) => {
      assert.ok(!busy.has(profile));
      busy.add(profile);
      max = Math.max(max, ++now);
      await sleep(10);
      now--;
      busy.delete(profile);
      return task;
    },
  });
  assert.deepEqual(r, ['t0', 't1', 't2', 't3', 't4']);
  assert.equal(max, 2);
  assert.throws(() => checkBatch(h, [{ profile: 'a' }, { profile: 'a2' }]), /several accounts on one site/);
  assert.throws(() => checkBatch(h, []), /jobs/);
  assert.deepEqual(await pool([1, 2, 3], 9, async (x) => x * 2), [2, 4, 6]);
});
test('tasks: inputs, answer rules, no silent repeat of a write', () => {
  const h = tmp();
  fs.mkdirSync(path.join(h, 'tasks'));
  const t = (risky) =>
    fs.writeFileSync(
      taskFile(h, 't'),
      JSON.stringify({ inputs: { name: 'old' }, steps: [{ do: 'fill', value: '{{name}}', risky }], answer: [{ label: 'a', find: 'x' }] }),
    );
  t(true);
  assert.throws(() => load(h, 't'), /missing input name/);
  assert.equal(load(h, 't', { name: 'a"b\\' }).steps[0].value, 'a"b\\');
  t(false);
  assert.equal(load(h, 't').steps[0].value, 'old');
  assert.throws(() => taskFile(h, '../x'), /task name/);
  assert.deepEqual(swap({ a: 'say "hi"' }, [['say "hi"', '{{q}}']]), { a: '{{q}}' });
  assert.deepEqual(
    applyRules([{ find: 'Price: (\\d+)' }, { find: 'row', count: true }, { find: 'b', within: 'x.*y' }], 'Price: 12\nrow\nrow'),
    ['12', '2', null],
  );
});
test('handover says what was already done', () => {
  const s = handover({
    ok: false,
    at: 3,
    of: 4,
    reason: 'no button named "Done"',
    done: ['click button "Create key"'],
    maybe: 'press Enter',
  });
  assert.match(s, /do NOT repeat: click button "Create key"/);
  assert.match(s, /May have taken effect: press Enter/);
  assert.match(handover({ ok: false, at: 1, of: 2, reason: 'x', done: [] }), /Nothing was changed/);
  assert.equal(handover({ ok: true }), '');
});
test('MCP: approval goes to the person; without a client that can ask, the answer is no', async () => {
  const go = async (caps, reply) => {
    const i = new PassThrough(),
      o = new PassThrough(),
      a = new Approver(),
      seen = [];
    serve({ session: null, home: tmp(), approver: a, input: i, output: o, onClose: () => {} });
    o.on('data', (d) => {
      for (const l of String(d).trim().split('\n')) {
        const m = JSON.parse(l);
        seen.push(m);
        if (m.method === 'elicitation/create') i.write(JSON.stringify({ id: m.id, result: reply }) + '\n');
      }
    });
    i.write(JSON.stringify({ id: 1, method: 'initialize', params: { capabilities: caps } }) + '\n');
    i.write(JSON.stringify({ id: 2, method: 'tools/call', params: { name: 'observe' } }) + '\n');
    await sleep(20);
    const r = await a.request({ site: S, what: 'x' });
    i.end();
    return { r, seen };
  };
  assert.equal((await go({ elicitation: {} }, { action: 'accept', content: { approve: true } })).r.ok, true);
  assert.equal((await go({ elicitation: {} }, { action: 'accept', content: {} })).r.ok, false);
  assert.equal((await go({ elicitation: {} }, { action: 'decline' })).r.ok, false);
  const n = await go({});
  assert.equal(n.r.ok, false);
  assert.match(n.seen[1].result.content[0].text, /no browser connected/);
});
test('no stealth or auto-approve switch in the source', () => {
  const d = new URL('../src/', import.meta.url);
  for (const f of [...fs.readdirSync(d).map((x) => new URL(x, d)), new URL('../bin/hands.mjs', import.meta.url)])
    assert.doesNotMatch(
      fs.readFileSync(f, 'utf8'),
      /AutomationControlled|navigator\.webdriver|setUserAgent|--user-agent|2captcha|anticaptcha|approve auto/i,
      String(f),
    );
});
test('the only script put in a page is the socket hold, and it touches nothing but WebSocket.send', () => {
  const d = new URL('../src/', import.meta.url),
    all = fs
      .readdirSync(d)
      .map((x) => fs.readFileSync(new URL(x, d), 'utf8'))
      .join('\n');
  assert.equal(all.match(/addInitScript/g).length, 1);
  assert.match(all, /addInitScript\(hook,/);
  const h = hook.toString();
  assert.doesNotMatch(h, /navigator|toString|webdriver|screen|canvas|userAgent/i);
  assert.deepEqual([...new Set(h.match(/\w+\.prototype\.\w+/g))], ['WebSocket.prototype.send']);
});
test('a word with a short number in it is a page, an id is not', () => {
  for (const p of ['/checkout-3ds', '/setup-2fa']) assert.equal(unclear(S + p), '', p);
  for (const p of ['/go/55', '/x/abc-123', '/go/a1b2c3d4']) assert.ok(unclear(S + p), p);
});
test('receipts: signed; edits, removals, a cut end, a new key and stripped signatures all show', () => {
  const mk = () => {
      const h = tmp();
      for (let i = 0; i < 6; i++) new Receipts(h, i < 3 ? 'a' : 'b').add({ do: 'click', target: 't' + i, url: S, done: true });
      return h;
    },
    f = (h) => path.join(h, 'receipts.jsonl'),
    edit = (h, fn) => {
      fs.writeFileSync(f(h), fn(fs.readFileSync(f(h), 'utf8').trim().split('\n')).join('\n') + '\n');
      return Receipts.read(h);
    };
  let r = Receipts.read(mk());
  assert.ok(r.intact && r.signed, r.problems.join());
  const rehash = (l) => {
    const { hash: _h, ...e } = JSON.parse(l);
    return JSON.stringify({ ...e, hash: hash(JSON.stringify({ ...e, sig: undefined })) });
  };
  for (const [name, fn] of [
    ['edit', (l) => l.with(2, l[2].replace('t2', 't9'))],
    ['edit with the hash redone', (l) => l.with(5, rehash(l[5].replace('t5', 't9')))],
    ['removed from the middle', (l) => l.toSpliced(2, 1)],
    ['end cut off', (l) => l.slice(0, 4)],
    ['swapped', (l) => [l[1], l[0], ...l.slice(2)]],
    ['emptied', () => []],
    [
      'signatures stripped',
      (l) =>
        l.map((x) => {
          const { sig: _s, ...e } = JSON.parse(x);
          return JSON.stringify(e);
        }),
    ],
  ])
    assert.equal(edit(mk(), fn).intact, false, name);
  let h = mk();
  fs.rmSync(path.join(h, 'receipts-head.json'));
  assert.equal(Receipts.read(h).intact, false);
  h = mk();
  fs.copyFileSync(path.join(mk(), 'receipts-key.pem'), path.join(h, 'receipts-key.pem'));
  assert.equal(Receipts.read(h).intact, false);
  assert.equal(fs.statSync(path.join(mk(), 'receipts-key.pem')).mode & 0o777, 0o600);
});
test('receipts: a shared run can be checked by others', () => {
  const h = tmp();
  for (let i = 0; i < 4; i++) new Receipts(h, i % 2 ? 'a' : 'b').add({ do: 'click', target: 't' + i, url: S, done: true });
  const o = JSON.parse(JSON.stringify(new Receipts(h, 'x').share('a'))),
    c = Receipts.check(o);
  assert.ok(c.ok, c.why);
  assert.equal(c.entries, 2);
  assert.ok(Receipts.markdown(h).includes(c.fingerprint));
  assert.doesNotMatch(JSON.stringify(o), /PRIVATE/);
  for (const fn of [
    (x) => {
      x.entries.pop();
    },
    (x) => {
      x.entries[0].target = 'z';
    },
    (x) => {
      x.run = 'b';
    },
    (x) => {
      x.sig = o.entries[0].sig;
    },
    (x) => {
      delete x.key;
    },
  ]) {
    const x = structuredClone(o);
    fn(x);
    assert.equal(Receipts.check(x).ok, false);
  }
  assert.equal(Receipts.check(null).ok, false);
  const other = tmp();
  new Receipts(other, 'a').add({ do: 'x' });
  assert.notEqual(Receipts.check(new Receipts(other, 'x').share()).fingerprint, c.fingerprint);
});
test('icons named after actions are not actions; addresses that act on something are', () => {
  for (const y of ['/icons/delete.svg', '/icons/save.svg?v=3', '/a/share.png?w=20', '/app.js']) assert.equal(actingAsset(S + y), '', y);
  for (const y of ['/item/4/delete', '/item/4/delete?id=4', '/delete.gif?id=5', '/x.gif?action=delete']) assert.ok(actingAsset(S + y), y);
  for (const y of ['/collect/click', '/api/analytics', '/rum', '/v1/metrics']) assert.ok(counter(S + y), y);
  for (const y of ['/api/close', '/api/track/5/delete', '/api/b/3', '/save']) assert.ok(!counter(S + y), y);
});
test('"Preload pages" is turned off in a profile of Hands, and the other settings stay', () => {
  const home = tmp(),
    p = addProfile(home, 'one', { sites: ['https://shop.example'] }),
    f = path.join(p.dir, 'chrome', 'Default', 'Preferences'),
    was = process.env.HANDS_CHROME;
  process.env.HANDS_CHROME = process.execPath; // no browser is needed here
  try {
    const start = () => openForUser(p);
    start();
    assert.equal(JSON.parse(fs.readFileSync(f, 'utf8')).net.network_prediction_options, 2);
    fs.writeFileSync(f, JSON.stringify({ a: 1, net: { b: 2, network_prediction_options: 0 } }));
    start();
    assert.deepEqual(JSON.parse(fs.readFileSync(f, 'utf8')), { a: 1, net: { b: 2, network_prediction_options: 2 } });
    fs.writeFileSync(f, '{ cut');
    assert.throws(start, /could not be read/);
    assert.equal(fs.readFileSync(f, 'utf8'), '{ cut');
  } finally {
    if (was === undefined) delete process.env.HANDS_CHROME;
    else process.env.HANDS_CHROME = was;
  }
});

test("Playwright's connection: what is new is let go only once it may start; the rest passes unchanged", async (t) => {
  const Real = globalThis.WebSocket,
    sent = [],
    got = [];
  let ws;
  globalThis.WebSocket = class {
    readyState = 1;
    constructor() {
      ws = this;
      queueMicrotask(() => this.onopen());
    }
    send(x) {
      sent.push(JSON.parse(x));
    }
    close() {
      this.onclose();
    }
  };
  t.after(() => (globalThis.WebSocket = Real));
  const may = {},
    r = await new Relay(({ id }) => new Promise((ok, no) => (may[id] = { ok, no }))).open('ws://x/');
  let left = 0;
  r.onmessage = (m) => got.push(m);
  r.onclose = () => left++;
  const attach = (id, type, waitingForDebugger = true) =>
      ws.onmessage({
        data: JSON.stringify({
          method: 'Target.attachedToTarget',
          params: { sessionId: 's' + id, waitingForDebugger, targetInfo: { targetId: id, type } },
        }),
      }),
    go = (id) => ({ id: 1, method: 'Runtime.runIfWaitingForDebugger', sessionId: 's' + id }),
    off = (id) => ({ id: 2, method: 'Target.detachFromTarget', params: { sessionId: 's' + id } }),
    out = () => sent.splice(0),
    tick = () => new Promise((ok) => setTimeout(ok));
  for (const type of ['page', 'worker', 'shared_worker']) {
    attach(type, type);
    r.send(go(type));
    r.send(off(type));
    r.send({ id: 3, method: 'Runtime.enable', sessionId: 's' + type });
    await tick();
    assert.deepEqual(out(), [{ id: 3, method: 'Runtime.enable', sessionId: 's' + type }], type);
    may[type].ok(true);
    await tick();
    assert.deepEqual(out(), [go(type), off(type)], type);
    r.send(go(type));
    assert.deepEqual(out(), [go(type)], 'it is not new any more');
  }
  // One that may not start is closed as it stands. Its caller gets an answer, also for what comes later.
  const closes = (id, m) =>
    id === 'worker-no'
      ? m.method === 'Runtime.evaluate' && m.params.expression === 'close()' && m.sessionId === 's' + id
      : m.method === 'Target.closeTarget' && m.params.targetId === id;
  for (const [id, type, end] of [
    ['no', 'shared_worker', (x) => x.ok(false)],
    ['odd', 'page', (x) => x.ok('yes')],
    ['error', 'page', (x) => x.no(new Error('invented'))],
    ['worker-no', 'worker', (x) => x.ok(false)],
    ['late', 'page', () => {}],
  ]) {
    r.limit = id === 'late' ? 50 : 40000;
    attach(id, type);
    got.length = 0;
    r.send(go(id));
    r.send(off(id));
    end(may[id]);
    await new Promise((ok) => setTimeout(ok, id === 'late' ? 120 : 5));
    const o = out();
    assert.equal(o.length, 1, id);
    assert.ok(closes(id, o[0]), id);
    assert.deepEqual(got.map((m) => [m.id, m.sessionId, !!m.error]), [[1, 's' + id, true], [2, undefined, true]], id); // prettier-ignore
    ws.onmessage({ data: JSON.stringify({ id: o[0].id, result: {} }) });
    r.send(go(id));
    may[id].ok(true);
    await tick();
    assert.deepEqual([out(), got.length], [[], 3], `${id}: a later yes changes nothing`);
  }
  // One that has closed: what waited for it is answered, and never sent.
  attach('gone', 'page');
  got.length = 0;
  r.send(go('gone'));
  r.send(off('gone'));
  ws.onmessage({ data: JSON.stringify({ method: 'Target.detachedFromTarget', params: { sessionId: 'sgone' } }) });
  assert.deepEqual(got.map((m) => m.id), [1, 2, undefined]); // prettier-ignore
  may.gone.ok(true);
  await tick();
  assert.deepEqual(out(), []);
  got.length = 0;
  // Those that already run. And a service worker: Chrome answers nobody for it before pages have left it, so only its start is held.
  attach('old', 'page', false);
  attach('sw', 'service_worker');
  for (const id of ['old', 'sw']) r.send(go(id));
  r.send(off('sw'));
  await tick();
  assert.deepEqual(out(), [go('old'), off('sw')]);
  may.sw.ok(true);
  await tick();
  assert.deepEqual(out(), [go('sw')]);
  assert.equal(got.length, 2);
  r.close();
  assert.equal(left, 1);
  r.send(go('old'));
});

/** Chrome's side of the guard's connection, made up. hold(m): this one gets no answer yet. says(m): what Chrome answers instead, if anything.
 *  wide: is a saved login on a page? */
async function guardWith(t, hold, says = () => undefined, wide = true) {
  const Real = globalThis.WebSocket,
    sent = [],
    held = [];
  let ws;
  globalThis.WebSocket = class {
    readyState = 1;
    constructor() {
      ws = this;
      queueMicrotask(() => this.onopen());
    }
    send(x) {
      const m = JSON.parse(x);
      sent.push(m);
      if (hold(m)) held.push(m);
      else this.answer(m);
    }
    answer(m, error) {
      const other = error ? undefined : says(m);
      if (other) return void queueMicrotask(() => this.onmessage({ data: JSON.stringify({ id: m.id, ...other }) }));
      const result = {
        'Runtime.evaluate': { result: { value: true } },
        'DOM.getDocument': { root: { nodeId: 1 } },
        'Target.getTargets': { targetInfos: [] },
      };
      queueMicrotask(() =>
        this.onmessage({ data: JSON.stringify(error ? { id: m.id, error } : { id: m.id, result: result[m.method] || {} }) }),
      );
    }
    close() {
      this.readyState = 3;
      this.onclose();
    }
  };
  t.after(() => (globalThis.WebSocket = Real));
  const lost = [],
    w = await Workers.open('ws://x/', async () => true, () => {}, undefined, undefined, undefined, (ids) => lost.push(ids)); // prettier-ignore
  if (wide) await w.wide();
  const news = (method, params, sessionId) => ws.onmessage({ data: JSON.stringify({ method, params, sessionId }) });
  return {
    w, ws, sent, held, lost,
    comes: (sessionId, targetId, type, by) => news('Target.attachedToTarget', { sessionId, waitingForDebugger: true, targetInfo: { targetId, type, url: 'https://shop.example/' } }, by),
    leaves: (sessionId) => news('Target.detachedFromTarget', { sessionId }),
    started: (sid) => sent.some((m) => m.method === 'Runtime.runIfWaitingForDebugger' && m.sessionId === sid),
  }; // prettier-ignore
}
const soon = (p, ms = 300) => Promise.race([p, sleep(ms).then(() => 'waiting')]);
test('the guard: when its connection ends, nothing that waits may start; when Hands leaves, everything may', async (t) => {
  for (const type of ['page', 'worker', 'shared_worker'])
    for (const [when, end, may] of [
      ['lost', (g) => g.ws.close(), false],
      ['left', (g) => g.w.close(), true],
    ]) {
      const what = `${type}, ${when}`;
      const g = await guardWith(t, (m) => m.sessionId === 's1' && ['Runtime.addBinding', 'Debugger.enable'].includes(m.method));
      g.comes('s1', 'a', type);
      const seen = g.w.may({ id: 'a', type, url: 'https://shop.example/' }),
        unseen = g.w.may({ id: 'b', type, url: 'https://shop.example/' });
      assert.equal(await soon(Promise.race([seen, unseen]), 50), 'waiting', what);
      end(g);
      assert.deepEqual([await soon(seen, 3000), await soon(unseen, 3000)], [may, may], what);
      assert.equal(await soon(g.w.may({ id: 'c', type, url: 'https://shop.example/' })), may, `${what}: one that comes later`);
      assert.deepEqual(g.lost, may ? [] : [type === 'page' ? ['a'] : []], what);
    }
});
test("a tab that starts before its whole guard is there: Playwright's connection keeps it offline and halts it until then, or until it is closed", async (t) => {
  // What the guard answers: started early, and then the whole guard comes, does not come, or its connection ends.
  for (const how of ['comes', 'fails', 'ends']) {
    const g = await guardWith(t, (m) => m.sessionId === 's1' && m.method === 'Fetch.enable');
    g.comes('s1', 'a', 'page');
    const may = await soon(g.w.may({ id: 'a', type: 'page', url: '' }));
    assert.equal(typeof may.until?.then, 'function', how);
    assert.equal(await soon(may.until, 50), 'waiting', how);
    may.goes();
    if (how === 'ends') g.ws.close();
    else g.ws.answer(g.held[0], how === 'fails' ? { message: 'invented' } : undefined);
    assert.equal(await soon(may.until, 3000), how === 'comes', how);
    if (how === 'ends') assert.deepEqual(g.lost, [['a']]);
    g.w.close();
  }
  // What the relay does with it.
  const Real = globalThis.WebSocket,
    tick = () => new Promise((ok) => setTimeout(ok, 5));
  t.after(() => (globalThis.WebSocket = Real));
  for (const [how, refused] of [
    ['comes'],
    ['fails'],
    ['fails', 'Debugger.enable'],
    ['fails', 'Runtime.evaluate'],
    ['fails', 'Network.emulateNetworkConditions'],
  ]) {
    const sent = [],
      what = `${how}, ${refused}`;
    let ws, whole;
    globalThis.WebSocket = class {
      readyState = 1;
      constructor() {
        ws = this;
        queueMicrotask(() => this.onopen());
      }
      send(x) {
        const m = JSON.parse(x);
        sent.push(m);
        const r = m.method === refused ? { error: { message: 'invented' } } : { result: { result: { value: true } } };
        if (m.id > 1000) queueMicrotask(() => this.onmessage({ data: JSON.stringify({ id: m.id, ...r }) }));
      }
      close() {}
    };
    const until = new Promise((ok) => (whole = ok)),
      r = await new Relay(async () => ({ until, held: Promise.resolve(true), goes() {} }), {
        brace: BRACE,
        frames: BRACE_FRAMES,
        unbrace: UNBRACE,
      }).open('ws://x/'),
      out = () => sent.splice(0).map((m) => (m.params?.offline === undefined ? m.method : m.params.offline ? 'offline' : 'online'));
    ws.onmessage({
      data: JSON.stringify({
        method: 'Target.attachedToTarget',
        params: { sessionId: 's', waitingForDebugger: true, targetInfo: { targetId: 'a', type: 'page' } },
      }),
    });
    r.send({ id: 1, method: 'Runtime.runIfWaitingForDebugger', sessionId: 's' });
    await tick();
    const on = ['offline', 'Debugger.enable', 'Runtime.evaluate'];
    if (refused) {
      assert.deepEqual(out(), on, `${what}: it does not start without them`);
      whole(false);
      await tick();
      assert.deepEqual(out(), ['Target.closeTarget'], what);
      continue;
    }
    assert.deepEqual(out(), [...on, 'Debugger.setBreakpointByUrl', 'Runtime.runIfWaitingForDebugger'], what);
    whole(how === 'comes');
    await tick();
    assert.deepEqual(out(), how === 'comes' ? ['online', 'Debugger.disable'] : [], what);
    if (how === 'comes') continue;
    await r.end('a');
    await tick();
    assert.deepEqual(out(), ['Page.navigate', 'Target.closeTarget'], `${what}: emptied, and closed while they are still on`);
  }
});
test('the guard: a worker seen through two connections starts only with a guard on one that is still there', async (t) => {
  for (const type of ['shared_worker', 'service_worker'])
    for (const first of ['fails', 'is refused as gone']) {
      const what = `${type}, the first ${first}`,
        g = await guardWith(
          t,
          (m) => m.method === 'Runtime.addBinding' || (m.method === 'Runtime.runIfWaitingForDebugger' && m.sessionId === 's1'),
        );
      g.comes('s1', 'a', type);
      g.comes('s2', 'a', type);
      const may = g.w.may({ id: 'a', type, url: 'https://shop.example/' });
      // The first one ends before its guard is in place.
      g.leaves('s1');
      for (const m of g.held.splice(0))
        if (m.sessionId === 's1') g.ws.answer(m, first === 'fails' ? { message: 'Session with given id not found.' } : undefined);
      assert.equal(await soon(may), 'waiting', what);
      assert.ok(!g.started('s1') && !g.started('s2'), `${what}: nothing is let go`);
      const own =
        g.held.find((m) => m.sessionId === 's2' && m.method === 'Runtime.addBinding') ??
        g.sent.find((m) => m.sessionId === 's2' && m.method === 'Runtime.addBinding');
      assert.ok(own, `${what}: the second one sets up its own guard`);
      g.ws.answer(own);
      assert.equal(await soon(may), true, what);
      assert.ok(g.started('s2') && !g.started('s1'), `${what}: then it starts`);
      g.w.close();
    }
  // And where the second one's own guard fails, it never starts.
  const g = await guardWith(t, (m) => m.method === 'Runtime.addBinding');
  g.comes('s1', 'a', 'shared_worker');
  g.comes('s2', 'a', 'shared_worker');
  g.leaves('s1');
  await sleep(20);
  g.ws.answer(
    g.held.find((m) => m.sessionId === 's2'),
    { message: 'invented' },
  );
  assert.equal(await soon(g.w.may({ id: 'a', type: 'shared_worker', url: 'https://shop.example/' })), false);
  assert.ok(!g.started('s1') && !g.started('s2'));
  g.w.close();
});

/** Chrome answers each of these, and none of them says that this part of a worker's guard is there. */
const UNSURE = {
  'the hold on its sockets threw': [
    'Runtime.evaluate',
    { result: { result: { type: 'object', subtype: 'error' }, exceptionDetails: { exceptionId: 1, text: 'Uncaught' } } },
  ],
  'it threw, and yet there is a true': [
    'Runtime.evaluate',
    { result: { result: { type: 'boolean', value: true }, exceptionDetails: { exceptionId: 1, text: 'Uncaught' } } },
  ],
  'no value': ['Runtime.evaluate', { result: { result: { type: 'undefined' } } }],
  'an empty answer': ['Runtime.evaluate', { result: {} }],
  'the hold says no': ['Runtime.evaluate', { result: { result: { type: 'boolean', value: false } } }],
  'something else than true': ['Runtime.evaluate', { result: { result: { type: 'string', value: 'true' } } }],
  'its own workers cannot be held': ['Target.setAutoAttach', { error: { message: 'invented' } }],
  'its requests cannot be held': ['Fetch.enable', { error: { message: 'invented' } }],
};
test('the guard: a worker starts only if Chrome says of every part of its guard that it is there', async (t) => {
  const url = 'https://shop.example/',
    set = (m) => m.method === 'Runtime.evaluate' && m.params.expression.includes('hands-hold.js'),
    odd =
      (sid, [method, answer]) =>
      (m) =>
        m.sessionId === sid && m.method === method && (method !== 'Runtime.evaluate' || set(m)) ? answer : undefined;
  for (const type of ['worker', 'shared_worker', 'service_worker'])
    for (const wide of [true, false])
      for (const [k, x] of [...Object.entries(UNSURE), ['all of it is there', ['none']]]) {
        const good = x[0] === 'none',
          what = `${type}, ${wide ? 'a' : 'no'} saved login, ${k}`;
        // The connection that comes first.
        let g = await guardWith(t, () => false, odd('s1', x), wide);
        g.comes('s1', 'a', type);
        assert.equal(await soon(g.w.may({ id: 'a', type, url })), good, what);
        assert.equal(g.started('s1'), good, what);
        // And no saved login is typed while such a worker is there.
        if (!good) await assert.rejects(g.w.wide(), /could not be watched/, what);
        g.w.close();
        if (type === 'worker') continue;
        // The one that takes over from it: its own guard counts, whatever was said of the first one.
        g = await guardWith(t, (m) => m.sessionId === 's1' && m.method === 'Runtime.addBinding', odd('s2', x), wide);
        g.comes('s1', 'a', type);
        g.comes('s2', 'a', type);
        const may = g.w.may({ id: 'a', type, url });
        assert.equal(await soon(may, 20), 'waiting', what);
        g.leaves('s1');
        g.ws.answer(g.held[0], { message: 'Session with given id not found.' });
        assert.equal(await soon(may), good, `${what}: the second connection`);
        assert.equal(g.started('s2'), good, `${what}: the second connection`);
        assert.ok(!g.started('s1'), what);
        g.w.close();
      }
  // No answer at all is not a yes either.
  const g = await guardWith(t, set);
  g.comes('s1', 'a', 'shared_worker');
  assert.equal(await soon(g.w.may({ id: 'a', type: 'shared_worker', url })), 'waiting');
  assert.ok(!g.started('s1'));
  g.w.close();
});
test("the guard: a page's own worker has no hold on requests of its own only where Chrome does not know that command", async (t) => {
  for (const [message, may] of [
    ["'Fetch.enable' wasn't found", true],
    ['Internal error', false],
  ]) {
    const g = await guardWith(
      t,
      () => false,
      (m) =>
        m.sessionId === 's1' && m.method === 'Fetch.enable'
          ? { error: { message } }
          : m.method === 'Target.attachToTarget'
            ? { result: { sessionId: 'page' } }
            : undefined,
    );
    await g.w.page('p');
    g.comes('s1', 'a', 'worker', 'page');
    assert.equal(await soon(g.w.may({ id: 'a', type: 'worker', url: 'https://shop.example/' })), may, message);
    assert.equal(g.started('s1'), may, message);
    g.w.close();
  }
});
test('the hold on socket messages says yes only if it is there', () => {
  const run = (WebSocket) => vm.runInNewContext(`(${hook})({ BINDING: 'b', KEY: 'k', hold: 1 })`, { WebSocket });
  class Open {}
  Open.prototype.send = () => {};
  assert.equal(run(Open), true);
  class Locked {}
  Locked.prototype.send = () => {};
  Object.freeze(Locked.prototype);
  assert.equal(run(Locked), false);
  assert.equal(run(undefined), true, 'nothing to hold');
});
/** A place where scripts run, as Chrome has one for each page and worker. */
const realm = () => {
  const c = vm.createContext({ setTimeout });
  vm.runInContext('globalThis.WebSocket = class WebSocket { send() {} }', c);
  return c;
};
/** What a script there can do to the hold after it was confirmed, and whether it is still there then. */
const LATER = {
  nothing: ['', true],
  'the constructor is wrapped': ['WebSocket = new Proxy(WebSocket, {})', true],
  'a class built on it': ['WebSocket = class extends WebSocket { send(d) { super.send(d) } }', true],
  'another function': ['WebSocket.prototype.send = function () {}', false],
  'a function around it': ['{ const f = WebSocket.prototype.send; WebSocket.prototype.send = function (d) { f.call(this, d) } }', false],
  'it is deleted': ['delete WebSocket.prototype.send', false],
  'a getter that gives it': [
    "{ const f = WebSocket.prototype.send; Object.defineProperty(WebSocket.prototype, 'send', { get: () => f }) }",
    false,
  ],
  'another class': ['WebSocket = class { send() {} }', false],
  'another function, and no class any more': ['WebSocket.prototype.send = function () {}; delete globalThis.WebSocket', false],
};
test('the hold on socket messages is looked at again at every call', () => {
  for (const [what, [js, there]] of Object.entries(LATER)) {
    const c = realm(),
      ask = (hold) => vm.runInContext(`(${hook})({ BINDING: 'b', KEY: 'k', hold: ${hold} })`, c);
    assert.deepEqual([ask(0), ask(1000)], [true, true], what);
    vm.runInContext(js, c);
    assert.deepEqual([ask(0), ask(1000)], [there, there], what);
  }
  // Put back, it is there again: the answer is about now.
  const c = realm(),
    ask = () => vm.runInContext(`(${hook})({ BINDING: 'b', KEY: 'k', hold: 0 })`, c);
  ask();
  vm.runInContext('was = WebSocket.prototype.send; WebSocket.prototype.send = () => {}', c);
  assert.equal(ask(), false);
  vm.runInContext('WebSocket.prototype.send = was', c);
  assert.equal(ask(), true);
});
test('the guard: neither a renewal nor another connection to the same worker relies on an earlier yes', async (t) => {
  for (const type of ['shared_worker', 'service_worker'])
    for (const [k, [js, there]] of Object.entries(LATER))
      for (const how of ['renewed', 'another connection']) {
        const what = `${type}, ${k}, ${how}`,
          c = realm(), // one worker, whichever connection asks
          asked = [],
          g = await guardWith(
            t,
            () => false,
            (m) => {
              if (m.method !== 'Runtime.evaluate' || !m.params.expression.includes('hands-hold.js')) return;
              const value = vm.runInContext(m.params.expression, c);
              asked.push([m.sessionId, value]);
              return { result: { result: { type: typeof value, value } } };
            },
          );
        g.comes('s1', 'a', type);
        g.comes('s2', 'a', type);
        assert.equal(await soon(g.w.may({ id: 'a', type, url: 'https://shop.example/' })), true, what);
        await g.w.hold(1000, true);
        vm.runInContext(js, c);
        if (how === 'another connection') {
          g.leaves('s1');
          assert.equal(await soon(g.w.may({ id: 'a', type, url: 'https://shop.example/' })), there, what);
          assert.deepEqual(asked.at(-1), ['s2', there], `${what}: it asked for itself`);
          await (there ? g.w.wide() : assert.rejects(g.w.wide(), /could not be watched/, what));
        }
        await (there ? g.w.hold(1000, true) : assert.rejects(g.w.hold(1000, true), /could not be watched/, what));
        g.w.close();
      }
});

test('a sign-in goes on only in the document that sending its own form led to', () => {
  const S1 = 'https://shop.example',
    form = (url) => ['asks', { reason: 'formSubmissionPost', url }],
    script = (url) => ['asks', { reason: 'scriptInitiated', url }],
    goes = (url, loaderId) => ['goes', { url, loaderId }];
  for (const [what, sent, news, now, want] of [
    ['its form', S1 + '/next', [form(S1 + '/next'), goes(S1 + '/next', 'a')], 'a', true],
    ['its form, and a move inside the page', S1 + '/next', [script(S1 + '/#x'), form(S1 + '/next'), goes(S1 + '/next', 'a')], 'a', true],
    ['no form was sent', '', [form(S1 + '/next'), goes(S1 + '/next', 'a')], 'a', false],
    [
      'its form led nowhere, then a script',
      S1 + '/next',
      [form(S1 + '/next'), goes(S1 + '/next', 'a'), script(S1 + '/b'), goes(S1 + '/b', 'b')],
      'b',
      false,
    ],
    [
      'its form led nowhere, then the same form by script',
      S1 + '/next',
      [form(S1 + '/next'), goes(S1 + '/next', 'a'), form(S1 + '/next'), goes(S1 + '/next', 'b')],
      'b',
      false,
    ],
    ['its form led nowhere, then back', S1 + '/next', [form(S1 + '/next'), goes(S1 + '/next', 'a'), goes(S1 + '/old', 'b')], 'b', false],
    ['another form', S1 + '/next', [form(S1 + '/other'), goes(S1 + '/other', 'a')], 'a', false],
    ['a script at the same time', S1 + '/next', [form(S1 + '/next'), script(S1 + '/b'), goes(S1 + '/b', 'a')], 'a', false],
    ['a script to the same address', S1 + '/next', [script(S1 + '/next'), goes(S1 + '/next', 'a')], 'a', false],
    ['Chrome does not tell', S1 + '/next', [], 'a', false],
  ]) {
    const page = {},
      n = new Next(page, S1, () => {});
    if (sent) Next.said(page, { name: 'handsNewField', payload: `${n.n} sent ${sent}` });
    for (const [m, e] of news) Next[m](page, e);
    assert.equal(n.led(now), want, what);
  }
});
test('rules: a passkey and a sent code are for the user, and ordinary shop words are not taken for them', () => {
  for (const s of [
    'Sign in with a passkey',
    'Use your security key',
    'Continue with Touch ID',
    'Verify with Windows Hello',
    'Pay with Face ID',
    'Use fingerprint',
    'Face ID',
    'Try another way: security key',
    'Passkeys',
  ])
    assert.match(s, PASSKEY);
  for (const s of [
    'Magic Keyboard with Touch ID',
    'Security Key NFC by Example',
    'Add Security Key NFC to cart',
    'Fingerprint door lock',
    'Continue shopping',
  ])
    assert.doesNotMatch(s, PASSKEY);
  for (const s of [
    'Verification code',
    'Enter the 6-digit code',
    '6-digit security code',
    'One-time password',
    'One-time passcode',
    'OTP',
    'SMS code',
    'Confirmation code',
    'Code from your authenticator app',
    'Enter the code we sent you',
  ])
    assert.match(s, SENT_CODE);
  for (const s of [
    '3-digit security code',
    'Security code',
    'Discount code',
    'Promo code',
    'Postal code',
    '5-digit zip code',
    'Country code',
    'Text message',
  ])
    assert.doesNotMatch(s, SENT_CODE);
});
