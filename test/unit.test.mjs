// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import {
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
import { addProfile, batch, checkBatch, lockProfile, pool } from '../src/profiles.mjs';
import { applyRules, handover, load, swap, taskFile } from '../src/tasks.mjs';
import { serve, tools } from '../src/server.mjs';
import { hook } from '../src/sockets.mjs';
import { WORKER_ALLOWED } from '../src/workers.mjs';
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
  assert.ok(![...ALLOWED, ...WORKER_ALLOWED].some((m) => /^(Emulation|Network|Storage|WebAuthn)\.|UserAgent|addScript|Cookie/.test(m)));
  assert.throws(() => ALLOWED.push('x'));
  assert.ok(!JSON.stringify(tools).match(/cdp/i), 'the model is never offered raw CDP');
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
