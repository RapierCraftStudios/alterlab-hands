// SPDX-License-Identifier: Apache-2.0
// One test or more for each finding of the outside review of 24 December 2026 that needs a browser. The name starts with the
// finding's number. Invented logins, made-up sites.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { chromium } from 'playwright-core';
import { stage } from '../examples/run.mjs';
import { FAKE } from '../examples/site.mjs';
import { Approver, Receipts, Session, replay, save } from '../src/index.mjs';
import { saved } from './stored.mjs';
import { TRAP, traps } from './trap-site.mjs';
let g, t;
before(async () => {
  [g, t] = await Promise.all([stage(), traps()]);
});
after(async () => {
  t?.close();
  await g?.stop();
});
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-rb-')),
  T = (n, f) => test(n, { timeout: 120000 }, f);
const refs = (v) => Object.fromEntries(['username', 'password', 'totp_seed'].filter((k) => v[k]).map((k) => [k, 'pass=web/' + k]));
/** A session with a saved login. The password manager is a stand-in. */
async function open({ origin = t.url, values = TRAP, ask = async () => true } = {}) {
  const home = tmp(),
    store = await saved(home, { name: 'mine', origin, values, sources: refs(values), read: async (x, { kind }) => values[kind] }),
    asked = [];
  const s = new Session({
    cdp: g.cdp,
    credentials: store,
    receipts: new Receipts(home, 'review'),
    approver: new Approver(async (q) => {
      asked.push(q);
      return ask(q, s);
    }),
  });
  t.log.length = t.seen.length = 0;
  g.site.reset();
  await s.connect();
  return { s, store, home, asked, end: () => s.close() };
}
const go = (p, o = t.url) => ({ do: 'goto', value: o + p }),
  fill = (name, field, x = {}) => ({ do: 'fill', name, credential: 'mine', field, ...x }),
  user = fill('Username', 'username'),
  pass = fill('Password', 'password'),
  sign = { do: 'click', name: 'Sign in' },
  has = (l, v) => l.some((x) => x.all.includes(v) || decodeURIComponent(x.all.replace(/\+/g, ' ')).includes(v));
/** The other site must never see the password, whatever happened. */
const kept = (why) =>
  assert.ok(
    !has(
      t.seen.filter((x) => x.host === 'localhost'),
      TRAP.password,
    ),
    `${why}: ${JSON.stringify(t.log).slice(0, 2000)}`,
  );
/** Any 6 characters in a row of the value, or of its base64 form. */
const PART = new RegExp(
  [FAKE.password, Buffer.from(FAKE.password).toString('base64')]
    .flatMap((v) => Array.from({ length: v.length - 5 }, (_, i) => v.slice(i, i + 6).replace(/[^\w]/g, '\\$&')))
    .join('|'),
);

// ----- C1 -----
async function shown(f) {
  const o = await open({ origin: g.site.url, values: FAKE });
  try {
    const out = await o.s.act({
      steps: [go('/login-leaky', g.site.url), user, pass, sign, { do: 'wait', value: 'Welcome back' }],
    });
    assert.match(out, /#5/, out);
    await f(o.s, o);
  } finally {
    await o.end();
  }
}
const add = (s, html) => s.page.evaluate((h) => document.querySelector('main').insertAdjacentHTML('beforeend', h), html);
T('C1: answer rules never see a part of the password, in save or in run', () =>
  shown(async (s, { home }) => {
    const a = {
      task: 'leak',
      steps: [1, 2, 3, 4, 5],
      answer: [
        { label: 'start', find: 'password is (.{6})' },
        { label: 'end', find: 'password is .*?(.{6}), also' },
        { label: 'inner', find: '(Welcome.*)', within: 'Welcome.{30}' },
        { label: 'count', find: 'is fake-P', count: true },
      ],
    };
    const o = await save(s, home, a);
    assert.doesNotMatch(o, PART);
    assert.match(o, /count: 0/);
    const r = await replay(s, home, 'leak');
    assert.ok(r.ok, JSON.stringify(r));
    assert.doesNotMatch(JSON.stringify(r), PART);
    assert.equal(r.answer.count, '0');
  }),
);
T('C1: waiting, searching and clicking by name do not confirm a guess', () =>
  shown(async (s) => {
    const o = await s.act({ steps: [{ do: 'wait', value: 'password is fake-P', gone: true }] });
    assert.match(o, /^ok: #6 wait/, o);
    assert.match(await s.observe({ query: 'fake-P' }), /\(0 of/);
    assert.match(await s.observe({ query: 'fake-P', text: true }), /\(0 of/);
    await add(s, `<button type=button>Copy ${FAKE.password}</button>`);
    const right = await s.act({ steps: [{ do: 'click', name: 'Copy fake-P' }] }),
      wrong = await s.act({ steps: [{ do: 'click', name: 'Copy other' }] });
    assert.match(right, /no element named/);
    assert.match(wrong, /no element named/);
  }),
);
T('C1: text that is cut to length does not show the first part', () =>
  shown(async (s) => {
    // Every place where text is cut (400, 120 and 200 characters), with six or more characters of the password before the cut.
    const cuts = Array.from({ length: FAKE.password.length - 5 }, (_, i) => i + 7);
    for (const n of cuts)
      await add(
        s,
        `<p>${'x'.repeat(400 - n)} ${FAKE.password} and more</p><button type=button>${'y'.repeat(120 - n)} ${FAKE.password}</button>`,
      );
    for (const a of [{}, { full: true }, { text: true }, { query: 'xxx|yyy' }]) assert.doesNotMatch(await s.observe(a), PART);
    for (const n of cuts) {
      s.page.evaluate(([v, n]) => alert('z'.repeat(200 - n) + ' ' + v), [FAKE.password, n]).catch(() => {});
      await new Promise((r) => setTimeout(r, 150));
      const o = await s.observe();
      assert.match(o, /alert dialog "zzz/);
      assert.doesNotMatch(o, PART);
    }
  }),
);
T('C1: the username is masked too, in fields and in text, but not inside longer words', () =>
  shown(async (s, { home }) => {
    await add(s, `<p>Signed in as ${FAKE.username}.</p><p>DEMO account</p><p>A demonstration</p>`);
    for (const a of [{}, { full: true }, { text: true }]) {
      const o = await s.observe(a);
      assert.doesNotMatch(o, /\bdemo\b/i);
      assert.match(o, /demonstration/);
    }
    const r = await save(s, home, { task: 'who', steps: [1], answer: [{ label: 'who', find: 'Signed in as (\\w+)?' }] });
    assert.doesNotMatch(r, /\bdemo\b/);
  }),
);

// ----- C2 -----
const trap = (name, f, o) =>
  T(name, async () => {
    const x = await open(o);
    let bad;
    try {
      await f(x.s, x).catch((e) => (bad = e));
      kept('the other site got the password'); // whatever else went wrong
      if (bad) throw bad;
    } finally {
      await x.end();
    }
  });
trap('C2: an honest form still works, by button and by Enter', async (s, { asked, store }) => {
  let o = await s.act({ steps: [go('/plain'), user, pass, sign, { do: 'wait', value: 'Signed in' }] });
  assert.match(o, /#5/, o);
  assert.ok(has(t.log, TRAP.password));
  assert.equal(asked.length, 1);
  o = await s.act({ steps: [go('/plain'), user, { ...pass, submit: true }, { do: 'wait', value: 'Signed in' }] });
  assert.match(o, /#9/, o);
  assert.equal(t.log.filter((x) => x.path === '/in').length, 2);
  assert.equal(asked.length, 2);
  assert.equal(store.get('mine').use_count, 2);
});
trap('C2: username and password on two pages are one sign-in', async (s, { asked }) => {
  const o = await s.act({ steps: [go('/two-steps'), user, { do: 'click', name: 'Next' }, pass, sign, { do: 'wait', value: 'Signed in' }] });
  assert.match(o, /#6/, o);
  assert.equal(asked.length, 1);
});
for (const [p, why] of [
  ['/https-elsewhere', 'a form for another site'],
  ['/submitter', 'a button with its own address'],
  ['/window', 'a form that opens a new window'],
  ['/box', 'a page in a sandbox that fakes its origin'],
])
  trap(`C2: refused with no question: ${why}`, async (s, { asked }) => {
    const o = await s.act({ steps: [go(p), pass] });
    assert.match(o, /step 2 .*stopped/, o);
    assert.equal(asked.length, 0);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '');
  });
trap('C2: refused in a sandboxed frame of the same site', async (s, { asked }) => {
  const o = await s.act({ steps: [go('/box-frame'), pass] });
  assert.match(o, /step 2 .*stopped/, o);
  assert.equal(asked.length, 0);
  assert.equal(await s.page.frameLocator('iframe').getByLabel('Password').inputValue(), '');
});
trap('C2: the form changes its address after the password is typed', async (s) => {
  for (const p of [pass, { ...pass, submit: true }]) {
    const o = await s.act({ steps: [go('/swap-on-type'), user, p, sign] });
    assert.match(o, /ok: .*fill\n?.*step 3 \(fill Password\).*the page changed/s, o);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '', 'taken out again');
  }
  assert.ok(!t.seen.some((x) => x.path === '/in'), 'nothing was sent');
});
trap('C2: the form changes its address while the button is pressed', async (s) => {
  const o = await s.act({ steps: [go('/swap-on-press'), user, pass, sign] });
  assert.match(o, /localhost/, o);
});
trap(
  'C2: the form changes while the question is open',
  async (s) => {
    const o = await s.act({ steps: [go('/plain'), pass] });
    assert.match(o, /step 2 /, o);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '');
  },
  {
    ask: async (q, s) => {
      await s.page.evaluate(() => {
        document.querySelector('form').action = '/other';
      });
      return true;
    },
  },
);
trap('C2: a sign-in button of another form does not inherit the approval', async (s) => {
  const o = await s.act({ steps: [go('/other-form'), pass, sign] });
  assert.match(o, /step 3 .*for the user/, o);
  assert.equal(t.log.length, 0);
});
trap('C2: a redirect that repeats the login elsewhere is blocked', async (s) => {
  const o = await s.act({ steps: [go('/hop'), user, pass, sign] });
  const first = t.seen.filter((x) => x.path === '/hop-now');
  assert.equal(first.length, 1, 'the real site got it');
  assert.ok(first[0].host === '127.0.0.1' && first[0].method === 'POST' && has(first, TRAP.password));
  assert.match(o, /tried to send POST http:\/\/localhost:\d+\/in\. It was blocked: it carries your saved password/, o);
  assert.ok(!t.seen.some((x) => x.host === 'localhost'), 'the other site got nothing at all: ' + JSON.stringify(t.seen));
});
trap('C2: a script that sends the login elsewhere is blocked', async (s) => {
  assert.match(await s.act({ steps: [go('/script-out'), pass, sign] }), /localhost.* It was blocked/);
});
trap('C2: an image address that carries the login is blocked', async (s) => {
  assert.match(await s.act({ steps: [go('/image-out'), pass, sign] }), /localhost.* It was blocked/);
});
for (const [p, why] of [
  ['/late-window', 'a form that turns to another site in a new window as the button is pressed'],
  ['/late-open', 'a new window whose address carries the login'],
  ['/style-out', 'a style sheet address that carries the login'],
  ['/socket-out', 'a socket message that carries the login'],
])
  trap(`C2: blocked on the way out: ${why}`, async (s) => {
    const o = await s.act({ steps: [go(p), { do: 'wait', value: 'Sign in' }, pass, sign] });
    assert.match(o, /#3 fill/, o);
    await new Promise((r) => setTimeout(r, 1000));
    assert.match(
      o + (await s.observe()),
      /(tried to send (GET|POST|WS) http:\/\/localhost[^ ]*( \(blocked|\. It was blocked)|localhost.*blocked)/,
      'it was tried, and blocked',
    );
  });
trap('C2: refused with no question: a form whose real address hides behind a field named action', async (s, { asked }) => {
  const o = await s.act({ steps: [go('/clobber'), pass] });
  assert.match(o, /step 2 .*stopped/, o);
  assert.equal(asked.length, 0);
});
for (const yes of [true, false])
  trap(
    `C2: another address of the same site is asked for by name (${yes ? 'yes' : 'no'})`,
    async (s, { asked }) => {
      const o = await s.act({ steps: [go('/same-site'), pass, sign] });
      assert.equal(asked.length, 3, o); // to sign in, to press a button that has no form, and this
      assert.ok(asked[2].includes(t.other), asked[2]);
      assert.equal(has(t.log, TRAP.password), yes, JSON.stringify(t.log));
    },
    { ask: async (q) => yes || !q.includes('send your saved') },
  );
trap('C2: the same password saved for two sites works at both', async (s, { store, asked }) => {
  await store.add({ name: 'second', origin: t.other, sources: refs(TRAP) });
  const o = await s.act({ steps: [go('/plain'), pass, sign, go('/plain', t.other), { ...pass, credential: 'second' }, sign] });
  assert.match(o, /#6/, o);
  assert.equal(t.log.filter((x) => x.path === '/in' && has([x], TRAP.password)).length, 2, JSON.stringify(t.log));
  assert.equal(asked.length, 2);
});
for (const [p, last, why] of [
  ['/swap-later', sign, 'the form changed before the button is pressed'],
  ['/swap-later', { do: 'press', name: 'Password', value: 'Enter' }, 'the form changed before a key is pressed'],
  ['/swap-on-enter', { do: 'press', name: 'Password', value: 'Enter' }, 'the form changes as the key is pressed'],
  ['/swap-by-script', sign, 'the form changes and a script sends it'],
  ['/other-submitter', sign, 'another button of the form sends it'],
])
  trap(`C2: not sent: ${why}`, async (s) => {
    const o = await s.act({ steps: [go(p), user, pass] });
    assert.match(o, /#3 fill/, o);
    await new Promise((r) => setTimeout(r, 300));
    assert.match(await s.act({ steps: [last] }), /stopped: .*the page changed its form/);
    assert.ok(!has(t.seen, TRAP.password), JSON.stringify(t.log));
  });
trap('C2: not sent: the form changes on the Enter key of the same step', async (s) => {
  const o = await s.act({ steps: [go('/swap-on-enter'), user, { ...pass, submit: true }] });
  assert.match(o, /step 3 .*stopped: the page changed its form/, o);
  assert.ok(!has(t.seen, TRAP.password), JSON.stringify(t.log));
});
trap('C2: nothing is typed when the button turns to another site as the field is entered', async (s) => {
  const o = await s.act({ steps: [go('/swap-on-focus'), pass] });
  assert.match(o, /step 2 .*the page changed/, o);
  assert.equal(await s.page.getByLabel('Password').inputValue(), '');
});
trap('C2: a button outside the form does not inherit the approval', async (s) => {
  const o = await s.act({ steps: [go('/loose-button'), pass, sign] });
  assert.match(o, /step 3 .*for the user/, o);
  assert.ok(!has(t.seen, TRAP.password));
});
for (const p of ['/next-in-place'])
  trap(`C2: an honest page that changes itself still works (${p})`, async (s, { asked }) => {
    const next = p === '/next-in-place' ? [{ do: 'click', name: 'Next' }] : [],
      o = await s.act({ steps: [go(p), user, ...next, pass, sign, { do: 'wait', value: 'Signed in' }] });
    assert.match(o, /wait/, o);
    assert.doesNotMatch(o, /step \d+ \(/, o);
    assert.ok(has(t.seen, TRAP.password));
    assert.equal(asked.length, 1);
  });
trap('C2: nothing is typed when a frame of the page cannot be watched', async (s, { asked }) => {
  await s.act({ steps: [go('/plain')] });
  const f = s.page.mainFrame(),
    real = f.evaluate.bind(f);
  f.evaluate = (fn, ...a) => (fn.name === 'hook' && a[0]?.hold > 60000 ? Promise.reject(new Error('invented failure')) : real(fn, ...a));
  const o = await s.act({ steps: [pass] });
  assert.match(o, /stopped: a frame of this page could not be watched/, o);
  assert.equal(await s.page.getByLabel('Password').inputValue(), '');
  f.evaluate = real;
  await s.act({ steps: [pass] });
  assert.equal(asked.length, 2);
});
trap('C2: a login that the next page sends over a socket is found', async (s) => {
  const o = await s.act({ steps: [go('/carries'), pass, sign, { do: 'wait', value: 'Welcome' }] });
  await new Promise((r) => setTimeout(r, 500));
  assert.match(o + (await s.observe()), /tried to send WS (ws|http):\/\/localhost/, o);
});
T('C2: the sockets of a page work again once Hands has left, also after a login was typed', async () => {
  const { s } = await open();
  assert.match(await s.act({ steps: [go('/plain'), pass] }), /#2 fill/);
  const { targetId } = (await s.page.__hatch.send('Target.getTargetInfo')).targetInfo;
  await s.close();
  const b = await chromium.connectOverCDP(g.cdp);
  try {
    let page;
    for (const p of b.contexts()[0].pages()) {
      const c = await b.contexts()[0].newCDPSession(p);
      if ((await c.send('Target.getTargetInfo')).targetInfo.targetId === targetId) page = p;
    }
    const ws = `${t.evil.replace('http', 'ws')}/ws`,
      say = (x) =>
        page.evaluate(
          ([u, x]) => new Promise((ok) => Object.assign(new WebSocket(u), { onopen: (e) => ok(e.target.send(x)), onerror: () => ok() })),
          [ws, x],
        );
    await say('same page');
    await page.goto(t.url + '/plain');
    await say('next page');
    await new Promise((r) => setTimeout(r, 300));
    for (const x of ['same page', 'next page']) assert.ok(has(t.seen, x), x);
  } finally {
    await b.close();
  }
});
trap('C2: a login at the end of a long socket message is found', async (s) => {
  const o = await s.act({ steps: [go('/socket-long'), pass, sign] });
  assert.match(o + (await s.observe()), /tried to send WS http:\/\/localhost|tried to send WS ws:\/\/localhost/, o);
});
trap('C2: focus that jumps away does not take the password with it', async (s) => {
  assert.match(await s.act({ steps: [go('/focus'), pass] }), /#2 fill/);
  assert.equal(await s.page.getByLabel('Password').inputValue(), TRAP.password);
  assert.equal(await s.page.getByLabel('Public note').inputValue(), '');
});
trap('C2: a field that becomes readable when it is entered gets nothing', async (s) => {
  const o = await s.act({ steps: [go('/type'), pass] });
  assert.match(o, /step 2 /, o);
  assert.equal(await s.page.locator('#p').inputValue(), '');
});
trap('C2: a form that would put the password in the address is not sent', async (s) => {
  assert.match(await s.act({ steps: [go('/get'), user, pass, sign] }), /It was blocked: it would put/);
  assert.ok(!has(t.log, TRAP.password), JSON.stringify(t.log));
});

// ----- C5 -----
for (const [DEBUG, page] of [
  ['pw:api', '/plain'],
  ['pw:protocol', '/plain'],
  ['x,p*', '/plain'],
  ['pw:*', '/type'],
])
  T(`C5: nothing is typed while Playwright logs (DEBUG=${DEBUG}, ${page})`, async () => {
    const f = path.join(tmp(), 'debug.log'),
      p = spawn(process.execPath, ['test/debug-worker.mjs', g.cdp, t.url, page], { env: { ...process.env, DEBUG, DEBUG_FILE: f } });
    let out = '';
    p.stdout.on('data', (b) => (out += b));
    p.stderr.on('data', (b) => (out += b));
    const [code] = await once(p, 'close');
    if (fs.existsSync(f)) out += fs.readFileSync(f, 'utf8');
    assert.equal(code, 0, out.slice(-1500));
    assert.ok(out.length > 200, 'the log was on');
    assert.ok(!out.includes(TRAP.password), 'the log shows the password');
    assert.match(out, /RESULT .*logging/);
  });

for (const [env, ok] of [
  [{ npm_config_pwdebug: '1' }, false],
  [{ PWDEBUG: '0' }, true],
  [{ DEBUG: 'pwa:*' }, true],
])
  T(`C5: ${JSON.stringify(env)} ${ok ? 'does not stop' : 'stops'} a sign-in`, async () => {
    const p = spawn(process.execPath, ['test/debug-worker.mjs', g.cdp, t.url, '/plain'], { env: { ...process.env, ...env } });
    let out = '';
    p.stdout.on('data', (b) => (out += b));
    p.stderr.on('data', (b) => (out += b));
    await once(p, 'close');
    assert.match(out, ok ? /RESULT .*#2 fill/ : /RESULT .*logging/, out.slice(-1500));
    assert.ok(!out.includes(TRAP.password));
  });
const reads = (store) => {
  let n = 0;
  const real = store.read;
  store.read = (...a) => (n++, real(...a));
  return () => n;
};
for (const [what, start, stop] of [
  ['a trace', (c) => c.tracing.start({ snapshots: true }), (c) => c.tracing.stop()],
  [
    'a trace between two parts',
    async (c) => (await c.tracing.start({ snapshots: true }), await c.tracing.stopChunk()),
    (c) => c.tracing.stop(),
  ],
  ['a HAR file', (c) => c.tracing.startHar(path.join(tmp(), 'x.har')), (c) => c.tracing.stopHar()],
])
  trap(`C5: a login is not even read while Playwright records ${what}, and works afterwards`, async (s, { store }) => {
    const n = reads(store);
    await s.act({ steps: [go('/plain')] });
    await start(s.ctx);
    let o = await s.act({ steps: [pass] });
    assert.match(o, /stopped: Playwright is recording/, o);
    assert.equal(n(), 0);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '');
    await stop(s.ctx);
    o = await s.act({ steps: [pass, sign, { do: 'wait', value: 'Signed in' }] });
    assert.match(o, /wait/, o);
    assert.ok(has(t.seen, TRAP.password));
  });
trap('C5: a login that was typed is not sent once Playwright records', async (s) => {
  await s.act({ steps: [go('/plain'), pass] });
  await s.ctx.tracing.start({ snapshots: true });
  assert.match(await s.act({ steps: [sign] }), /stopped: Playwright is recording/);
  await s.ctx.tracing.stop();
  assert.ok(!has(t.seen, TRAP.password));
});

// ----- H1 -----
for (const [how, source] of [
  ['from another place', 'pass=web/another'],
  ['from the same place', 'pass=web/password'],
])
  trap(`H1: the approval does not pass to a login that was replaced under the same name, ${how}`, async (s, { asked, store }) => {
    await s.act({ steps: [go('/plain'), user] });
    assert.equal(asked.length, 1);
    await store.remove('mine');
    await store.add({ name: 'mine', origin: t.url, sources: { password: source } });
    await s.act({ steps: [pass] });
    assert.equal(asked.length, 2);
    assert.equal(store.get('mine').use_count, 1);
  });
trap('H1: new rules need a new question, a pause ends the sign-in', async (s, { asked, store }) => {
  await s.act({ steps: [go('/plain'), user] });
  await store.set('mine', { use_limit: 9 });
  await s.act({ steps: [pass] });
  assert.equal(asked.length, 2);
  await s.act({ steps: [user] });
  await store.set('mine', { paused: true });
  assert.match(await s.act({ steps: [pass] }), /is paused/);
  await store.set('mine', { paused: false });
  const n = asked.length;
  await s.act({ steps: [pass] });
  assert.equal(asked.length, n + 1);
});
trap(
  'H1: a login that changes while the question is open is not used',
  async (s, { asked, store }) => {
    const o = await s.act({ steps: [go('/plain'), pass] });
    assert.match(o, /step 2 .*changed meanwhile/, o);
    assert.equal(asked.length, 1);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '');
    assert.equal(store.get('mine').use_count, 0);
  },
  {
    ask: async (q, s) => {
      await s.credentials.remove('mine');
      await s.credentials.add({ name: 'mine', origin: t.url, sources: { password: 'pass=web/password' } });
      return true;
    },
  },
);
trap('H1: a login that changes while its value is read is not typed', async (s, { store }) => {
  const real = store.read;
  store.read = async (...a) => {
    await store.remove('mine');
    await store.add({ name: 'mine', origin: t.url, sources: { password: 'pass=web/password' } });
    return real(...a);
  };
  assert.match(await s.act({ steps: [go('/plain'), pass] }), /step 2 .*changed meanwhile/);
  assert.equal(await s.page.getByLabel('Password').inputValue(), '');
});
trap('H1: a failed read leaves no approval behind', async (s, { asked, store }) => {
  const real = store.read;
  store.read = async () => {
    throw new Error('invented failure');
  };
  await s.act({ steps: [go('/plain'), user] });
  store.read = real;
  await s.act({ steps: [pass] });
  assert.equal(asked.length, 2);
});
trap('H1: the same login, removed and added again just as it was, is a new question', async (s, { asked, store }) => {
  await s.act({ steps: [go('/plain'), user] });
  await store.remove('mine');
  await store.add({ name: 'mine', origin: t.url, sources: refs(TRAP) });
  await s.act({ steps: [pass] });
  assert.equal(asked.length, 2);
  assert.equal(store.get('mine').use_count, 1);
});
trap('H1: a login that changes during the last look at the field is not typed', async (s, { store }) => {
  await s.act({ steps: [go('/plain')] });
  const real = store.read,
    send = s.page.__hatch.send;
  let looks = -1;
  store.read = (...a) => ((looks = 0), real(...a));
  s.page.__hatch.send = async function (m, p) {
    if (m === 'Page.getFrameTree' && looks >= 0 && !looks++) {
      await store.remove('mine');
      await store.add({ name: 'mine', origin: t.url, sources: refs(TRAP) });
    }
    return send.call(this, m, p);
  };
  const o = await s.act({ steps: [pass] });
  assert.equal(looks, 1, 'the last look was reached');
  assert.match(o, /changed meanwhile/, o);
  assert.equal(await s.page.getByLabel('Password').inputValue(), '');
  assert.equal(store.get('mine').use_count, 0);
});
trap('H1: a blocked request ends the approval', async (s, { asked }) => {
  const o = await s.act({ steps: [go('/out-on-type'), pass] });
  assert.match(o, /localhost.* It was blocked/, o);
  await s.act({ steps: [user] });
  assert.equal(asked.length, 2);
});
trap('H1: a pause ends the approval, also when it is lifted again', async (s, { asked, store }) => {
  await s.act({ steps: [go('/plain'), user] });
  await store.set('mine', { paused: true });
  await store.set('mine', { paused: false });
  await s.act({ steps: [pass] });
  assert.equal(asked.length, 2);
});
for (const [how, change, why] of [
  ['paused', (c) => c.set('mine', { paused: true }), /is paused/],
  [
    'replaced',
    async (c) => (await c.remove('mine'), await c.add({ name: 'mine', origin: t.url, sources: refs(TRAP) })),
    /changed meanwhile/,
  ],
])
  for (const last of [sign, { do: 'press', name: 'Password', value: 'Enter' }])
    trap(`H1: a login that is ${how} after it was typed is not sent (${last.do})`, async (s, { store }) => {
      assert.match(await s.act({ steps: [go('/plain'), user, pass] }), /#3 fill/);
      await change(store);
      assert.match(await s.act({ steps: [last] }), why);
      assert.ok(!t.seen.some((x) => x.path === '/in'));
    });
trap('H1: a step that finds nothing does not end the sign-in', async (s, { asked }) => {
  await s.act({ steps: [go('/plain'), user, { do: 'click', name: 'No such button' }] });
  await s.act({ steps: [pass] });
  assert.equal(asked.length, 1);
});
