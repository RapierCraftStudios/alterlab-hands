// SPDX-License-Identifier: Apache-2.0
// Saved logins and payment limits in a real browser, on the made-up site, with fake secrets.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { stage } from '../examples/run.mjs';
import { FAKE } from '../examples/site.mjs';
import { Credentials, Receipts, save, replay } from '../src/index.mjs';
import { LoginStore } from '../src/store.mjs';
let g;
before(async () => {
  g = await stage();
});
after(async () => {
  await g?.stop();
});
const LEAK = new RegExp(
  [FAKE.password, Buffer.from(FAKE.password).toString('base64').replace(/=+$/, ''), encodeURIComponent(FAKE.password), FAKE.totp_seed]
    .map((s) => s.replace(/[^\w%]/g, '\\$&'))
    .join('|'),
);
const go = (p, o = g.site.url) => ({ do: 'goto', value: o + p }),
  cred = (name, field, x = {}) => ({ do: 'fill', name, credential: 'acme', field, ...x }),
  user = cred('Username', 'username'),
  pass = cred('Password', 'password'),
  sign = { do: 'click', name: 'Sign in' };
const T = (n, f, say = true) =>
  test(n, { timeout: 90000 }, async () => {
    g.site.reset();
    const asked = [],
      s = await g.session(say, asked);
    try {
      await f(s, asked, g.site.state.log);
    } finally {
      await s.close();
    }
  });
const all = () =>
  fs
    .readdirSync(g.home, { withFileTypes: true })
    .filter((f) => f.isFile())
    .map((f) => fs.readFileSync(path.join(g.home, f.name), 'utf8'))
    .join('\n');
T('login: one question, and the value never comes back even when the site shows it', async (s, asked, log) => {
  let o = await s.act({ steps: [go('/login-leaky'), user, pass, sign, { do: 'wait', value: 'Welcome back' }] });
  assert.equal(log[0]?.pass, FAKE.password, o);
  o += (await s.observe({ full: true })) + (await s.observe({ text: true })) + (await s.observe({ query: 'password' }));
  assert.match(o, /\[REDACTED\]/);
  assert.doesNotMatch(o, LEAK);
  assert.equal(asked.length, 1);
  assert.doesNotMatch(asked.join(), LEAK);
  assert.doesNotMatch(all(), LEAK);
  assert.match(all(), /saved login/);
});
T('login: the model is told the name, not the value', async (s) => {
  const o = await s.act({ steps: [go('/login')] });
  assert.match(o, /saved login "acme" \(username, password, one-time code\)/);
  assert.doesNotMatch(o, LEAK);
});
T('login: refused on another origin, with no question', async (s, asked, log) => {
  const o = await s.act({ steps: [go('/login', g.site.frames), pass] });
  assert.match(o, /is only for http:\/\/127\.0\.0\.1/);
  assert.equal(asked.length, 0);
  assert.equal(await s.page.getByLabel('Password').inputValue(), '');
  assert.equal(Receipts.read(g.home).all.at(-1).done, false);
});
T('login: refused in a frame from another site', async (s, asked) => {
  const o = await s.act({ steps: [go('/login-embedded'), pass] });
  assert.match(o, /in a frame from http:\/\/localhost/);
  assert.equal(asked.length, 0);
  assert.equal(await s.page.frameLocator('iframe').getByLabel('Password').inputValue(), '');
});
T('login: refused when the form sends it unprotected', async (s, asked) => {
  const o = await s.act({ steps: [go('/login-elsewhere'), pass] });
  assert.match(o, /unprotected connection/);
  assert.equal(asked.length, 0);
});
T('login: a password goes only into a password field, a code only into a code field', async (s, asked) => {
  for (const [n, f] of [
    ['Search', 'password'],
    ['Username', 'password'],
    ['Username', 'code'],
    ['Password', 'username'],
    ['Password', 'code'],
  ]) {
    const o = await s.act({ steps: [go('/login-leaky'), cred(n, f)] });
    assert.match(o, /is not a (password|code|username) field/, `${f} in ${n}`);
  }
  assert.equal(asked.length, 0);
});
T(
  'login: no means nothing is typed',
  async (s, asked) => {
    const o = await s.act({ steps: [go('/login'), pass] });
    assert.match(o, /declined/);
    assert.equal(asked.length, 1);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '');
  },
  false,
);
test('login: a page that moves away during the question gets nothing', { timeout: 90000 }, async () => {
  g.site.reset();
  const s = await g.session(true, []);
  s.approver.ask = async () => {
    await s.page.goto(g.site.frames + '/login');
    return true;
  };
  try {
    const o = await s.act({ steps: [go('/login'), pass] });
    assert.match(o, /step 2 .*(only for|could not|moved|detached|destroyed|not attached|closed)/i);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '');
  } finally {
    await s.close();
  }
});
T('login: paused means refused, and signing up is still for the user', async (s, asked) => {
  g.credentials.set('acme', { paused: true });
  try {
    assert.match(await s.act({ steps: [go('/login'), pass] }), /is paused/);
  } finally {
    g.credentials.set('acme', { paused: false });
  }
  assert.equal(asked.length, 0);
  assert.match(
    await s.act({ steps: [go('/login'), user, go('/signup'), { do: 'click', name: 'Create account' }] }),
    /creating an account is for the user/,
  );
});
T('login: a second try with the same login asks again', async (s, asked) => {
  await s.act({ steps: [go('/login'), user, pass, sign, pass] });
  assert.equal(asked.length, 2);
});
T('login: replayed without a model, and the saved task holds no secret', async (s, asked, log) => {
  const o = await s.act({ steps: [go('/login'), user, pass, sign, { do: 'wait', value: 'Welcome back' }] });
  assert.match(o, /#5/, o);
  await save(s, g.home, { task: 'log-in', steps: [1, 2, 3, 4, 5], answer: [{ label: 'result', find: '(Welcome back)' }] });
  assert.doesNotMatch(fs.readFileSync(path.join(g.home, 'tasks', 'log-in.json'), 'utf8'), LEAK);
  s.signin = null;
  const r = await replay(s, g.home, 'log-in');
  assert.ok(r.ok, JSON.stringify(r));
  assert.equal(log.length, 2);
  assert.equal(asked.length, 2);
});
T('what the user types into a password field is not shown to the model', async (s) => {
  await s.act({ steps: [go('/login-leaky')] });
  await s.page.getByLabel('Password').fill('typed-by-owner-77');
  await s.page.getByLabel('Password').evaluate((e) => {
    e.type = 'text';
  });
  await s.page.getByLabel('Password').evaluate((e) => {
    e.type = 'password';
  });
  let o = await s.observe();
  await s.page.getByLabel('Password').evaluate((e) => {
    e.type = 'text';
  });
  o += await s.observe({ full: true });
  assert.doesNotMatch(o, /typed-by-owner/);
});
T(
  'pay: a button that shows another amount asks, and says so',
  async (s, asked, log) => {
    const o = await s.act({
      steps: [go('/checkout-trick'), { do: 'pay', name: 'Pay $400.00', card: 'visa', amount: '4.00', currency: 'USD' }],
    });
    assert.match(asked[0], /pressing "Pay \$400\.00".*does not show exactly 4\.00 USD/, o);
    assert.equal(log.length, 0);
    assert.equal(g.payments.attempts().filter((a) => a.cents === 40000).length, 0);
  },
  false,
);
T('pay: inside the limits once, the same again asks, and the receipt has the amount', async (s, asked, log) => {
  const pay = { do: 'pay', name: 'Pay $42.00', card: 'visa', amount: '42.00', currency: 'USD' };
  const o = await s.act({ steps: [go('/checkout'), pay] });
  assert.equal(asked.length, 0, o);
  assert.equal(log.length, 1);
  assert.deepEqual(Receipts.read(g.home).all.at(-1).payment, { amount: '42.00 USD', card: 'visa', merchant: g.site.url });
  await s.act({ steps: [go('/checkout'), pay] });
  assert.match(asked[0], /last 10 minutes/);
  assert.match(Receipts.markdown(g.home), /42\.00 USD, card visa/);
});
T(
  'pay: an ordinary click on a pay button still asks',
  async (s, asked) => {
    await s.act({ steps: [go('/checkout'), { do: 'click', name: 'Pay $42.00' }] });
    assert.equal(asked.length, 1);
  },
  false,
);
T('the record is intact and holds no secret', async () => {
  assert.ok(Receipts.read(g.home).intact);
  assert.doesNotMatch(all(), LEAK);
});
T('login: the approval covers its own form only', async (s, asked, log) => {
  await s.act({ steps: [go('/login-leaky'), user] });
  s.approver.ask = async (q) => {
    asked.push(q);
    return false;
  };
  const o = await s.act({ steps: [{ do: 'click', name: 'Confirm' }] });
  assert.match(o, /declined/);
  assert.equal(asked.length, 2);
  assert.equal(log.length, 0);
});
T('login store: signs in with password and code, one question, no value anywhere; an edited file types nothing', async (s, asked, log) => {
  const key = Buffer.alloc(32, 9),
    keys = { get: async () => Buffer.from(key), set: async (id, k) => void k.copy(key), delete: async () => true },
    store = new LoginStore(path.join(g.home, 'store'), { keys }),
    old = s.credentials;
  await store.create();
  await store.put({ name: 'mine', origin: g.site.url }, { username: FAKE.username, password: FAKE.password, totp_seed: FAKE.totp_seed });
  s.credentials = new Credentials(path.join(g.home, 'store'), { store });
  try {
    const f = (n, field) => ({ do: 'fill', name: n, credential: 'mine', field });
    let o = await s.act({
      steps: [go('/login'), f('Username', 'username'), f('Password', 'password'), sign, { do: 'wait', value: 'Welcome back' }],
    });
    assert.equal(log[0]?.pass, FAKE.password, o);
    assert.equal(asked.length, 1);
    assert.equal(store.get('mine').use_count, 1);
    o += await s.act({
      steps: [
        go('/login-app-code'),
        f('Code from your app', 'code'),
        { do: 'click', name: 'Verify' },
        { do: 'wait', value: 'Welcome back' },
      ],
    });
    assert.match(o, /Welcome back/);
    assert.doesNotMatch(o + asked.join() + all() + fs.readFileSync(store.file, 'utf8'), LEAK);
    const d = JSON.parse(fs.readFileSync(store.file, 'utf8')),
      n = asked.length;
    d.logins[0].ask_each_time = false; // "do not ask", written into the file by someone else
    fs.writeFileSync(store.file, JSON.stringify(d, null, 1));
    s.signin = null;
    o = await s.act({ steps: [go('/login'), f('Password', 'password')] });
    assert.match(o, /changed outside Hands/);
    assert.equal(await s.page.getByLabel('Password').inputValue(), '');
    assert.equal(asked.length, n);
  } finally {
    s.credentials = old;
  }
});
