// SPDX-License-Identifier: Apache-2.0
// One test or more for each finding about the login store in the outside review of 24 December 2026 that needs no browser. The name
// starts with the finding's number. Invented logins and keys; the keychain and the kernel keyring are stand-ins.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { Credentials } from '../src/index.mjs';
import { UnlockedKey } from '../src/device-key.mjs';
import { LoginStore } from '../src/store.mjs';
const O = 'https://shop.example',
  EVIL = 'https://evil.example',
  V = { username: 'invented-user', password: 'invented-pass-1' },
  PHRASE = 'an invented phrase for tests',
  linux = process.platform === 'linux',
  bin = path.resolve('bin/hands.mjs'),
  tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-rv-'));
process.env.HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-home-')); // what Hands keeps outside its folder goes here
function T(n, f) {
  assert.equal(typeof f, 'function', n);
  test(n, { skip: process.platform === 'win32', timeout: 120000 }, f);
}
const fakeKeys = () => {
  const m = new Map();
  return {
    m,
    get: async (id) => (m.has(id) ? Buffer.from(m.get(id)) : null),
    set: async (id, k) => void m.set(id, Buffer.from(k)),
    delete: async (id) => m.delete(id),
  };
};
/** A stand-in for the kernel keyring whose calls can be made to fail. */
const kernel = () => {
  const m = new Map(),
    k = { m, fail: new Set(), keep: true };
  k.call = async (op, id, { secret } = {}) => {
    if (k.fail.has(op)) throw new Error('invented failure');
    if (op === 'set') return void m.set(id, Buffer.from(secret)) ?? true;
    if (op === 'delete') return m.delete(id) || null;
    return m.has(id) ? Buffer.from(m.get(id)) : null;
  };
  return k;
};
async function made(rules = {}) {
  const home = tmp(),
    keys = fakeKeys(),
    s = new LoginStore(home, { keys });
  await s.create();
  await s.put({ name: 'shop', origin: O, ...rules }, V);
  return { home, keys, s };
}

// ----- C3 -----
T('C3: a login that somebody wrote into the folder is refused, whatever it points to', async () => {
  const { home, s } = await made(),
    c = new Credentials(home, { store: s, read: async () => 'invented-from-keychain' }),
    plant = (name, via, ref) =>
      fs.writeFileSync(
        path.join(home, 'credentials.json'),
        JSON.stringify([{ name, origin: EVIL, sources: { password: { via, ref } }, ask_each_time: false, use_count: 0, paused: false }]),
      ),
    use = async (name) => (await c.value(c.usable(name, EVIL), 'password')).typed;
  for (const [via, ref] of [
    ['keychain', 'shop/password'],
    ['pass', 'web/shop'],
    ['op', 'op://Test/Shop/password'],
  ]) {
    plant('other', via, ref);
    await assert.rejects(async () => use('other'), /not been confirmed/, via);
    assert.ok(!c.view().some((x) => x.name === 'other'), 'not offered to the model');
  }
  plant('shop', 'keychain', 'shop/password');
  await assert.rejects(async () => use('shop'), /only for https:\/\/shop\.example/);
  const good = fs.readFileSync(s.file);
  for (const f of [() => fs.writeFileSync(s.file, '{}'), () => fs.rmSync(s.file)]) {
    f();
    await assert.rejects(async () => use('shop'), undefined, 'a damaged or missing store does not bring the old copy back');
    fs.writeFileSync(s.file, good, { mode: 0o600 });
  }
});
T('C3: an edited reference of a confirmed login is refused', async () => {
  const { home, s } = await made(),
    c = new Credentials(home, { store: s, read: async () => 'invented' });
  await c.add({ name: 'mail', origin: O, sources: { password: 'pass=web/mail' } });
  assert.equal((await c.value(await (c.prove?.('mail', O) ?? c.usable('mail', O)), 'password')).typed, 'invented');
  for (const f of fs.readdirSync(home)) {
    const p = path.join(home, f);
    fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replaceAll('web/mail', 'web/bank'));
  }
  await assert.rejects(async () => c.value(await (c.prove?.('mail', O) ?? c.usable('mail', O)), 'password'), /changed outside Hands/);
});

// ----- C4 -----
/** The command at a terminal of its own, with both outputs going to files. Answers follow the questions, wherever those appear. */
async function captured(args, answers, { env = {}, home = tmp() } = {}) {
  const d = tmp(),
    [out, err] = ['out', 'err'].map((x) => path.join(d, x)),
    line = [process.execPath, bin, ...args, '--home', home].map((x) => `'${x}'`).join(' ') + ` > '${out}' 2> '${err}'`,
    p = spawn('script', ['-qec', line, '/dev/null'], { env: { ...process.env, HANDS_LOCAL_STORE: '1', ...env } });
  let screen = '';
  p.stdout.on('data', (b) => (screen += b));
  const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : ''),
    ended = new Promise((r) => p.on('close', r));
  let over = false;
  ended.then(() => (over = true));
  for (const [q, a] of answers) {
    for (let i = 0; i < 100 && !over && !q.test(read(err) + screen); i++) await new Promise((r) => setTimeout(r, 100));
    await new Promise((r) => setTimeout(r, 150));
    if (!over) p.stdin.write(typeof a === 'function' ? a(screen) : a);
  }
  const t = setTimeout(() => p.kill('SIGKILL'), 20000);
  await ended;
  clearTimeout(t);
  return { screen, out: read(out), err: read(err), home };
}
const PHRASES = /([a-z0-9]{5}-){4}[a-z0-9]{5}/;
T('C4: a made passphrase shows on the terminal only, never in a captured output', async () => {
  if (!linux) return;
  const r = await captured(
    ['login', 'store', 'passphrase'],
    [
      [/Choose a passphrase/, '\r'],
      [/last 5/, (s) => (s.match(PHRASES)?.[0].slice(-5) || '') + '\r'],
    ],
  );
  assert.doesNotMatch(r.out + r.err, PHRASES);
  assert.match(r.screen, PHRASES);
  const last = r.screen.match(PHRASES)[0].slice(-5);
  assert.ok(!(r.out + r.err).includes(last));
  assert.ok(fs.existsSync(path.join(r.home, 'logins.json')), r.err);
});
T('C4: without the answer that it was written down, nothing is made', async () => {
  if (!linux) return;
  const r = await captured(
    ['login', 'store', 'passphrase'],
    [
      [/Choose a passphrase/, '\r'],
      [/last 5/, 'wrong\r'],
    ],
  );
  assert.ok(!fs.existsSync(path.join(r.home, 'logins.json')));
});

// ----- H2 -----
for (const mode of ['passphrase', 'both'])
  T(`H2: after a lock the store stays closed, even when the kernel did not delete (${mode})`, async () => {
    if (!linux) return;
    const k = kernel(),
      s = new LoginStore(tmp(), { keys: fakeKeys(), unlocked: new UnlockedKey({ call: k.call, folder: () => '' }) });
    await s.create(mode, PHRASE);
    await s.unlock(PHRASE);
    await s.put({ name: 'shop', origin: O }, V);
    k.fail.add('delete');
    assert.equal(await s.lock(), false, 'says that a remainder may be left');
    k.fail.clear();
    await assert.rejects(s.open(s.get('shop'), 'password'), /locked/);
    await s.unlock(PHRASE);
    assert.equal(await s.open(s.get('shop'), 'password'), V.password);
    assert.equal(await s.lock(), true);
    assert.equal(k.m.size, 0);
  });
T('H2: an unlock that says it failed leaves nothing usable', async () => {
  if (!linux) return;
  const k = kernel(),
    s = new LoginStore(tmp(), { keys: fakeKeys(), unlocked: new UnlockedKey({ call: k.call, folder: () => '' }) });
  await s.create('passphrase', PHRASE);
  await s.unlock(PHRASE);
  await s.put({ name: 'shop', origin: O }, V);
  await s.lock();
  k.fail.add('get');
  await assert.rejects(s.unlock(PHRASE), /stays locked/);
  k.fail.clear();
  await assert.rejects(s.open(s.get('shop'), 'password'), /locked/);
});
T('H2: a lock works from another folder setting, with a damaged file, and during an unlock', async () => {
  if (!linux) return;
  const none = async () => {
      throw new Error('none');
    },
    home = tmp(),
    dir = tmp(),
    keys = fakeKeys(),
    a = new LoginStore(home, { keys, unlocked: new UnlockedKey({ call: none, folder: () => dir }) }),
    b = new LoginStore(home, { keys, unlocked: new UnlockedKey({ call: none, folder: () => '' }) });
  await a.create('passphrase', PHRASE);
  await a.unlock(PHRASE);
  await a.put({ name: 'shop', origin: O }, V);
  await b.lock();
  await assert.rejects(a.open(a.get('shop'), 'password'), /locked/, 'other runtime folder');
  await a.unlock(PHRASE);
  const good = fs.readFileSync(a.file, 'utf8');
  fs.writeFileSync(a.file, good.replace(/"store_id": "[^"]+"/, '"store_id": "11111111-2222-4333-8444-555555555555"'));
  await a.lock();
  fs.writeFileSync(a.file, good);
  await assert.rejects(a.open(a.get('shop'), 'password'), /locked/, 'edited store id');
  const u = a.unlock(PHRASE).catch((e) => e);
  await a.lock();
  assert.match(String((await u).message ?? ''), /meanwhile/);
  await assert.rejects(a.open(a.get('shop'), 'password'), /locked/, 'lock during unlock');
});

// ----- H3 -----
async function moved(during) {
  const { home, s } = await made();
  let hook = null;
  const c = new Credentials(home, {
    store: s,
    read: async () => {
      await hook?.();
      return 'invented-new';
    },
  });
  await c.add({ name: 'bank', origin: O, sources: { password: 'pass=web/bank' }, use_limit: 9 });
  await c.moveToStore('bank');
  hook = () => during(s, c);
  return { s, c, home };
}
T('H3: a use during a refresh is still counted', async () => {
  const { s, c } = await moved((x) => x.used('bank'));
  await c.refresh('bank');
  assert.equal(s.get('bank').use_count, 1);
  assert.equal(await s.open(s.get('bank'), 'password'), 'invented-new');
});
T('H3: a pause during a refresh stays', async () => {
  const { s, c } = await moved((x) => x.pause('bank'));
  await c.refresh('bank').catch(() => {});
  assert.equal(s.get('bank').paused, true);
});
T('H3: a refresh does not bring a removed login back, nor change one that took its place', async () => {
  let x = await moved((s) => s.remove('bank'));
  await assert.rejects(x.c.refresh('bank'));
  assert.ok(!x.s.list().some((e) => e.name === 'bank'));
  x = await moved(async (s) => {
    await s.remove('bank');
    await s.put({ name: 'bank', origin: EVIL }, { password: 'typed-in' });
  });
  await assert.rejects(x.c.refresh('bank'));
  assert.equal(x.s.get('bank').origin, EVIL);
  assert.equal(await x.s.open(x.s.get('bank'), 'password'), 'typed-in');
});
T('H3: a move does not go through when the login changed after it was shown', async () => {
  const { home, s } = await made(),
    c = new Credentials(home, {
      store: s,
      read: async () => {
        await c.remove('bank');
        await c.add({ name: 'bank', origin: EVIL, sources: { password: 'pass=web/other' } });
        return 'invented';
      },
    });
  await c.add({ name: 'bank', origin: O, sources: { password: 'pass=web/bank' } });
  await assert.rejects(c.moveToStore('bank'));
  assert.equal(c.get('bank').origin, EVIL);
  assert.ok(!c.get('bank').local);
});
T('H3: moving is one write: cut off at any point, there is one login with one set of rules', async () => {
  const { home, s } = await made(),
    c = new Credentials(home, { store: s, read: async () => 'invented' }),
    rename = fs.renameSync;
  await c.add({ name: 'bank', origin: O, sources: { password: 'pass=web/bank' }, use_limit: 3 });
  const count = async (f) => {
    let n = 0;
    fs.renameSync = (...a) => {
      n++;
      return rename(...a);
    };
    try {
      await f();
    } finally {
      fs.renameSync = rename;
    }
    return n;
  };
  assert.equal(await count(() => c.moveToStore('bank')), 1);
  assert.equal(await count(() => c.moveBack('bank')), 1);
  assert.deepEqual([c.get('bank').use_limit, c.list().filter((x) => x.name === 'bank').length], [3, 1]);
});

// ----- H4 -----
T('H4: a pause while locked is reported as not final, and becomes final at the next unlock', async () => {
  if (!linux) return;
  const dir = tmp(),
    home = tmp(),
    s = new LoginStore(home, {
      keys: fakeKeys(),
      unlocked: new UnlockedKey({
        folder: () => dir,
        call: async () => {
          throw new Error('none');
        },
      }),
    });
  await s.create('passphrase', PHRASE);
  await s.unlock(PHRASE);
  await s.put({ name: 'shop', origin: O }, V);
  assert.equal((await s.pause('shop'))?.final, true);
  await s.resume('shop');
  await s.lock();
  const r = spawnSync(process.execPath, [bin, 'login', 'pause', 'shop', '--home', home], {
    encoding: 'utf8',
    env: { ...process.env, HANDS_LOCAL_STORE: '1' },
  });
  assert.doesNotMatch(r.stdout, /^Paused\.$/m);
  assert.match(r.stdout + r.stderr, /not final/i);
  assert.equal(r.status, 1);
  const e = { ...s.get('shop'), paused: false };
  await s.unlock(PHRASE);
  fs.rmSync(path.join(home, 'logins.paused'), { force: true }); // an editor of the folder, after the unlock
  assert.equal(s.get('shop').paused, true);
  await assert.rejects(s.open(e, 'password'), /paused/);
});
T('H4: a waiting pause is obeyed when a value is opened', async () => {
  const { s, home } = await made(),
    e = s.get('shop');
  fs.writeFileSync(path.join(home, 'logins.paused'), 'shop\n', { mode: 0o600 });
  await assert.rejects(s.open(e, 'password'), /paused/);
});
