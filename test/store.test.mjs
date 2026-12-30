// SPDX-License-Identifier: Apache-2.0
// The local login store. Invented logins and keys only; the keychain is a stand-in here (the real one: test/keychain.sh).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { Credentials } from '../src/credentials.mjs';
import { KeychainError, UNLOCK_HOURS, UnlockedKey, keychain, memoryFolder } from '../src/device-key.mjs';
import { LoginStore, canonical, checkPassphrase, decrypt, derive, encrypt, itemAad, newPassphrase, pad } from '../src/store.mjs';
const skip = process.platform === 'win32',
  O = 'https://shop.example',
  SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
  V = { username: 'invented-user', password: 'invented Pass"word/42&é', totp_seed: SEED },
  PHRASE = 'an invented phrase for tests';
process.env.HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-home-')); // what Hands keeps outside its folder goes here
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-st-'));
const T = (n, f, ...rest) => {
  assert.ok(typeof f === 'function' && !rest.length, n);
  test(n, { skip, timeout: 120000 }, f);
};
/** A stand-in for the system keychain. */
const fakeKeys = () => {
  const m = new Map();
  return {
    m,
    get: async (id) => (m.has(id) ? Buffer.from(m.get(id)) : null),
    set: async (id, k) => void m.set(id, Buffer.from(k)),
    delete: async (id) => m.delete(id),
  };
};
/** Memory for the unlocked key: a plain folder, and no kernel keyring. */
const fakeUnlocked = (dir = tmp(), now = Date.now) =>
  new UnlockedKey({
    now,
    folder: () => dir,
    call: async () => {
      throw new Error('none');
    },
  });
async function made(o = {}, extra = {}) {
  const home = tmp(),
    keys = fakeKeys(),
    s = new LoginStore(home, { keys, unlocked: fakeUnlocked(), ...extra });
  await s.create();
  await s.put({ name: 'shop', origin: O, ...o }, V);
  return {
    home,
    keys,
    s,
    raw: () => JSON.parse(fs.readFileSync(s.file, 'utf8')),
    edit: (d) => fs.writeFileSync(s.file, JSON.stringify(d, null, 1)),
  };
}
const CHANGED = /changed outside Hands/;

T('store: values come back, and the file shows none of them', async () => {
  const { s, home } = await made();
  for (const k of Object.keys(V)) assert.equal(await s.open(s.get('shop'), k), V[k]);
  const all = fs
    .readdirSync(home)
    .map((f) => fs.readFileSync(path.join(home, f), 'utf8'))
    .join();
  for (const v of Object.values(V)) for (const x of [v, Buffer.from(v).toString('base64').slice(0, 12)]) assert.ok(!all.includes(x));
  assert.equal(fs.statSync(s.file).mode & 0o777, 0o600);
  assert.deepEqual(fs.readdirSync(home), ['logins.json']);
});
T('store: every edit of the file is refused', async () => {
  const { s, raw, edit } = await made({ use_limit: 5, valid_until: '2099-01-01' });
  await s.put({ name: 'other', origin: 'https://other.example' }, { password: 'invented-two' });
  const good = raw(),
    flip = (t) => t.slice(0, -2) + (t.at(-2) === 'A' ? 'B' : 'A') + t.at(-1);
  const edits = {
    origin: (d) => (d.logins[0].origin = 'https://evil.example'),
    ask: (d) => (d.logins[0].ask_each_time = false),
    limit: (d) => (d.logins[0].use_limit = null),
    until: (d) => (d.logins[0].valid_until = null),
    count: (d) => (d.logins[0].use_count = 1),
    paused: (d) => (d.logins[0].paused = true),
    name: (d) => (d.logins[0].name = 'renamed'),
    id: (d) => (d.logins[0].id = crypto.randomUUID()),
    'swapped values': (d) =>
      ([d.logins[0].sealed.password, d.logins[1].sealed.password] = [d.logins[1].sealed.password, d.logins[0].sealed.password]),
    'swapped fields': (d) =>
      ([d.logins[0].sealed.password, d.logins[0].sealed.username] = [d.logins[0].sealed.username, d.logins[0].sealed.password]),
    'login removed': (d) => d.logins.pop(),
    'one bit': (d) => (d.logins[0].sealed.password = flip(d.logins[0].sealed.password)),
    'wrapped key': (d) => (d.unlock.wrapped_key = flip(d.unlock.wrapped_key)),
    store: (d) => (d.store_id = crypto.randomUUID()),
    mac: (d) => (d.mac = flip(d.mac)),
    'short mac': (d) => (d.mac = 'AA'),
    revision: (d) => (d.revision += 1),
    mode: (d) => (d.unlock.mode = 'passphrase'),
    format: (d) => (d.format = 'hands-logins-v0'),
    extra: (d) => (d.logins[0].note = 'x'),
    separator: (d) => (d.logins[0].origin = 'https://shop.example|x'),
    twice: (d) => d.logins.push(d.logins[0]),
  };
  for (const [n, f] of Object.entries(edits)) {
    const d = structuredClone(good);
    f(d);
    edit(d);
    const before = fs.readFileSync(s.file, 'utf8');
    await assert.rejects(
      async () => s.open(s.list()[0], 'password'),
      (e) => !e.message.includes('invented'),
      n,
    );
    await assert.rejects(s.used('shop'), undefined, n);
    await assert.rejects(s.put({ name: 'new', origin: O }, V), undefined, n);
    assert.equal(fs.readFileSync(s.file, 'utf8'), before, `${n}: a damaged file is left alone`);
  }
  for (const t of ['', '{', 'null', '[]', '{"format":"hands-logins-v1"}']) {
    fs.writeFileSync(s.file, t);
    assert.throws(() => s.list(), CHANGED);
  }
  edit(good);
  assert.equal(await s.open(s.get('shop'), 'password'), V.password);
});
T('store: a value opens only for the site and rules the approval was about', async () => {
  const { s } = await made(),
    e = s.get('shop');
  for (const x of [{ origin: 'https://evil.example' }, { ask_each_time: false }, { use_limit: 9 }, { valid_until: '2099-01-01' }])
    await assert.rejects(s.open({ ...e, ...x }, 'password'), CHANGED);
  await assert.rejects(s.open({ ...e, origin: O + '|x' }, 'password'), CHANGED);
  await assert.rejects(s.open(e, 'constructor'), /no longer holds/);
});
T('store: a missing or wrong key never makes a new one', async () => {
  const { s, keys } = await made(),
    before = fs.readFileSync(s.file, 'utf8'),
    [id, key] = [...keys.m][0];
  keys.m.clear();
  await assert.rejects(s.open(s.get('shop'), 'password'), /not in the system keychain/);
  await assert.rejects(s.put({ name: 'new', origin: O }, V), /not in the system keychain/);
  await assert.rejects(s.create(), /already/);
  assert.equal(keys.m.size, 0);
  keys.m.set(id, crypto.randomBytes(32));
  await assert.rejects(s.open(s.get('shop'), 'password'), CHANGED);
  keys.get = async () => {
    throw new KeychainError(4);
  };
  await assert.rejects(s.open(s.get('shop'), 'password'), /keychain is locked/);
  assert.equal(fs.readFileSync(s.file, 'utf8'), before);
  keys.get = async () => Buffer.from(key);
  assert.equal(await s.open(s.get('shop'), 'password'), V.password);
});
T('store: a keychain that does not keep the key leaves nothing behind', async () => {
  const home = tmp(),
    keys = fakeKeys();
  keys.set = async () => {};
  await assert.rejects(new LoginStore(home, { keys }).create(), /did not keep/);
  assert.deepEqual(fs.readdirSync(home), []);
});
T('store: no nonce is used twice, and the data key is renewed in time', async () => {
  const { s, raw } = await made({}, { maxSeals: 12 }),
    seen = new Set();
  let n = 0,
    wrapped = new Set();
  for (let i = 0; i < 40; i++) {
    await s.put({ name: 'shop', origin: O }, V, { replace: true });
    const d = raw();
    wrapped.add(d.unlock.wrapped_key);
    assert.ok(d.seals <= 12);
    for (const v of Object.values(d.logins[0].sealed)) {
      seen.add(v.slice(3, 19));
      n++;
    }
  }
  assert.equal(seen.size, n);
  assert.ok(wrapped.size > 5, 'new data keys were made');
  assert.equal(await s.open(s.get('shop'), 'totp_seed'), SEED);
});
T('store: the size of a value shows only in steps', () => {
  const sizes = new Set(['a', 'a'.repeat(60), 'é'.repeat(40)].map((v) => pad(v).length));
  assert.deepEqual([...sizes], [128]);
  assert.equal(pad('x'.repeat(300)).length % 128, 0);
});
T('store: use limits, pausing, and removing', async () => {
  const { s, home, keys } = await made({ use_limit: 2 }),
    c = new Credentials(home, { store: s });
  await c.used('shop');
  await c.used('shop');
  assert.throws(() => c.usable('shop', O), /use limit/);
  await assert.rejects(c.used('shop'), /use limit/);
  await c.pause('shop');
  assert.throws(() => c.usable('shop', O), /paused/);
  await c.resume('shop');
  assert.throws(() => c.usable('shop', O), /use limit/);
  // Locked: pausing still works, and holds once the key is back.
  const k = new Map(keys.m);
  keys.m.clear();
  await c.pause('shop');
  assert.throws(() => c.usable('shop', O), /paused/);
  await assert.rejects(c.resume('shop'));
  for (const [a, b] of k) keys.m.set(a, b);
  await assert.rejects(s.used('shop'), /paused/);
  await s.put({ name: 'two', origin: O }, V);
  assert.throws(() => c.usable('shop', O), /paused/);
  assert.ok(!fs.existsSync(path.join(home, 'logins.paused')));
  await c.remove('shop');
  assert.deepEqual(
    c.list().map((x) => x.name),
    ['two'],
  );
});
T('store: what a model may know, and codes', async () => {
  const { s, home } = await made(),
    c = new Credentials(home, { store: s, now: () => 59000 });
  assert.deepEqual(c.view(), [{ name: 'shop', origin: O, holds: ['username', 'password', 'one-time code'], paused: false }]);
  assert.equal((await c.value(c.usable('shop', O), 'code')).typed, '287082');
  for (const v of [
    { totp_seed: 'steam://ABC' },
    { totp_seed: 'no!' },
    { password: '' },
    {},
    { cvc: '123' },
    { password: 'x'.repeat(5000) },
  ])
    await assert.rejects(s.put({ name: 'bad', origin: O }, v));
  for (const o of ['http://shop.example', 'https://shop.example/a', 'x']) await assert.rejects(s.put({ name: 'bad', origin: o }, V));
  assert.equal(s.list().length, 1);
});
T('store: with a broken store nothing is used, not even an old list', async () => {
  const { s, home } = await made(),
    c = new Credentials(home, { store: s, read: async () => 'invented' });
  new Credentials(tmp()).add({ name: 'x', origin: O, sources: { password: 'pass=web/x' } }); // with no store: as before, at once
  await c.add({ name: 'mail', origin: O, sources: { password: 'pass=web/mail' } });
  assert.equal((await c.value(await c.prove('mail', O), 'password')).typed, 'invented');
  fs.writeFileSync(s.file, '{}');
  fs.writeFileSync(
    c.file,
    JSON.stringify([{ name: 'mail', origin: O, sources: { password: { via: 'pass', ref: 'web/mail' } }, use_count: 0, paused: false }]),
  );
  assert.deepEqual(c.view(), []);
  assert.throws(() => c.get('shop'), CHANGED);
  assert.throws(() => c.usable('mail', O), /not been confirmed/);
  assert.throws(() => new Credentials(home).usable('mail', O), /not been confirmed/, 'also with the store switched off');
});
T('store: an old login counts once the user has confirmed it, as it was shown', async () => {
  const { s, home } = await made(),
    c = new Credentials(home, { store: s, read: async () => 'invented' }),
    old = (ref) =>
      fs.writeFileSync(
        c.file,
        JSON.stringify([
          { name: 'mail', origin: O, sources: { password: { via: 'pass', ref } }, use_limit: 3, use_count: 1, paused: true },
        ]),
      );
  old('web/mail');
  const seen = c.get('mail');
  old('web/bank');
  await assert.rejects(c.confirm('mail', seen), /changed meanwhile/);
  old('web/mail');
  await assert.rejects(c.moveToStore('mail'), /not been confirmed/);
  await c.confirm('mail', seen);
  const e = c.get('mail');
  assert.deepEqual([e.store, e.local, e.use_limit, e.use_count, e.paused], [true, false, 3, 1, true]);
  assert.equal(fs.readFileSync(c.file, 'utf8'), '[]');
});
T('store: moving in, reading again and moving back', async () => {
  const { s, home } = await made();
  let vault = { ...V };
  const c = new Credentials(home, { store: s, read: async (x, { kind }) => vault[kind] }),
    ref = 'bitwarden=11111111-2222-4333-8444-555555555555';
  await c.add({ name: 'bank', origin: O, sources: { username: ref, password: ref, totp_seed: ref }, use_limit: 7, ask_each_time: false });
  await c.used('bank');
  assert.deepEqual(await c.moveToStore('bank'), ['username', 'password']);
  let e = c.get('bank');
  assert.equal(e.local, true);
  assert.deepEqual([e.use_count, e.use_limit, e.ask_each_time, Object.keys(e.sources).length], [1, 7, false, 2]);
  assert.ok(!fs.existsSync(c.file), 'the old list is not used');
  await assert.rejects(c.value(e, 'code'), /holds no one-time code/);
  vault.password = 'invented-new';
  assert.equal((await c.value(e, 'password')).typed, V.password);
  await c.refresh('bank');
  assert.equal((await c.value(c.get('bank'), 'password')).typed, 'invented-new');
  assert.equal(c.get('bank').use_count, 1);
  await c.moveBack('bank');
  e = c.get('bank');
  assert.ok(!e.local);
  assert.deepEqual([e.use_count, e.use_limit, e.ask_each_time, Object.keys(e.sources).length], [1, 7, false, 3]);
  assert.deepEqual(
    s.list().map((x) => [x.name, x.local]),
    [
      ['shop', true],
      ['bank', false],
    ],
  );
  assert.deepEqual(await c.moveToStore('bank', { seed: true }), ['username', 'password', 'totp_seed']);
  await assert.rejects(c.moveBack('shop'), /typed in here/);
  // One of the same name in the old list: the store counts.
  fs.writeFileSync(c.file, JSON.stringify([{ name: 'bank', origin: O, sources: {}, use_count: 0, paused: false }]));
  assert.equal(c.list().filter((x) => x.name === 'bank').length, 1);
  assert.equal(c.get('bank').local, true);
});
T('store: a move that fails leaves the login where it was', async () => {
  const { s, home, keys } = await made(),
    c = new Credentials(home, { store: s, read: async () => 'invented' });
  await c.add({ name: 'mail', origin: O, sources: { password: 'pass=web/mail' } });
  keys.m.clear();
  await assert.rejects(c.moveToStore('mail'));
  assert.ok(!c.get('mail').local);
});
T('store: passphrase, and both', async () => {
  for (const mode of ['passphrase', 'both']) {
    const home = tmp(),
      keys = fakeKeys();
    let now = Date.now();
    const unlocked = fakeUnlocked(tmp(), () => now),
      s = new LoginStore(home, { keys, unlocked });
    await assert.rejects(s.create(mode, 'short'), /16 characters/);
    await s.create(mode, PHRASE);
    assert.equal(keys.m.size, mode === 'both' ? 1 : 0);
    await assert.rejects(s.put({ name: 'shop', origin: O }, V), /locked.*unlock local/);
    await assert.rejects(s.unlock('not the right phrase at all'), /not unlocked/);
    await s.unlock(PHRASE);
    await s.put({ name: 'shop', origin: O }, V);
    assert.equal(await s.open(s.get('shop'), 'password'), V.password);
    now += UNLOCK_HOURS * 36e5 + 1;
    await assert.rejects(s.open(s.get('shop'), 'password'), /locked/);
    assert.deepEqual(fs.readdirSync(unlocked.folder()), [], 'gone after 8 hours');
    await s.unlock(PHRASE);
    await s.lock();
    await assert.rejects(s.open(s.get('shop'), 'password'), /locked/);
    if (mode === 'both') {
      keys.m.clear();
      await assert.rejects(s.unlock(PHRASE), /not in the system keychain/);
    }
  }
});
T('store: weak or huge passphrase settings in the file are refused', async () => {
  const s = new LoginStore(tmp(), { keys: fakeKeys(), unlocked: fakeUnlocked() });
  await s.create('passphrase', PHRASE);
  const good = JSON.parse(fs.readFileSync(s.file, 'utf8'));
  for (const k of [{ N: 1024 }, { N: 2 ** 30 }, { N: 131073 }, { r: 1 }, { p: 1000 }, { name: 'pbkdf2' }, { salt: 'AA' }]) {
    fs.writeFileSync(s.file, JSON.stringify({ ...good, unlock: { ...good.unlock, kdf: { ...good.unlock.kdf, ...k } } }, null, 1));
    await assert.rejects(s.unlock(PHRASE), CHANGED);
  }
});
T('passphrases: the random one is long and different each time', () => {
  const l = Array.from({ length: 200 }, newPassphrase);
  assert.equal(new Set(l).size, 200);
  for (const p of l) assert.match(checkPassphrase(p), /^([a-z0-9]{5}-){4}[a-z0-9]{5}$/);
  for (const p of ['', 'aaaaaaaaaaaaaaaaaaaa', 'abc', undefined]) assert.throws(() => checkPassphrase(p));
});
T('store: links, shared files and other owners are refused', async () => {
  const { s, home } = await made();
  fs.chmodSync(s.file, 0o644);
  assert.throws(() => s.list(), /other users/);
  fs.chmodSync(s.file, 0o600);
  const real = path.join(home, 'real.json');
  fs.renameSync(s.file, real);
  fs.symlinkSync(real, s.file);
  assert.throws(() => s.list(), CHANGED);
  await assert.rejects(s.create(), /already/);
});
T('memory folder: a folder on a disk, or one others can read, is refused', () => {
  assert.equal(memoryFolder(''), '');
  assert.equal(memoryFolder('/nonexistent'), '');
  assert.equal(memoryFolder('/etc'), '');
  if (process.platform !== 'linux') return;
  const d = fs.mkdtempSync('/dev/shm/hands-st-');
  try {
    assert.equal(memoryFolder(d), d);
    fs.chmodSync(d, 0o755);
    assert.equal(memoryFolder(d), '');
  } finally {
    fs.rmSync(d, { recursive: true });
  }
});
T('store: with no memory-only place it stays locked and writes nothing', async () => {
  const s = new LoginStore(tmp(), {
    keys: fakeKeys(),
    unlocked: new UnlockedKey({
      folder: () => '',
      call: async () => {
        throw new Error('none');
      },
    }),
  });
  await s.create('passphrase', PHRASE);
  await assert.rejects(s.unlock(PHRASE), /no memory-only place/);
  assert.deepEqual(fs.readdirSync(s.home), ['logins.json', 'logins.open']);
  assert.doesNotMatch(fs.readFileSync(path.join(s.home, 'logins.open'), 'utf8'), /share|tag/, 'it only says that the store is closed');
});
T('keychain call: one that never answers is ended', async () => {
  const f = path.join(tmp(), 'stuck.mjs');
  fs.writeFileSync(f, 'process.stdout.write("x".repeat(32)); setInterval(() => {}, 1000);');
  const t = Date.now();
  await assert.rejects(keychain('get', 'x', { helper: f, timeout: 1500 }), /did not answer/);
  assert.ok(Date.now() - t < 10000);
});
const worker = (home, key, times) =>
  spawn(process.execPath, [path.resolve('test/store-worker.mjs'), home, key, String(times)], { stdio: ['ignore', 'pipe', 'pipe'] });
T('store: six writers at once lose nothing', async () => {
  const { s, home, keys } = await made(),
    key = [...keys.m.values()][0].toString('hex'),
    ps = Array.from({ length: 6 }, () => worker(home, key, 10));
  for (const [code] of await Promise.all(ps.map((p) => once(p, 'close')))) assert.equal(code, 0);
  assert.equal(s.get('shop').use_count, 60);
  assert.deepEqual(fs.readdirSync(home), ['logins.json']);
});
T('store: killed at any moment, the file is the old one or the new one', async () => {
  const { s, home, keys } = await made(),
    key = [...keys.m.values()][0].toString('hex');
  let last = 0;
  for (let i = 0; i < 25; i++) {
    const p = worker(home, key, 1e6);
    await once(p.stdout, 'data');
    await new Promise((r) => setTimeout(r, 5 + i * 3));
    p.kill('SIGKILL');
    await once(p, 'close');
    assert.equal(await s.open(s.get('shop'), 'password'), V.password);
    await s.used('shop'); // the dead lock is taken over
    const n = s.get('shop').use_count;
    assert.ok(n > last);
    last = n;
  }
  assert.ok(last > 25, 'the writers did write');
});
T('the format: the published test values', () => {
  const v = JSON.parse(fs.readFileSync(new URL('./vectors/login-store-v1.json', import.meta.url), 'utf8')),
    b = (h) => Buffer.from(h, 'hex'),
    wrap = derive(b(v.device_key), 'device-wrap'),
    d = v.file,
    dek = decrypt(wrap, d.unlock.wrapped_key, `dek|${d.store_id}`);
  assert.equal(wrap.toString('hex'), v.wrap_key);
  assert.equal(dek.toString('hex'), v.data_key);
  assert.equal(derive(dek, 'store-items').toString('hex'), v.items_key);
  assert.equal(derive(dek, 'store-file').toString('hex'), v.file_key);
  for (const x of v.values) {
    assert.equal(itemAad(d.store_id, d.logins[0], x.field), x.aad);
    const p = decrypt(b(v.items_key), d.logins[0].sealed[x.field].slice(3), x.aad);
    assert.equal(JSON.parse(p).v, x.value);
    assert.equal(
      'v1.' + encrypt(b(v.items_key), pad(x.value), x.aad, Buffer.from(d.logins[0].sealed[x.field].slice(3), 'base64url').subarray(0, 12)),
      d.logins[0].sealed[x.field],
    );
  }
  const { mac, ...body } = d;
  assert.equal(crypto.createHmac('sha256', b(v.file_key)).update(canonical(body)).digest('base64url'), mac);
});
T('the command line: off by default, and only for a person at a terminal', () => {
  const home = tmp(),
    bin = path.resolve('bin/hands.mjs'),
    env = { ...process.env };
  delete env.HANDS_LOCAL_STORE;
  const tty = (a, e = env, input = '') =>
    spawnSync('script', ['-qec', [process.execPath, bin, ...a, '--home', home].map((x) => `'${x}'`).join(' '), '/dev/null'], {
      encoding: 'utf8',
      env: e,
      input,
    }).stdout;
  const on = { ...env, HANDS_LOCAL_STORE: '1' },
    cmds = [
      ['login', 'store', 'passphrase'],
      ['login', 'move', 'shop', '--to', 'local'],
      ['login', 'refresh', 'shop'],
      ['login', 'confirm', 'shop'],
      ['login', 'unlock', 'local'],
      ['login', 'add', 'shop', '--to', 'local', '--site', O],
    ];
  for (const c of cmds) {
    const r = spawnSync(process.execPath, [bin, ...c, '--home', home], { encoding: 'utf8', env: on, input: '' });
    assert.equal(r.status, 2, c.join(' '));
    assert.match(r.stderr, /Only a person/);
  }
  if (spawnSync('script', ['--version']).status !== 0) return;
  for (const c of cmds) assert.match(tty(c), /not released yet/, c.join(' '));
  assert.deepEqual(fs.readdirSync(home), []);
  assert.doesNotMatch(spawnSync(process.execPath, [bin, '--help', 'x'], { encoding: 'utf8', env }).stderr, /login store/);
});
