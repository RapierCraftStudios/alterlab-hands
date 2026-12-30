// SPDX-License-Identifier: Apache-2.0
// The real keychain library with GNOME Keyring. Run by test/keychain.sh; skipped elsewhere. Invented logins only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { keychain, systemKeychain, UnlockedKey } from '../src/device-key.mjs';
import { LoginStore } from '../src/store.mjs';
const skip = !process.env.HANDS_KEYCHAIN_TEST,
  O = 'https://shop.example',
  V = { username: 'invented-user', password: 'invented-pass-1' },
  bin = path.resolve('bin/hands.mjs'),
  T = (n, f) => test(n, { skip, timeout: 120000 }, f),
  tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-kc-'));
/** The command line at a terminal, with what the person types. */
const tty = (home, a, input = '', env = {}) =>
  spawnSync('script', ['-qec', [process.execPath, bin, ...a, '--home', home].map((x) => `'${x}'`).join(' '), '/dev/null'], {
    encoding: 'utf8',
    input,
    timeout: 60000,
    env: { ...process.env, HANDS_LOCAL_STORE: '1', ...env },
  }).stdout;
/** The same, but each answer is typed only after its question appears, so an answer that shows was shown by Hands. */
const talk = (home, a, answers) =>
  new Promise((ok, no) => {
    const p = spawn('script', ['-qec', [process.execPath, bin, ...a, '--home', home].map((x) => `'${x}'`).join(' '), '/dev/null'], {
        env: { ...process.env, HANDS_LOCAL_STORE: '1' },
      }),
      t = setTimeout(() => (p.kill('SIGKILL'), no(new Error('no end: ' + out))), 60000);
    let out = '',
      from = 0;
    p.stdout.on('data', (b) => {
      out += b;
      while (answers.length && answers[0][0].test(out.slice(from))) {
        from = out.length;
        const text = answers.shift()[1];
        setTimeout(() => p.stdin.write(typeof text === 'function' ? text(out) : text), 150);
      }
    });
    p.on('close', () => {
      clearTimeout(t);
      ok(out);
    });
  });
let home, s;
T('real keychain: make, save, read; the key is not in the folder', async () => {
  home = tmp();
  s = new LoginStore(home);
  const id = await s.create();
  await s.put({ name: 'shop', origin: O }, V);
  assert.equal(await s.open(s.get('shop'), 'password'), V.password);
  const key = await systemKeychain.get(id);
  assert.equal(key.length, 32);
  const all = Buffer.concat(fs.readdirSync(home).map((f) => fs.readFileSync(path.join(home, f))));
  for (const e of ['base64', 'base64url', 'hex']) assert.ok(!all.includes(key.toString(e)));
  assert.equal(await systemKeychain.get('no-such'), null);
});
T('real keychain: a copy of the folder without the keychain opens nothing', async () => {
  const copy = tmp();
  fs.cpSync(home, copy, { recursive: true });
  const c = new LoginStore(copy, { keys: { get: async () => null } });
  await assert.rejects(c.open(c.get('shop'), 'password'), /not in the system keychain/);
});
T('real keychain: the command line, typed by a person', async () => {
  const h = tmp();
  let o = tty(h, ['login', 'store', 'keychain']);
  assert.match(o, /Made\. Your system keychain/);
  o = tty(h, ['login', 'store', 'keychain']);
  assert.match(o, /already/);
  const c = new LoginStore(h);
  await c.put({ name: 'shop', origin: O }, V);
  assert.match(tty(h, ['login', 'list']), /shop\thttps:\/\/shop\.example\tusername, password/);
  assert.match(tty(h, ['login', 'pause', 'shop']), /Paused/);
  assert.equal(c.get('shop').paused, true);
  assert.match(tty(h, ['login', 'resume', 'shop']), /Resumed/);
  assert.match(tty(h, ['login', 'remove', 'shop']), /Deleted from the login store/);
  assert.equal(c.list().length, 0);
});
T('passphrase at the terminal: made, unlocked for 8 hours, locked; never shown', async () => {
  const h = tmp(),
    p = 'an invented phrase for tests';
  let o = await talk(
    h,
    ['login', 'store', 'passphrase'],
    [
      [/Choose a passphrase.*: /, p + '\r'],
      [/Once more: /, p + '\r'],
    ],
  );
  assert.ok(!o.includes('invented'), 'not shown');
  assert.match(o, /Made\. Open it with/, o);
  o = await talk(h, ['login', 'unlock', 'local'], [[/Passphrase.*: /, p + '\r']]);
  assert.ok(!o.includes('invented'), 'not shown');
  assert.match(o, /Unlocked for Hands for 8 hours/, o);
  const c = new LoginStore(h);
  await c.put({ name: 'shop', origin: O }, V);
  assert.equal(await c.open(c.get('shop'), 'password'), V.password);
  o = tty(h, ['login', 'lock']);
  assert.match(o, /the login store is locked/);
  await assert.rejects(c.open(c.get('shop'), 'password'), /locked/);
  assert.match(await talk(h, ['login', 'unlock', 'local'], [[/Passphrase.*: /, 'wrong wrong wrong wrong\r']]), /not unlocked/);
});
T('a random passphrase, and a login typed in at the terminal', async () => {
  const h = tmp();
  let o = await talk(
    h,
    ['login', 'store', 'passphrase'],
    [
      [/Choose a passphrase.*: /, '\r'],
      [/last 5 characters.*: /, (s) => s.match(/shown only now: (\S+)/)[1].slice(-5) + '\r'],
    ],
  );
  const p = o.match(/shown only now: (\S+)/)[1];
  assert.match(await talk(h, ['login', 'unlock', 'local'], [[/Passphrase.*: /, p + '\r']]), /Unlocked/);
  o = await talk(
    h,
    ['login', 'add', 'shop', '--to', 'local', '--site', O],
    [
      [/Username.*: /, 'invented-user\r'],
      [/Password.*: /, V.password + '\r'],
      [/Seed.*: /, '\r'],
    ],
  );
  assert.match(o, /Added for https:\/\/shop\.example only/, o);
  assert.ok(!o.includes(V.password));
  const c = new LoginStore(h);
  assert.equal(await c.open(c.get('shop'), 'password'), V.password);
  assert.equal(await c.open(c.get('shop'), 'username'), V.username);
  await c.lock();
});
T('move, refresh and move back, typed at the terminal; the first place is a stand-in for pass', async () => {
  const h = tmp(),
    d = tmp(),
    vault = path.join(d, 'vault'),
    old = process.env.PATH;
  fs.writeFileSync(vault, 'invented-one');
  fs.writeFileSync(
    path.join(d, 'pass'),
    `#!/bin/sh\ncase "$2" in web/seed) echo GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ;; *) cat ${vault};; esac\n`,
    { mode: 0o755 },
  );
  process.env.PATH = `${d}:${old}`;
  try {
    tty(h, ['login', 'store', 'keychain']);
    assert.match(
      tty(h, ['login', 'add', 'shop', '--site', O, '--password', 'pass=web/shop', '--code', 'pass=web/seed', '--uses', '5']),
      /Added/,
    );
    const c = new LoginStore(h),
      first = c.get('shop');
    assert.match(await talk(h, ['login', 'move', 'shop', '--to', 'local'], [[/on this computer\?/, 'n\r']]), /Nothing was moved/);
    assert.equal(c.get('shop').local, false);
    let o = await talk(
      h,
      ['login', 'move', 'shop', '--to', 'local'],
      [
        [/on this computer\?/, 'y\r'],
        [/codes too\?/, 'n\r'],
      ],
    );
    assert.match(o, /Moved: password\. /, o);
    assert.doesNotMatch(o, /invented-one|GEZDGNBV/);
    assert.deepEqual(Object.keys(c.get('shop').sources), ['password']);
    fs.writeFileSync(vault, 'invented-two');
    assert.match(tty(h, ['login', 'refresh', 'shop']), /Read again/);
    assert.equal(await c.open(c.get('shop'), 'password'), 'invented-two');
    assert.equal(c.get('shop').use_limit, 5);
    assert.match(tty(h, ['login', 'move', 'shop', '--to', 'previous']), /Moved back/);
    const back = c.get('shop');
    assert.deepEqual({ ...back, version: 0, key: 0 }, { ...first, version: 0, key: 0 });
    assert.ok(!fs.existsSync(path.join(h, 'credentials.json')));
  } finally {
    process.env.PATH = old;
  }
});
T('no keychain running: a clear error, and nothing falls back to kernel memory', async () => {
  const old = process.env.DBUS_SESSION_BUS_ADDRESS,
    h = tmp();
  process.env.DBUS_SESSION_BUS_ADDRESS = 'unix:path=/nonexistent';
  try {
    await assert.rejects(new LoginStore(h).create(), /keychain/);
    assert.deepEqual(fs.readdirSync(h), []);
    await assert.rejects(
      s.open(s.get('shop'), 'password'),
      (e) => /keychain/.test(e.message) && !/not in the system keychain/.test(e.message),
    );
  } finally {
    process.env.DBUS_SESSION_BUS_ADDRESS = old;
  }
});
T('a bus that never answers is given up, and Hands keeps running', async () => {
  const f = path.join(tmp(), 'bus'),
    srv = net.createServer((c) => c.on('error', () => {})).listen(f),
    old = process.env.DBUS_SESSION_BUS_ADDRESS;
  let ticks = 0;
  const t = setInterval(() => ticks++, 50);
  process.env.DBUS_SESSION_BUS_ADDRESS = `unix:path=${f}`;
  try {
    await assert.rejects(keychain('get', 'x', { timeout: 2000 }), /did not answer/);
    assert.ok(ticks > 20);
  } finally {
    process.env.DBUS_SESSION_BUS_ADDRESS = old;
    clearInterval(t);
    srv.close();
  }
});
T('a locked keychain says so, and is not taken for a missing key', async () => {
  const r = spawnSync(
    'dbus-send',
    [
      '--session',
      '--print-reply',
      '--dest=org.freedesktop.secrets',
      '/org/freedesktop/secrets',
      'org.freedesktop.Secret.Service.Lock',
      'array:objpath:/org/freedesktop/secrets/collection/login',
    ],
    { encoding: 'utf8' },
  );
  assert.equal(r.status, 0, r.stderr);
  let got;
  await keychain('get', s.list().length ? JSON.parse(fs.readFileSync(s.file)).store_id : '', { timeout: 8000 }).then(
    (v) => (got = v),
    (e) => (got = e),
  );
  console.log(`LOCKED KEYCHAIN GIVES ${got instanceof Error ? got.message : got}`);
  assert.ok(got instanceof Error, 'an error, not "no such key"');
});
test('kernel keyring: kept, read by another process, dropped', { skip: !process.env.HANDS_KERNEL_TEST }, async () => {
  const u = new UnlockedKey({ folder: () => '' }),
    id = `test-${process.pid}`,
    key = Buffer.alloc(32, 7);
  assert.equal(await u.keep(id, key), 'kernel');
  assert.ok((await new UnlockedKey({ folder: () => '' }).get(id)).equals(key));
  await u.drop(id);
  assert.equal(await u.get(id), null);
});
