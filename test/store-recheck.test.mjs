// SPDX-License-Identifier: Apache-2.0
// What was still open in the login store after its re-check of 24 December 2026, and the Medium and Low findings of the first review.
// The name starts with the finding's number. Invented logins and keys; the keychain and the kernel keyring are stand-ins.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { Credentials } from '../src/credentials.mjs';
import { UnlockedKey, keychain } from '../src/device-key.mjs';
import { LoginStore, canonical, checkPassphrase, decrypt, derive } from '../src/store.mjs';
import { fakeKeys } from './stored.mjs';
const O = 'https://shop.example',
  V = { username: 'invented-user', password: 'invented-pass-1' },
  PHRASE = 'an invented phrase for tests',
  linux = process.platform === 'linux',
  bin = path.resolve('bin/hands.mjs'),
  CHANGED = /changed outside Hands/,
  tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-rc-')),
  pause = (ms) => new Promise((r) => setTimeout(r, ms));
process.env.HOME = tmp(); // what Hands keeps outside its folder goes here
const T = (n, f) => test(n, { skip: process.platform === 'win32', timeout: 60000 }, f),
  L = (n, f) => test(n, { skip: !linux, timeout: 60000 }, f);
const none = async () => {
  throw new Error('none');
};
async function made(o = {}) {
  const home = tmp(),
    keys = fakeKeys(),
    s = new LoginStore(home, { keys, ...o });
  await s.create();
  await s.put({ name: 'shop', origin: O }, V);
  return { home, keys, s, text: () => fs.readFileSync(s.file, 'utf8'), write: (t) => fs.writeFileSync(s.file, t) };
}
const old = (home, l) =>
    fs.writeFileSync(
      path.join(home, 'credentials.json'),
      JSON.stringify([
        { name: 'mail', origin: O, sources: { password: { via: 'pass', ref: 'web/mail' } }, use_count: 0, paused: false, ...l },
      ]),
    ),
  cli = (home, a, env = {}) =>
    spawnSync(process.execPath, [bin, ...a, '--home', home], {
      encoding: 'utf8',
      timeout: 30000,
      env: { ...process.env, HANDS_LOCAL_STORE: '1', ...env },
    });
/** The command at a terminal. Each answer is typed once its question is there. */
async function terminal(home, a, answers, env = {}) {
  const p = spawn('script', ['-qec', [process.execPath, bin, ...a, '--home', home].map((x) => `'${x}'`).join(' '), '/dev/null'], {
    env: { ...process.env, HANDS_LOCAL_STORE: '1', ...env },
  });
  let out = '',
    from = 0;
  const end = once(p, 'close'),
    t = setTimeout(() => p.kill('SIGKILL'), 25000);
  p.stdout.on('data', (b) => {
    out += b;
    while (answers.length && answers[0][0].test(out.slice(from))) {
      from = out.length;
      const x = answers.shift()[1];
      setTimeout(() => p.stdin.write(typeof x === 'function' ? x(out) : x), 100);
    }
  });
  const [code] = await end;
  clearTimeout(t);
  return { out, code };
}

// ----- C3: the old list never counts again once there was a store -----
T('C3: a store file that is gone does not bring the old list back, also with the store switched off', async () => {
  const { home, s } = await made(),
    link = path.join(tmp(), 'link');
  fs.symlinkSync(home, link);
  old(home);
  for (const h of [home, link]) assert.throws(() => new Credentials(h).usable('mail', O), /not been confirmed/, 'the file is there');
  fs.rmSync(s.file);
  for (const h of [home, link]) {
    assert.throws(() => new Credentials(h).usable('mail', O), /not been confirmed/, 'the file is gone');
    assert.deepEqual(new Credentials(h).view(), []);
  }
  fs.symlinkSync('/nonexistent', s.file);
  assert.throws(() => new Credentials(home).usable('mail', O), /not been confirmed/, 'a link to nothing');
  const other = tmp();
  old(other);
  assert.equal(new Credentials(other).usable('mail', O).name, 'mail', 'a folder that never had a store is as before');
});
L('C3: what the user confirms is shown in full, and as it is', async () => {
  const { home } = await made(),
    long = `https://${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}.evil-end.example`,
    ref = `op://Test/${'x'.repeat(280)}/end-of-it`;
  old(home, { origin: long, sources: { password: { via: 'op', ref } } });
  let r = await terminal(home, ['login', 'confirm', 'mail'], [[/is it right\?/, 'n\r']]);
  const flat = r.out.replace(/\r?\n/g, '');
  assert.ok(flat.includes(long), r.out);
  assert.ok(flat.includes(ref), r.out);
  old(home, { sources: { password: { via: 'op', ref: 'op://Test/Shop\u200b/pass\u202eword' } } });
  r = await terminal(home, ['login', 'confirm', 'mail'], [[/is it right\?/, 'n\r']]);
  assert.match(r.out, /Shop\\u200b\/pass\\u202eword/);
  old(home, { sources: { password: { via: 'sh', ref: 'rm' } } });
  r = await terminal(home, ['login', 'confirm', 'mail'], [[/is it right\?/, 'y\r']]);
  assert.doesNotMatch(r.out, /is it right/);
  assert.equal(r.code, 1);
});

// ----- C4 -----
L('C4: a wrong answer about the passphrase ends for that reason, with nothing made', async () => {
  const home = tmp(),
    r = await terminal(
      home,
      ['login', 'store', 'passphrase'],
      [
        [/Choose a passphrase/, '\r'],
        [/last 5/, 'wrong\r'],
      ],
    );
  assert.match(r.out, /Not the same\. Nothing was made/);
  assert.equal(r.code, 1);
  assert.ok(!fs.existsSync(path.join(home, 'logins.json')));
});

// ----- H1 -----
T('H1: a pause makes the login another one for an approval, also when it is lifted again', async () => {
  const { s, home } = await made(),
    c = new Credentials(home, { store: s, read: async () => 'invented' });
  await c.add({ name: 'mail', origin: O, sources: { password: 'pass=web/mail' } });
  for (const n of ['shop', 'mail']) {
    const { key } = await c.prove(n, O);
    await c.pause(n);
    await c.resume(n);
    assert.notEqual((await c.prove(n, O)).key, key, n);
    await assert.rejects(s.used(n, key), /changed meanwhile/);
  }
});
T('H1: the last look needs no wait, and sees a pause, another login, an edit and a lock', async () => {
  const { s, home, text, write } = await made(),
    c = new Credentials(home, { store: s }),
    e = await c.prove('shop', O),
    good = text();
  assert.equal(c.again('shop', O).key, e.key);
  await s.put({ name: 'second', origin: O }, V);
  assert.equal(c.again('shop', O).key, e.key, 'a change of another login does not matter');
  const now = text();
  write(now.replace('"paused": false', '"paused": true'));
  assert.throws(() => c.again('shop', O), /changed outside|paused/);
  write(now.replace(O, 'https://evil.example'));
  assert.throws(() => c.again('shop', O));
  write(good);
  assert.equal(c.again('shop', O).key, e.key);
  fs.writeFileSync(path.join(home, 'logins.paused'), 'shop\n', { mode: 0o600 });
  assert.throws(() => c.again('shop', O), /paused/);
});

// ----- H2 -----
const phrased = async (o = {}, home = tmp()) => {
  const s = new LoginStore(home, { keys: fakeKeys(), unlocked: new UnlockedKey({ call: none, folder: () => '', ...o }) });
  await s.create('passphrase', PHRASE);
  return s;
};
T('H2: a store that the keychain opens is not reported as locked', async () => {
  const { s, home } = await made();
  assert.equal(await s.lock(), null);
  const r = cli(home, ['login', 'lock']);
  assert.doesNotMatch(r.stdout, /login store is locked/);
  assert.match(r.stdout, /keychain/);
  assert.equal(r.status, 1);
});
L('H2: a key left in the runtime folder of another session is reported, also after a second unlock', async () => {
  const [a, b] = [tmp(), tmp()];
  let dir = a;
  const s = await phrased({ folder: () => dir });
  await s.unlock(PHRASE);
  dir = b;
  await s.unlock(PHRASE);
  assert.equal(fs.readdirSync(a).length, 1);
  assert.equal(await s.lock(), false, 'the first folder still has it');
  assert.equal(await s.lock(), false, 'and it is said again');
  dir = a;
  await s.lock();
  assert.deepEqual([fs.readdirSync(a), fs.readdirSync(b)], [[], []]);
});
L('H2: the command fails when a remainder is left', async () => {
  const [a, b] = [0, 1].map(() => fs.mkdtempSync('/dev/shm/hands-rc-'));
  try {
    const s = await phrased({ folder: () => a });
    await s.unlock(PHRASE);
    const r = cli(s.home, ['login', 'lock'], { XDG_RUNTIME_DIR: b });
    assert.match(r.stdout, /remainder/);
    assert.equal(r.status, 1);
    await s.put({ name: 'shop', origin: O }, V).then(
      () => assert.fail('open'),
      (e) => assert.match(e.message, /locked/),
    );
  } finally {
    for (const d of [a, b]) fs.rmSync(d, { recursive: true });
  }
});
L('H2: a lock during the very first unlock counts, even when its own file could not be replaced', async () => {
  const dir = tmp();
  let s,
    during = true;
  const o = { folder: () => dir };
  s = await phrased(o);
  const keep = s.unlocked.keep.bind(s.unlocked),
    rename = fs.renameSync;
  s.unlocked.keep = async (...a) => {
    const r = await keep(...a);
    if (during) {
      during = false;
      fs.renameSync = (f, to) => {
        if (String(to).endsWith('logins.open')) throw new Error('invented failure');
        return rename(f, to);
      };
      const l = s.lock().catch(() => {});
      await pause(50);
      fs.renameSync = rename;
      s.later = l;
    }
    return r;
  };
  await assert.rejects(s.unlock(PHRASE), /meanwhile/);
  await s.later;
  await assert.rejects(s.put({ name: 'shop', origin: O }, V), /locked/);
});
L('H2: of two unlocks at once, one that says it worked did work', async () => {
  const dir = tmp(),
    s = await phrased({ folder: () => dir }),
    t = new LoginStore(s.home, { keys: s.keys, unlocked: new UnlockedKey({ call: none, folder: () => dir }) }),
    keep = s.unlocked.keep.bind(s.unlocked);
  s.unlocked.keep = async (...a) => {
    const r = await keep(...a);
    await pause(400); // the other one writes its key now
    return r;
  };
  for (let i = 0; i < 3; i++) {
    const r = await Promise.allSettled([s.unlock(PHRASE), pause(100 * i).then(() => t.unlock(PHRASE))]);
    if (r.some((x) => x.status === 'fulfilled')) await s.put({ name: 'shop' + i, origin: O }, V);
    assert.ok(
      r.some((x) => x.status === 'fulfilled'),
      'one of them works',
    );
    await s.lock();
  }
});

// ----- M2 and M3 -----
T('M2: a failure after the file is in place does not delete its only key', async () => {
  const home = tmp(),
    keys = fakeKeys(),
    s = new LoginStore(home, { keys }),
    real = fs.fsyncSync;
  fs.fsyncSync = (fd) => {
    if (fs.fstatSync(fd).isDirectory() && fs.existsSync(s.file)) throw new Error('invented failure');
    return real(fd);
  };
  try {
    await assert.rejects(s.create(), /on the disk/);
  } finally {
    fs.fsyncSync = real;
  }
  assert.equal(keys.m.size, 1);
  await s.put({ name: 'shop', origin: O }, V);
  assert.equal(await s.open(s.get('shop'), 'password'), V.password);
});
T('M2: a failure before the file is in place leaves no key behind', async () => {
  const home = tmp(),
    keys = fakeKeys(),
    s = new LoginStore(home, { keys }),
    real = fs.renameSync;
  fs.renameSync = () => {
    throw new Error('invented failure');
  };
  try {
    await assert.rejects(s.create(), /invented failure/);
  } finally {
    fs.renameSync = real;
  }
  assert.equal(keys.m.size, 0);
  assert.deepEqual(fs.readdirSync(home), []);
});
T('M3: a store that is full says so and stays readable, and its logins still count and pause', async () => {
  const { s } = await made({ maxFile: 12000 });
  let n = 0;
  await assert.rejects(async () => {
    for (; n < 100; n++) await s.put({ name: 'more-' + n, origin: O }, { password: 'é'.repeat(300) });
  }, /full/);
  assert.ok(n > 2 && n < 100);
  assert.equal(s.list().length, n + 1);
  for (let i = 0; i < 12; i++) await s.used('shop');
  assert.equal((await s.pause('shop')).final, true);
  assert.equal(s.get('shop').use_count, 12);
});

// ----- M4 -----
T('M4: a process that dies at any step of its work never blocks the next one', async () => {
  const { s, home, keys } = await made(),
    key = [...keys.m.values()][0].toString('hex'),
    run = (at) => spawnSync(process.execPath, ['test/lock-worker.mjs', home, String(at)], { input: key, encoding: 'utf8' });
  const all = Number(run(0).stdout);
  assert.ok(all > 5);
  run(4); // from here on there is a dead lock to be taken over
  for (let at = 1; at < all + 12; at++) {
    run(at);
    const t = Date.now();
    await s.used('shop');
    assert.ok(Date.now() - t < 2500, `after a death at step ${at}`);
    run(at % 7 || 1);
  }
  await s.used('shop');
  assert.deepEqual(
    fs.readdirSync(home).filter((f) => !/^logins\.json$/.test(f)),
    [],
    'nothing is left behind',
  );
});
T('M4: a lock whose number now belongs to another process is taken over, one that cannot be judged is not', async () => {
  const { s, home } = await made(),
    { me } = await import('../src/store-lock.mjs'),
    l = s.file + '.lock',
    put = (o) => fs.writeFileSync(l, JSON.stringify({ ...me(), ...o }), { mode: 0o600 });
  put({ start: 'long ago' });
  await s.used('shop');
  put({ host: 'another-computer' });
  await assert.rejects(s.used('shop'), /another Hands/);
  put({});
  await assert.rejects(s.used('shop'), /another Hands/, 'this very process is alive');
  fs.rmSync(l);
  assert.deepEqual(fs.readdirSync(home), ['logins.json']);
});

// ----- M5 -----
T('M5: a folder that others can write to is refused', async () => {
  const { s, home } = await made();
  for (const m of [0o770, 0o707, 0o777]) {
    fs.chmodSync(home, m);
    assert.throws(() => s.list(), /other users/, m.toString(8));
    await assert.rejects(s.used('shop'), /other users/);
  }
  fs.chmodSync(home, 0o755);
  assert.equal(s.list().length, 1);
  const up = tmp(),
    in2 = path.join(up, 'a', 'b');
  fs.mkdirSync(in2, { recursive: true });
  fs.chmodSync(path.join(up, 'a'), 0o777);
  await assert.rejects(new LoginStore(in2, { keys: fakeKeys() }).create(), /other users/, 'a folder above it');
  fs.chmodSync(in2, 0o777);
  fs.chmodSync(path.join(up, 'a'), 0o755);
  await assert.rejects(new LoginStore(in2, { keys: fakeKeys() }).create(), /other users/);
});
T('M5: pipes, second names and links are refused in every file of the store, with no wait', async () => {
  const { s, home, keys } = await made(),
    key = [...keys.m.values()][0].toString('hex'),
    use = () => spawnSync(process.execPath, ['test/lock-worker.mjs', home, '0'], { input: key, encoding: 'utf8', timeout: 8000 });
  assert.equal(use().status, 0);
  const good = path.join(tmp(), 'good');
  fs.copyFileSync(s.file, good);
  fs.chmodSync(good, 0o600);
  for (const f of ['logins.json', 'logins.paused']) {
    const p = path.join(home, f);
    for (const make of [() => spawnSync('mkfifo', ['-m', '600', p]), () => fs.linkSync(good, p), () => fs.symlinkSync(good, p)]) {
      fs.rmSync(p, { force: true });
      make();
      const r = use();
      assert.equal(r.signal, null, `${f}: does not wait`);
      assert.match(r.stderr, CHANGED, `${f}: ${make}`);
    }
    fs.rmSync(p);
    if (f === 'logins.json') fs.copyFileSync(good, p);
  }
  assert.equal(use().status, 0);
});
T('M5: the old list is not written through a file that somebody prepared', async () => {
  const home = tmp(),
    c = new Credentials(home),
    victim = path.join(tmp(), 'victim');
  fs.writeFileSync(victim, 'mine');
  fs.symlinkSync(victim, `${c.file}.${process.pid}`);
  c.add({ name: 'mail', origin: O, sources: { password: 'pass=web/mail' } });
  assert.equal(fs.readFileSync(victim, 'utf8'), 'mine');
  assert.equal(c.list().length, 1);
});
T('M5: only files that Hands made itself are tidied up', async () => {
  const { s, home } = await made();
  for (const f of ['logins.json.backup.new', 'logins.open.mine.new']) fs.writeFileSync(path.join(home, f), 'keep');
  fs.writeFileSync(path.join(home, 'logins.json.999999.0a1b2c3d.new'), 'left by a crash');
  await s.used('shop');
  assert.deepEqual(fs.readdirSync(home).sort(), ['logins.json', 'logins.json.backup.new', 'logins.open.mine.new']);
});

// ----- M6 and M7 -----
T('M6: only the settings that Hands writes itself are worked with', async () => {
  const s = await phrased(),
    good = JSON.parse(fs.readFileSync(s.file, 'utf8')),
    real = crypto.scrypt;
  let ran = 0;
  crypto.scrypt = (...a) => (ran++, real(...a));
  try {
    for (const k of [{ N: 2 ** 18 }, { N: 2 ** 20 }, { salt: Buffer.alloc(32).toString('base64url') }, { N: '131072' }]) {
      fs.writeFileSync(s.file, JSON.stringify({ ...good, unlock: { ...good.unlock, kdf: { ...good.unlock.kdf, ...k } } }, null, 1));
      await assert.rejects(s.unlock(PHRASE), CHANGED);
    }
  } finally {
    crypto.scrypt = real;
  }
  assert.equal(ran, 0, 'refused before any work');
});
/** The file with a change and a right seal over it: what is refused now is refused for its form. */
const sealed = ({ keys, text, write }, change) => {
  const d = JSON.parse(text());
  change(d);
  const dek = decrypt(derive([...keys.m.values()][0], 'device-wrap'), d.unlock.wrapped_key, `dek|${d.store_id}`),
    { mac, ...rest } = d;
  d.mac = crypto.createHmac('sha256', derive(dek, 'store-file')).update(canonical(rest)).digest('base64url');
  write(JSON.stringify(d, null, 1));
  return mac;
};
T('M7: the file has one spelling only', async () => {
  const x = await made({}),
    good = x.text(),
    same = good.match(/"mac": "(.*)"/)[1],
    abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
    twin = same.slice(0, -1) + abc[abc.indexOf(same.at(-1)) ^ 1]; // the same 32 bytes, written differently
  for (const [n, t] of Object.entries({
    'a name twice': good.replace('"paused": false', '"paused": true,\n   "paused": false'),
    'other spaces': JSON.stringify(JSON.parse(good)),
    'a number in another form': good.replace('"use_count": 0', '"use_count": 0.0'),
    'an escaped letter': good.replace('"shop"', '"\\u0073hop"'),
    'a last line': good + '\n',
    'another spelling of the seal': good.replace(same, twin),
  })) {
    assert.notEqual(t, good, n);
    x.write(t);
    await assert.rejects(x.s.proven('shop'), CHANGED, n);
  }
  fs.writeFileSync(x.s.file, Buffer.concat([Buffer.from(good.slice(0, 40)), Buffer.from([0xff]), Buffer.from(good.slice(40))]));
  await assert.rejects(x.s.proven('shop'), CHANGED, 'not text');
  x.write(good);
  assert.equal((await x.s.proven('shop')).name, 'shop');
});
T('M7: unknown members, other types and dates without a zone are refused, even with a right seal', async () => {
  const x = await made(),
    good = x.text();
  sealed(x, () => {});
  assert.equal(x.text(), good, 'the test seals as Hands does');
  for (const [n, f] of Object.entries({
    'a member of the file': (d) => (d.note = 'x'),
    'a member of a login': (d) => (d.logins[0].note = 'x'),
    'a member of the unlock part': (d) => (d.unlock.kdf = { name: 'scrypt' }),
    'a name that is not text': (d) => (d.logins[0].name = 5),
    'an id that is not text': (d) => (d.logins[0].id = [d.logins[0].id]),
    'a date with no zone': (d) => (d.logins[0].valid_until = '2099-01-01T10:00'),
    'a date as a number': (d) => (d.logins[0].valid_until = 4070908800000),
    'an empty version': (d) => (d.logins[0].version = null),
    'a value that is not whole': (d) => (d.logins[0].sealed.password = d.logins[0].sealed.password.slice(0, -8)),
    'no values at all': (d) => (d.logins[0].sealed = []),
  })) {
    x.write(good);
    sealed(x, f);
    await assert.rejects(x.s.proven('shop'), CHANGED, n);
  }
  x.write(good);
  await x.s.put({ name: 'dated', origin: O, valid_until: '2099-01-01T10:00+05:30' }, V);
  assert.equal(JSON.parse(x.text()).logins[1].valid_until, '2099-01-01T04:30:00.000Z', 'saved as one moment for every computer');
});

// ----- M9 -----
T('M9: the package has neither the store nor its native library, and works without them', async () => {
  const p = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  for (const k of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundleDependencies'])
    assert.ok(!Object.keys(p[k] || {}).some((n) => /keyring/.test(n)), k);
  const d = tmp(),
    r = spawnSync('npm', ['pack', '--offline', '--ignore-scripts', '--json', '--pack-destination', d], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const [{ files, filename }] = JSON.parse(r.stdout);
  assert.deepEqual(
    files.map((f) => f.path).filter((f) => /store|device-key|keychain-helper/i.test(f)),
    [],
  );
  spawnSync('tar', ['xzf', path.join(d, filename), '-C', d]);
  fs.symlinkSync(path.resolve('node_modules'), path.join(d, 'node_modules'));
  const run = (env) =>
    spawnSync(process.execPath, [path.join(d, 'package/bin/hands.mjs'), 'login', 'list', '--home', tmp()], {
      encoding: 'utf8',
      env: { ...process.env, HANDS_LOCAL_STORE: '', ...env },
    });
  assert.equal(run({}).status, 0, run({}).stderr);
  const on = run({ HANDS_LOCAL_STORE: '1' });
  assert.notEqual(on.status, 0, 'switched on, it does not go on as if the old list counted');
  assert.match(on.stderr, /not released/);
});

// ----- Low -----
T('L1: a passphrase is judged as it is used', () => {
  const alike = '\u0061\uff41\u{1d41a}\u{1d44e}\u{1d482}\u{1d4b6}\u{1d4ea}\u{1d51e}'.repeat(2); // eight ways to write the letter a
  assert.throws(() => checkPassphrase(alike), /not all alike/);
  assert.throws(() => checkPassphrase('😀🎈🎉🎁🎂🎄🎃🎆'), /16 characters/, 'eight characters, although 16 units long');
  assert.equal(checkPassphrase('ａn invented phrase'), 'an invented phrase');
});
T('L2: the keychain program gets no more of the environment than it needs, and cannot flood Hands', async () => {
  const f = path.join(tmp(), 'env.mjs');
  fs.writeFileSync(f, 'process.stdout.write(Object.keys(process.env).join().slice(0, 900));');
  process.env.INVENTED_TOKEN = 'invented';
  process.env.NODE_OPTIONS = '';
  const seen = String(await keychain('get', 'x', { helper: f }));
  assert.match(seen, /HOME/);
  assert.doesNotMatch(seen, /INVENTED_TOKEN|NODE_OPTIONS|HANDS_/);
  fs.writeFileSync(
    f,
    'const b = Buffer.alloc(65536, 120); const w = () => { while (process.stdout.write(b)); process.stdout.once("drain", w); }; w();',
  );
  const t = Date.now();
  await assert.rejects(keychain('get', 'x', { helper: f, timeout: 20000 }), /did not answer/);
  assert.ok(Date.now() - t < 8000);
});
L('L2: a key of the wrong length is refused with both ways to open, too', async () => {
  const keys = fakeKeys(),
    dir = tmp(),
    s = new LoginStore(tmp(), { keys, unlocked: new UnlockedKey({ call: none, folder: () => dir }) });
  await s.create('both', PHRASE);
  keys.m.set([...keys.m.keys()][0], Buffer.alloc(16, 1));
  await assert.rejects(s.unlock(PHRASE), CHANGED);
});
T('L3: without a store, a login changes at once and errors come at once, as before', () => {
  const c = new Credentials(tmp());
  assert.equal(c.add({ name: 'mail', origin: O, sources: { password: 'pass=web/mail' }, use_limit: 1 }).name, 'mail');
  assert.equal(typeof c.prove('mail', O).key, 'string');
  assert.equal(c.used('mail'), undefined);
  assert.throws(() => c.used('mail'), /use limit/);
  c.remove('mail');
  assert.equal(c.list().length, 0);
  assert.throws(() => c.used('mail'), /no saved login/);
});

// ----- the record -----
L('record: what is done to the store is in the receipts, with no value', async () => {
  const home = tmp(),
    phrase = PHRASE + '\r';
  await terminal(
    home,
    ['login', 'store', 'passphrase'],
    [
      [/Choose a passphrase/, phrase],
      [/Once more/, phrase],
    ],
  );
  const r = await terminal(home, ['login', 'unlock', 'local'], [[/Passphrase/, 'not the right phrase at all\r']]);
  assert.equal(r.code, 1);
  cli(home, ['login', 'lock']);
  const log = fs.readFileSync(path.join(home, 'receipts.jsonl'), 'utf8'),
    l = log.trim().split('\n').map(JSON.parse);
  assert.deepEqual(
    l.map((x) => [x.do, x.target, x.done]),
    [
      ['login store', 'made, opened with: passphrase', true],
      ['login store', 'unlock', false],
      ['login store', 'lock', true],
    ],
  );
  assert.doesNotMatch(log, /invented phrase|right phrase/);
});
