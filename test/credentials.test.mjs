// SPDX-License-Identifier: Apache-2.0
// Fake entries only. No browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  Credentials,
  bitwardenFields,
  bitwardenItem,
  checkOrigin,
  checkSource,
  dropSession,
  keepSession,
  readSecret,
  totp,
} from '../src/credentials.mjs';
import { Payments, cents, money } from '../src/payments.mjs';
import { Redactor } from '../src/redact.mjs';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'hands-cr-')),
  O = 'https://shop.example',
  SECRET = 'fake Pass"word/42&';
const make = (o = {}, now) => {
  const c = new Credentials(tmp(), { read: async () => SECRET, now });
  c.add({ name: 'shop', origin: O, sources: { username: 'op=op://Test/Shop/username', password: 'op=op://Test/Shop/password' }, ...o });
  return c;
};
test('one-time codes match the RFC 6238 test values', () => {
  const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    o = { digits: 8 };
  for (const [t, v] of [
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ])
    assert.equal(totp(seed, t * 1000, o), v);
  assert.equal(totp(`otpauth://totp/x?secret=${seed}&digits=8`, 59000), '94287082');
  assert.throws(() => totp('ABC', 0), /too short/);
  assert.throws(
    () => totp('not base32!', 0),
    (e) => !e.message.includes('base32!'),
  );
});
test('a login is for one exact origin', () => {
  const c = make();
  assert.ok(c.usable('shop', O));
  for (const o of [
    'http://shop.example',
    'https://www.shop.example',
    'https://shop.example:8443',
    'https://shop.example.evil.test',
    'https://sh0p.example',
    'https://xn--shp-tna.example',
    'https://evilshop.example',
    'null',
    '',
  ])
    assert.throws(() => c.usable('shop', o), /only for https:\/\/shop\.example/, o);
});
test('http is refused except on this computer', () => {
  assert.throws(() => checkOrigin('http://shop.example'), /https/);
  assert.throws(() => checkOrigin('http://localhost.evil.test'), /https/);
  assert.throws(() => checkOrigin('https://shop.example/login'), /not an origin/);
  assert.ok(checkOrigin('http://127.0.0.1:8080'));
});
test('paused, expired, used up, unknown', () => {
  let c = make({ use_limit: 1 });
  c.used('shop');
  assert.throws(() => c.usable('shop', O), /use limit/);
  c = make();
  c.set('shop', { paused: true });
  assert.throws(() => c.usable('shop', O), /paused/);
  c = make({ valid_until: '2030-01-01' }, () => Date.parse('2031-01-01'));
  assert.throws(() => c.usable('shop', O), /expired/);
  assert.throws(() => c.usable('nope', O), /no saved login/);
});
test('the file and the list for the model hold no value and no place', async () => {
  const c = make();
  assert.equal((await c.value(c.get('shop'), 'password')).typed, SECRET);
  assert.ok(!fs.readFileSync(c.file, 'utf8').includes(SECRET));
  assert.equal(fs.statSync(c.file).mode & 0o777, 0o600);
  assert.doesNotMatch(JSON.stringify(c.view()), /op:|sources/);
  await assert.rejects(c.value(c.get('shop'), 'code'), /holds no one-time code/);
});
test('only known programs, no options smuggled in, no output in errors', async () => {
  for (const s of [
    'sh=-c id',
    'pass=--help',
    'pass=-x',
    'op=--account x',
    'bw=password:x',
    'bitwarden=shop',
    'bitwarden=--raw',
    'keychain=../x/password',
    'constructor=x',
    'nothing',
  ])
    assert.throws(() => checkSource(s), /not a known place/, s);
  const run = (code) => (c, a, o, cb) => cb(Object.assign(new Error('boom ' + SECRET), { code }), SECRET);
  await assert.rejects(
    readSecret(checkSource('pass=web/shop'), { run: run(1) }),
    (e) => !e.message.includes(SECRET) && /unlocked/.test(e.message),
  );
  await assert.rejects(readSecret(checkSource('pass=web/shop'), { run: run('ENOENT') }), /not installed/);
});
test('redaction covers the usual spellings', () => {
  const r = new Redactor();
  r.add(SECRET);
  r.add('4242 4242 4242 4242');
  for (const s of [
    SECRET,
    JSON.stringify(SECRET),
    encodeURIComponent(SECRET),
    encodeURIComponent(SECRET).replace(/%20/g, '+'),
    Buffer.from(SECRET).toString('base64'),
    'fake Pass&quot;word/42&amp;',
    '4242-4242-4242-4242',
    '4242424242424242',
  ]) {
    const o = r.text(`a ${s} b`);
    assert.match(o, /\[REDACTED\]/, s);
    assert.doesNotMatch(o, /word\/42|word%2F42|4242.?4242/, s);
  }
  assert.equal(r.any({ a: [SECRET], n: 5 }).a[0], '[REDACTED]');
  r.add('123');
  assert.equal(r.text('order 1234'), 'order 1234');
});
test('amounts', () => {
  assert.deepEqual(money('Pay $42.00'), [{ cents: 4200, currency: 'USD' }]);
  for (const [s, v] of [
    ['1,234.50', 123450],
    ['1.234,50', 123450],
    ['42', 4200],
    ['1.234', null],
    ['1,234', null],
    ['12.5', null],
    ['1,00,000', 10000000],
  ])
    assert.equal(cents(s), v, s);
  assert.deepEqual(money('CA$42.00'), []);
  assert.deepEqual(money('Pay 10 EUR'), [{ cents: 1000, currency: 'EUR' }]);
});
test('payment limits: inside passes once, everything else asks', () => {
  let t = Date.parse('2031-05-01T10:00:00Z');
  const p = new Payments(tmp(), { now: () => t });
  p.add({ name: 'visa', last4: '4242', currency: 'USD', per_payment: 50, per_day: 80, merchants: [O] });
  const q = (o = {}) => ({ card: 'visa', merchant: O, cents: 4200, currency: 'USD', label: 'Pay $42.00', page: 'Visa ending 4242', ...o });
  for (const [o, why] of [
    [{ card: 'x' }, /no limits/],
    [{ merchant: 'https://shop.example.evil.test' }, /not on the list/],
    [{ label: 'Pay now' }, /does not show/],
    [{ label: 'Pay $420.00' }, /does not show/],
    [{ label: 'Pay $42.00 or $9.00' }, /does not show/],
    [{ currency: 'EUR', label: 'Pay €42.00' }, /limits are in USD/],
    [{ page: 'Visa ending 1881' }, /card ending 4242/],
    [{ page: 'Visa ending 4242 Visa ending 1881' }, /card ending 4242/],
    [{ cents: 5100, label: 'Pay $51.00' }, /over the limit/],
    [{ cents: NaN }, /not clear/],
  ])
    assert.match(p.reserve(q(o)), why);
  assert.equal(p.attempts().length, 0);
  assert.equal(p.reserve(q()), '');
  assert.match(p.reserve(q()), /last 10 minutes/);
  t += 7e5;
  assert.match(p.reserve(q()), /per day/);
  assert.equal(p.reserve(q({ cents: 3800, label: 'Pay $38.00' })), '');
  t += 864e5;
  assert.equal(p.reserve(q()), '');
  assert.throws(
    () => p.add({ name: 'y', last4: '4242424242424242', currency: 'USD', per_payment: 1, per_day: 1, merchants: [O] }),
    /last 4/,
  );
});
test('a real call to a password manager, here a stand-in program', { skip: process.platform === 'win32' }, async () => {
  const d = tmp(),
    old = process.env.PATH;
  fs.writeFileSync(
    path.join(d, 'pass'),
    `#!/bin/sh\n[ "$1 $2" = "show web/shop" ] && printf 'fake-one\\nnotes\\n' || { echo "fake-one" >&2; exit 1; }\n`,
    { mode: 0o755 },
  );
  process.env.PATH = `${d}:${old}`;
  try {
    assert.equal(await readSecret(checkSource('pass=web/shop')), 'fake-one');
    await assert.rejects(readSecret(checkSource('pass=web/other')), (e) => !e.message.includes('fake-one'));
  } finally {
    process.env.PATH = old;
  }
});
test('the command line: a login can only be added by a person at a terminal, and pausing always works', () => {
  const home = tmp(),
    bin = path.resolve('bin/hands.mjs'),
    args = ['login', 'add', 'shop', '--site', O, '--password', 'pass=web/shop', '--home', home];
  let r = spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Only a person/);
  assert.equal(new Credentials(home).list().length, 0);
  if (spawnSync('script', ['--version']).status !== 0) return;
  const tty = (a) =>
    spawnSync('script', ['-qec', [process.execPath, bin, ...a, '--home', home].join(' '), '/dev/null'], { encoding: 'utf8' });
  assert.match(tty(args.slice(0, -2)).stdout, /Added for https:\/\/shop\.example only/);
  assert.match(
    tty(['card', 'add', 'visa', '--last4', '4242', '--currency', 'USD', '--per-payment', '5', '--per-day', '9', '--shop', O]).stdout,
    /Added/,
  );
  r = spawnSync(process.execPath, [bin, 'login', 'pause', 'shop', '--home', home], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(new Credentials(home).get('shop').paused, true);
  assert.match(
    spawnSync(process.execPath, [bin, 'card', 'list', '--home', home], { encoding: 'utf8' }).stdout,
    /visa\tending 4242\t5 per payment, 9 per day USD/,
  );
});
const ID = '11111111-2222-4333-8444-555555555555',
  item = (o = {}) => ({
    id: ID,
    type: 1,
    name: 'Shop',
    reprompt: 0,
    login: { username: 'demo', password: SECRET, totp: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', uris: [{ uri: 'https://shop.example/login' }] },
    ...o,
  });
test('Bitwarden: the item must be for this very site', () => {
  assert.equal(bitwardenFields(item(), O).password, SECRET);
  const uris = (u) => item({ login: { password: 'x', uris: u && [{ uri: u }] } });
  assert.ok(bitwardenFields(uris('shop.example'), O));
  for (const u of [
    'http://shop.example',
    'https://www.shop.example',
    'https://shop.example.evil.test',
    'https://evil.test/https://shop.example',
    'androidapp://shop.example',
    '',
    null,
  ])
    assert.throws(() => bitwardenFields(uris(u), O), /is not for/, String(u));
  assert.throws(() => bitwardenFields(item({ reprompt: 1 }), O), /master password/);
  assert.throws(() => bitwardenFields({ type: 2 }, O), /not a login/);
});
test('Bitwarden: session stays off the command line, errors say nothing secret, names must be exact', async () => {
  const home = tmp(),
    old = [process.env.BW_SESSION, process.env.XDG_RUNTIME_DIR];
  delete process.env.BW_SESSION;
  process.env.XDG_RUNTIME_DIR = home;
  let calls = [];
  const run =
      (out, e = null, err = '') =>
      (c, a, o, cb) => {
        calls.push([c, ...a]);
        assert.equal(o.env.BW_SESSION, KEY);
        cb(e, out, err);
      },
    KEY = 'c2Vzc2lvbi1rZXktZm9yLXRlc3Rz';
  try {
    await assert.rejects(bitwardenItem('Shop', { home, run: run('[]') }), /locked.*hands login unlock/);
    assert.equal(calls.length, 0);
    keepSession(home, KEY);
    assert.equal(fs.statSync(path.join(home, 'hands-bitwarden-session')).mode & 0o777, 0o600);
    assert.throws(() => keepSession(home, 'You are not logged in.'), /did not give/);
    assert.equal(
      await readSecret(checkSource(`bitwarden=${ID}`), { home, run: run(JSON.stringify(item())), kind: 'password', origin: O }),
      SECRET,
    );
    assert.ok(!JSON.stringify(calls).includes(KEY));
    await assert.rejects(
      readSecret(checkSource(`bitwarden=${ID}`), {
        home,
        run: run(JSON.stringify(item())),
        kind: 'password',
        origin: 'https://other.example',
      }),
      /is not for/,
    );
    assert.equal((await bitwardenItem('Shop', { home, run: run(JSON.stringify([item(), item({ name: 'Shop 2' })])) })).id, ID);
    await assert.rejects(bitwardenItem('Shop', { home, run: run(JSON.stringify([item(), item()])) }), /2 logins/);
    await assert.rejects(bitwardenItem('--help', { home, run: run('[]') }), /not a Bitwarden item/);
    await assert.rejects(
      bitwardenItem(ID, { home, run: run(SECRET, new Error('x ' + SECRET), 'Vault is locked. ' + SECRET) }),
      (e) => /is locked/.test(e.message) && !e.message.includes(SECRET),
    );
    const f = path.join(home, 'hands-bitwarden-session'),
      t = new Date(Date.now() - 9 * 36e5);
    fs.utimesSync(f, t, t);
    await assert.rejects(bitwardenItem(ID, { home, run: run('{}') }), /locked/);
    assert.ok(!fs.existsSync(f));
    dropSession(home);
  } finally {
    for (const [i, k] of ['BW_SESSION', 'XDG_RUNTIME_DIR'].entries())
      if (old[i] === undefined) delete process.env[k];
      else process.env[k] = old[i];
  }
});
