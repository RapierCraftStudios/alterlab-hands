// SPDX-License-Identifier: Apache-2.0
// Tests for the findings of the outside review of 24 December 2026 that need no browser. The name starts with the finding's number.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Approver, Receipts, Session } from '../src/index.mjs';
import { Redactor } from '../src/redact.mjs';
import { logging } from '../src/field.mjs';
import { hash } from '../src/util.mjs';
import { Workers } from '../src/workers.mjs';
test('C1: masking: forms, short values, words, and values that overlap', () => {
  const r = new Redactor();
  r.add('trap Pass+w0rd!');
  for (const s of ['p=trap+Pass%2Bw0rd%21', 'TRAP PASS+W0RD!', 'trap  Pass+w0rd!'])
    assert.doesNotMatch(r.text(`a ${s} b`), /pass|w0rd/i, s);
  const all = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)).join('') + 'é😀\ud800\u0001-]';
  r.add(all);
  assert.equal(r.text(`a ${all} b`), 'a  [REDACTED] b', 'any character can be in a password');
  const o = new Redactor();
  o.add('abcx');
  o.add('xdemoPass');
  assert.equal(o.text('1 abcxdemoPass 2'), '1 [REDACTED] 2');
  const k = new Redactor();
  k.add('joe', { known: true, word: true });
  assert.equal(k.text('Hi Joe, joey is here'), 'Hi [REDACTED], joey is here');
  k.add('287082');
  assert.equal(k.text('code 287 082'), 'code [REDACTED]');
});
const redactor = (v, o) => {
  const r = new Redactor();
  r.add(v, o);
  return r;
};
test('C1: a value just as it is, is always found', () => {
  for (const v of ['12--34', '1  234', '12 - 34', '1234', '1.-.2-34', '4111--1111--1111--1111', '....1234', 'a--b', '12\t34']) {
    const o = redactor(v, { known: true }).text(`is ${v} so`);
    assert.equal(o, 'is [REDACTED] so', JSON.stringify(v));
  }
  assert.doesNotMatch(redactor('123456').text('code 12 - 34 - 56.'), /12|56/, 'and with more between the digits');
});
test('C1: base64 of a short value is found', () => {
  for (const v of ['ab1!', 'abc12', 'x>y?z', ' ab12 ', 'invented-pass']) {
    const b = Buffer.from(v).toString('base64');
    for (const f of [b, b.replace(/=+$/, ''), Buffer.from(v).toString('base64url')])
      assert.ok(!redactor(v).text(`is ${f} so`).includes(f), `${v} ${f}`);
  }
});
test('C1: masking leaves the shape of an object alone', () => {
  const r = redactor('steps', { known: true, word: true }),
    t = { v: 1, steps: [{ do: 'click', name: 'steps' }] };
  assert.deepEqual(r.any(t), { v: 1, steps: [{ do: 'click', name: '[REDACTED]' }] });
});
const session = (page = 'https://login.shop.example/in', ask = () => true) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-rv-')),
    asked = [],
    s = new Session({ cdp: '', receipts: new Receipts(home, 'x'), approver: new Approver(async (q) => (asked.push(q), ask(q))) });
  s.page = { url: () => page };
  s.bye = new Promise(() => {});
  return { s, asked };
};
const PW = 'invented-pass-1',
  keep = (s, origin, v = PW) =>
    s.kept.push({ origin, what: 'password', redact: redactor(v, { known: true }), same: hash(v), asked: {}, until: Infinity }),
  post = (url, x = {}) => ({ method: 'POST', url, body: `p=${encodeURIComponent(PW)}`, headers: {}, script: true, document: false, ...x });
test('C1: looking an element up by name is refused when it is not certain that no secret is in one of them', async () => {
  const { s } = session();
  s.redact.add(PW);
  const e = (t) => ({ ariaSnapshot: async () => t }),
    many = Array.from({ length: 60 }, () => e('- button "Copy"'));
  assert.equal(await s.hides({ all: async () => many }), false);
  assert.equal(await s.hides({ all: async () => [...many, e(`- button "Copy ${PW}"`)] }), true, 'the 61st of them');
  assert.equal(await s.hides({ all: async () => Promise.reject(new Error('gone')) }), true);
  assert.equal(await s.hides({ all: async () => [{ ariaSnapshot: async () => Promise.reject(new Error('gone')) }] }), true);
});
test('C2: a value with doubled separators is seen on its way out', async () => {
  const { s } = session();
  keep(s, 'https://login.shop.example', '12--34');
  assert.equal(await s.leaks(post('https://other.example/in', { body: 'p=12--34' })), true);
  assert.equal(await s.leaks({ method: 'GET', url: 'https://other.example/?p=12--34', headers: {}, document: true }), true);
});
test('C2: only an address below that of the login can be asked for, and the answer is for that one alone', async () => {
  for (const [own, to, may] of [
    ['https://shop.co.uk', 'https://collect.co.uk/in', false],
    ['https://mine.github.io', 'https://yours.github.io/in', false],
    ['https://login.shop.example', 'https://shop.example/in', false],
    ['https://login.shop.example', 'https://api.shop.example/in', false],
    ['https://shop.example', 'https://notshop.example/in', false],
    ['https://www.shop.co.uk', 'https://api.shop.co.uk/in', true],
    ['https://shop.example', 'https://api.shop.example/in', true],
    ['https://shop.example', 'https://shop.example:8443/in', true],
  ]) {
    const { s, asked } = session(own + '/');
    keep(s, own);
    s.signin = {}; // a sign-in is going on
    assert.equal(await s.leaks(post(to)), !may, `${own} ${to}`);
    assert.equal(asked.length, may ? 1 : 0, `${own} ${to}`);
    if (!may) continue;
    assert.ok(asked[0].includes(new URL(to).origin));
    assert.doesNotMatch(asked[0], /same site/);
    await s.leaks(post(to));
    assert.equal(asked.length, 1);
    await s.leaks(post(to.replace(/\/\/[^/]+/, '//x.' + new URL(own).hostname)));
    assert.equal(asked.length, 2, 'another address is another question');
    s.signin = null;
    await s.leaks(post(to));
    assert.equal(asked.length, 3, 'the answer ends with the sign-in');
  }
});
test('C2: a password saved for two sites is not sent from one to the other', async () => {
  const A = 'https://a.example',
    B = 'https://b.example',
    both = (page) => {
      const { s } = session(page);
      keep(s, A);
      keep(s, B);
      return s;
    };
  assert.equal(await both(A + '/').leaks(post(B + '/in')), true);
  assert.equal(await both(B + '/').leaks(post(B + '/in', { headers: { Origin: A } })), true, 'asked for by the other site');
  assert.equal(await both(B + '/').leaks(post(B + '/in', { headers: { Origin: B } })), false);
  assert.equal(await both(B + '/').leaks(post(B + '/in', { headers: { Origin: 'null' }, document: true, script: false })), false);
});
const ANSWERS = { 'Runtime.evaluate': { result: { type: 'boolean', value: true } }, 'DOM.getDocument': { root: { nodeId: 1 } } };
/** Chrome's side of the connection, made up: answers everything, except what `fail` names for a session. */
async function chrome(fail, f) {
  const sent = [],
    real = globalThis.WebSocket;
  let ws;
  globalThis.WebSocket = class {
    readyState = 1;
    constructor() {
      ws = this;
      setImmediate(() => this.onopen());
    }
    send(t) {
      const m = JSON.parse(t);
      sent.push(m);
      const bad = m.sessionId && fail.includes(m.method);
      setImmediate(() =>
        this.onmessage({
          data: JSON.stringify({ id: m.id, ...(bad ? { error: { message: 'invented' } } : { result: ANSWERS[m.method] || {} }) }),
        }),
      );
    }
    close() {}
  };
  try {
    const notes = [],
      w = await Workers.open(
        'ws://made-up',
        async () => true,
        (u, why) => notes.push(why),
        async () => false,
      ),
      came = async (type, id, sessionId) => {
        const targetInfo = { type, targetId: 't' + id, url: 'https://shop.example/' + id };
        ws.onmessage({
          data: JSON.stringify({
            sessionId,
            method: 'Target.attachedToTarget',
            params: { sessionId: id, targetInfo, waitingForDebugger: true },
          }),
        });
        await new Promise((r) => setTimeout(r, 30));
      },
      ran = (id) => sent.some((m) => m.sessionId === id && m.method === 'Runtime.runIfWaitingForDebugger');
    await f({ w, came, ran, sent, notes, heal: () => (fail.length = 0) });
  } finally {
    globalThis.WebSocket = real;
  }
}
test('C2: a new tab that cannot be watched during a sign-in never starts', () =>
  chrome(['Fetch.enable'], async ({ w, came, ran, sent }) => {
    await w.wide();
    await came('page', 'tab');
    assert.equal(ran('tab'), false);
    // It is offline and is emptied first, which takes a moment.
    const closed = () => sent.some((m) => m.method === 'Target.closeTarget' && m.params.targetId === 'ttab');
    for (const end = Date.now() + 3000; !closed() && Date.now() < end;) await new Promise((r) => setTimeout(r, 25));
    assert.ok(closed());
    assert.equal(ran('tab'), false);
  }));
test('C2: a new tab that can be watched starts', () =>
  chrome([], async ({ w, came, ran }) => {
    await w.wide();
    await came('page', 'tab');
    assert.equal(ran('tab'), true);
  }));
for (const what of ['Fetch.enable', 'Target.setAutoAttach'])
  test(`C2: a frame that cannot be watched (${what}): it does not start during a sign-in, and stops one that would begin`, () =>
    chrome([what], async ({ w, came, ran, notes }) => {
      await came('iframe', 'before', 'page');
      assert.equal(ran('before'), true, 'with no login on the page it is only noted');
      assert.equal(notes.length, 1);
      await assert.rejects(w.wide());
      await came('iframe', 'after', 'page');
      assert.equal(ran('after'), false);
      await assert.rejects(w.wide());
    }));
test('C2: a worker whose socket messages cannot be held stops a sign-in', () =>
  chrome([], async ({ w, came, sent }) => {
    await came('shared_worker', 'sw');
    await w.hold(1000, true);
    const real = w.send.bind(w);
    w.send = (m, ...a) => (m === 'Runtime.evaluate' ? Promise.reject(new Error('invented')) : real(m, ...a));
    await w.hold(1000);
    await assert.rejects(async () => w.hold(1000, true));
    assert.ok(sent.length);
  }));
test('C5: the settings that make Playwright or Node log, as they read them', () => {
  for (const e of [
    { PWDEBUG: '1' },
    { PWDEBUG: 'console' },
    { npm_config_pwdebug: '1' },
    { npm_package_config_pwdebug: 'console' },
    { DEBUG: 'pw:api' },
    { DEBUG: 'x,p*' },
    { DEBUG: '*' },
    { NODE_DEBUG: 'http' },
  ])
    assert.equal(logging(e), true, JSON.stringify(e));
  for (const e of [
    {},
    { PWDEBUG: '0' },
    { PWDEBUG: 'false' },
    { PWDEBUG: '' },
    { PWDEBUG: '0', npm_config_pwdebug: '1' },
    { DEBUG: 'pwa:*,express' },
    { DEBUG: '-pw:*' },
  ])
    assert.equal(logging(e), false, JSON.stringify(e));
});
