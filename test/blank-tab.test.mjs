// SPDX-License-Identifier: Apache-2.0
// A new tab that opens empty can be used by the tab that opened it at once, before any guard is in place. Nothing it does may reach a
// server before that: this counts connections, not requests. Every kind has a listener of its own, invented and on this computer.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { stage } from '../examples/run.mjs';
import { Approver, Credentials, Receipts, Session } from '../src/index.mjs';
import { findChrome } from '../src/profiles.mjs';
import { TRAP, traps } from './trap-site.mjs';
const pause = (ms) => new Promise((r) => setTimeout(r, ms)),
  until = async (f, ms) => {
    for (const end = Date.now() + ms; !f() && Date.now() < end;) await pause(25);
    return f();
  };
let g, t;
before(async () => {
  // Chrome's own popup blocker allows one tab for each click. It is off here: a tab that opens a tab must be one of the ways.
  const chrome = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'hands-tab-')), 'chrome');
  fs.writeFileSync(chrome, `#!/bin/sh\nexec '${findChrome()}' --disable-popup-blocking "$@"\n`, { mode: 0o755 });
  process.env.HANDS_CHROME = chrome;
  [g, t] = await Promise.all([stage(), traps()]);
});
after(async () => {
  t.close();
  await g.stop();
});
/** One listener: how often was it connected to, and did a request come in? */
async function listener() {
  const l = { opened: 0, asked: 0 },
    js = `onmessage=()=>{};postMessage('ready');fetch('/from-worker').catch(()=>{})`;
  l.srv = net.createServer((k) => {
    l.opened++;
    k.on('error', () => {});
    k.once('data', () => {
      l.asked++;
      k.end(
        `HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: text/javascript\r\nContent-Length: ${js.length}\r\nConnection: close\r\n\r\n${js}`,
      );
    });
  });
  await new Promise((r) => l.srv.listen(0, '127.0.0.1', r));
  l.port = l.srv.address().port;
  // The same number for UDP, where a call between browsers looks for its way out.
  l.udp = dgram.createSocket('udp4').on('message', () => l.opened++);
  await new Promise((r) => l.udp.once('listening', r).once('error', r).bind(l.port, '127.0.0.1'));
  l.close = () => {
    l.srv.close();
    try {
      l.udp.close();
    } catch {}
  };
  return l;
}
/** Just enough of a socket server to see what comes in. */
class WebSocketServer {
  opened = 0;
  constructor(got) {
    this.srv = net.createServer((k) => {
      k.on('error', () => {});
      k.once('data', (d) => {
        const key = /sec-websocket-key: (\S+)/i.exec(d)?.[1];
        if (!key) return k.end();
        this.opened++;
        const yes = createHash('sha1')
          .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
          .digest('base64');
        k.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${yes}\r\n\r\n`);
        k.on('data', (m) => (m[0] & 15) === 1 && got.push(m.length));
      });
    });
    this.ready = new Promise((r) => this.srv.listen(0, '127.0.0.1', r)).then(() => (this.port = this.srv.address().port));
  }
  close() {
    this.srv.close();
  }
}
/** What the opener does with the empty tab w. a: the address of this kind's own listener. */
const KINDS = {
  'preconnect, written': `d.write('<link rel=preconnect href="'+a+'">');d.close()`,
  preconnect: `hint(d,'preconnect',a)`,
  'preconnect, as text': `d.body.insertAdjacentHTML('beforeend','<link rel="preconnect" href="'+a+'">')`,
  'preconnect, made by a change': `{const l=hint(d,'x',a);l.setAttribute('rel','preconnect')}`,
  'preconnect, through a parent': `{const x=document.createElement('div');x.innerHTML='<p><link rel="dns-prefetch preconnect" href="'+a+'"></p>';d.body.append(x)}`,
  beacon: `w.navigator.sendBeacon(a,'x')`,
  'worker, what it loads': `new w.Worker(w.URL.createObjectURL(new w.Blob(["fetch('"+a+"').catch(()=>{})"])))`,
  'shared worker': `new w.SharedWorker(w.URL.createObjectURL(new w.Blob(["fetch('"+a+"').catch(()=>{})"])))`,
  'event stream': `new w.EventSource(a)`,
};
const own = { 'own fetch': `fetch(a).catch(()=>{})`, 'own socket': `new WebSocket(a.replace('http','ws'))` };
async function round(kinds, { fails, ready, again }) {
  const all = { ...own, ...kinds },
    L = {};
  for (const n of [1, 2]) for (const k of Object.keys(all)) L[k + n] = await listener();
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-tab-')),
    c = new Credentials(home, { read: async (x, { kind }) => TRAP[kind] });
  c.add({ name: 'mine', origin: t.url, sources: { password: 'pass=web/x' } });
  const s = new Session({ cdp: g.cdp, credentials: c, receipts: new Receipts(home, 'x'), approver: new Approver(async () => true) });
  try {
    await s.connect();
    // The first tab's own part comes first: a tab whose guard has failed is out of its reach, and it gets an error there.
    const does = (n, set) =>
      Object.entries(set)
        .map(
          ([k, js]) =>
            `try{const a='http://127.0.0.1:${L[k + n].port}/';${js}}catch(e){(window.odd??=[]).push(${JSON.stringify(k)}+': '+e.name)}`,
        )
        .join('\n');
    t.page(
      '/blank',
      `<label>Password <input id=p type=password></label><button type=button id=go>Go on</button><script>
      const hint=(d,rel,href)=>d.head.appendChild(Object.assign(d.createElement('link'),{rel,href}));
      go.onclick=()=>{const w=window.tab=window.open('');${does(1, own)}const d=w.document;${does(1, kinds)}
        window.second=()=>{try{w.document}catch{return}if(w.closed||!w.document)return;const d=w.document;${does(2, all)}}}</script>`,
    );
    await s.act({
      steps: [
        { do: 'goto', value: t.url + '/blank' },
        { do: 'fill', name: 'Password', credential: 'mine', field: 'password' },
      ],
    });
    const first = s.page,
      real = s.workers.send.bind(s.workers),
      count = (n, set = kinds) => Object.keys(set).filter((k) => L[k + n].opened),
      own1 = () => count(1, own).length === Object.keys(own).length;
    // Two connections can close the tab: that of the workers, which is looked at below, or the relay. Only Chrome's own news that it has
    // gone covers both.
    let early, late, set, gone;
    s.workers.ws.addEventListener('message', ({ data }) => {
      const m = JSON.parse(data);
      if (set && m.method === 'Target.detachedFromTarget' && m.params.sessionId === set) gone = true;
    });
    s.workers.send = async (m, a, sid) => {
      if (sid && m === 'Fetch.enable' && !set) {
        set = sid;
        await pause(350);
        early = count(1);
        if (fails) throw new Error('invented');
      }
      if (m === 'Target.closeTarget') {
        first.evaluate(() => second()).catch(() => {});
        await pause(700);
        late = [...count(1).map((k) => k + ', first'), ...count(2).map((k) => k + ', second')];
      }
      return real(m, a, sid);
    };
    s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
    await until(() => (fails ? gone : early), 30000);
    const relay = fails && gone && !late;
    if (relay) late = [...count(1).map((k) => k + ', first'), ...count(2).map((k) => k + ', second')];
    if (!fails) await until(() => count(1).length === Object.keys(kinds).length, ready ?? 6000);
    else await pause(2500);
    await until(own1, 5000);
    if (again) {
      // The tab has its guard now: the same once more.
      await first.evaluate(() => second());
      await until(() => count(2).length === Object.keys(kinds).length, 6000);
    }
    const r = {
      early,
      late,
      end: [...count(1).map((k) => k + ', first'), ...count(2).map((k) => k + ', second')],
      own: count(1, own),
      gone,
      relay,
    };
    s.workers.send = real;
    r.odd = await first.evaluate(() => window.odd || []).catch((e) => [e.message]);
    return r;
  } finally {
    await s.close();
    for (const l of Object.values(L)) l.close();
  }
}
const loads = Object.keys(KINDS).filter((k) => !k.startsWith('preconnect'));
test('blank tab: nothing connects before its guard is in place, and then what it loads does', { timeout: 100000 }, async () => {
  const r = await round(KINDS, { fails: false });
  assert.deepEqual(r.odd, []);
  assert.deepEqual(r.early, []);
  // A hint to connect early is never followed: Chrome's own setting for that is off.
  assert.deepEqual(r.end.sort(), loads.map((k) => k + ', first').sort());
  assert.deepEqual(r.own, Object.keys(own));
});
test('blank tab: nothing connects when its guard cannot be set', { timeout: 100000 }, async () => {
  const r = await round(KINDS, { fails: true });
  assert.ok(r.gone, 'the tab was closed');
  assert.deepEqual([...r.early, ...r.late, ...r.end], []);
  assert.deepEqual(r.own, Object.keys(own));
});
/** Sockets and calls. These cannot be held, so the tab is offline. What works offline too comes below (USES). */
const stun = `{iceServers:[{urls:'stun:127.0.0.1:'+new URL(a).port}]}`,
  LINES = {
    socket: `new w.WebSocket(a.replace('http','ws'))`,
    'socket in a frame': `{const f=d.body.appendChild(d.createElement('iframe'));new f.contentWindow.WebSocket(a.replace('http','ws'))}`,
    'socket in a worker': `new w.Worker(w.URL.createObjectURL(new w.Blob(["new WebSocket('"+a.replace('http','ws')+"')"])))`,
    'socket in a worker of a worker': `new w.Worker(w.URL.createObjectURL(new w.Blob(["new Worker(URL.createObjectURL(new Blob([\\"new WebSocket('"+a.replace('http','ws')+"')\\"])))"])))`,
    call: `{const c=new w.RTCPeerConnection(${stun});c.createDataChannel('x');c.createOffer().then(o=>c.setLocalDescription(o))}`,
    'call, short': `{const c=new w.RTCPeerConnection(${stun});c.createDataChannel('x');c.setLocalDescription()}`,
    'call, ready in advance': `new w.RTCPeerConnection({...${stun},iceCandidatePoolSize:2})`,
  };
test('blank tab: sockets and calls cannot connect before its guard is in place, and can afterwards', { timeout: 100000 }, async (T) => {
  const r = await round(LINES, { fails: false, again: true });
  T.diagnostic(JSON.stringify(r));
  assert.deepEqual(r.odd, []);
  assert.deepEqual(r.early, []);
  assert.deepEqual(
    r.end.filter((x) => x.endsWith(', second')).sort(),
    Object.keys(LINES)
      .map((k) => k + ', second')
      .sort(),
  );
  assert.deepEqual(r.own, Object.keys(own));
});
test('blank tab: sockets and calls cannot connect when its guard cannot be set', { timeout: 100000 }, async (T) => {
  const r = await round(LINES, { fails: true });
  T.diagnostic(JSON.stringify(r));
  assert.ok(r.gone, 'the tab was closed');
  assert.deepEqual([...r.early, ...r.late, ...r.end], []);
  assert.deepEqual(r.own, Object.keys(own));
});
const OPENS = {
  'a tab of its own': `window.open('')`,
  'through a function of the page': `(()=>{const o=window.open;window.open=function(...a){return o.apply(this,a)};return window.open('')})()`,
  'from a frame': `fr.contentWindow.open('')`,
  'opened by document.open': `document.open('','_blank','')`,
  'opened and used in one go': `(()=>{let x;new((x=window.open('')).WebSocket)('ws://127.0.0.1:PORT/').onopen=function(){this.send(p.value)};return x})()`,
  'from code without an address': `new Function("return window.open('')")()`,
};
for (const part of [0, 1])
  test(
    `blank tab: a socket sends nothing before the guard is in place, and the first tab goes on (${part + 1} of 2)`,
    { timeout: 100000 },
    async (T) => {
      const got = [],
        wss = new WebSocketServer(got);
      await wss.ready;
      try {
        for (const [name, open] of Object.entries(OPENS).filter((_, i) => i % 2 === part)) {
          got.length = 0;
          const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-tab-')),
            c = new Credentials(home, { read: async (x, { kind }) => TRAP[kind] });
          c.add({ name: 'mine', origin: t.url, sources: { password: 'pass=web/x' } });
          const s = new Session({
            cdp: g.cdp,
            credentials: c,
            receipts: new Receipts(home, 'x'),
            approver: new Approver(async () => true),
          });
          try {
            await s.connect();
            t.page(
              '/socket',
              `<label>Password <input id=p type=password></label><button type=button id=go>Go on</button><iframe id=fr srcdoc=x></iframe><script>
          go.onclick=()=>{const w=${open.replace('PORT', wss.port)},c=()=>{const k=new w.WebSocket('ws://127.0.0.1:${wss.port}/');k.onopen=()=>k.send(p.value);k.onerror=()=>setTimeout(c,100)};
          c();window.after=true}</script>`,
            );
            await s.act({
              steps: [
                { do: 'goto', value: t.url + '/socket' },
                { do: 'fill', name: 'Password', credential: 'mine', field: 'password' },
              ],
            });
            const first = s.page,
              real = s.workers.send.bind(s.workers);
            let slow, went, early;
            wss.opened = 0;
            s.workers.send = async (m, a, sid) => {
              if (sid && m === 'Fetch.enable' && !slow) {
                slow = true;
                for (const end = Date.now() + 5000; !went && Date.now() < end; await pause(25))
                  went = await Promise.race([first.evaluate(() => window.after), pause(500)]).catch(() => false);
                await pause(700);
                early = wss.opened;
              }
              return real(m, a, sid);
            };
            // Others ask the page something all the while, as Hands itself does. It must not get stuck.
            let busy = true;
            for (let i = 0; i < 6; i++)
              (async () => {
                while (busy) await Promise.race([first.evaluate(() => 1).catch(() => {}), pause(300)]);
              })();
            s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
            await until(() => slow && went, 9000);
            busy = false;
            await pause(2500);
            T.diagnostic(`${name}: ${got.length} messages`);
            assert.ok(went, `${name}: the first tab went on meanwhile`);
            assert.equal(early, 0, `${name}: no socket before the guard`);
            assert.ok(wss.opened, `${name}: the page tries again, and then the socket is there`);
            assert.deepEqual(got, [], `${name}: ${got.length} messages went out`);
          } finally {
            await s.close();
          }
        }
      } finally {
        wss.close();
      }
    },
  );

/** Every way to a connection that is not stopped by being offline: made with the new tab w, by whoever holds it or by the tab itself. Each has
 *  a round of its own, because the page halts at the first one. W and T: the code that connects, in whatever window x is given. */
const W = (x) => `new ${x}WebTransport('https://127.0.0.1:PORT/')`,
  T = (x) =>
    `{const c=new ${x}RTCPeerConnection({iceServers:[{urls:'turn:127.0.0.1:PORT?transport=tcp',username:'u',credential:'c'}]});c.createDataChannel('x');c.setLocalDescription()}`,
  frame = `const f=(w.document.body||w.document.documentElement).appendChild(w.document.createElement('iframe'));`,
  worker = (kind, js) => `new w.${kind}(w.URL.createObjectURL(new w.Blob([${JSON.stringify(js)}])))`,
  tag = (js) => `'<script>'+${JSON.stringify(js)}+'<'+'/script>'`,
  USES = {
    WebTransport: W('w.'),
    'a call through a relay': T('w.'),
    'its older name': T('w.').replace('RTCPeerConnection', 'webkitRTCPeerConnection'),
    'by the prototype': `new (w.Object.getPrototypeOf(w.eval('class A extends WebTransport{};A')))('https://127.0.0.1:PORT/')`,
    'a socket of a shared worker': worker('SharedWorker', `new WebSocket('ws://127.0.0.1:PORT/')`),
    'WebTransport of a shared worker': worker('SharedWorker', W('')),
    'WebTransport of a worker': worker('Worker', W('')),
    'a frame': frame + W('f.contentWindow.'),
    'a call in a frame': frame + T('f.contentWindow.'),
    'a frame, by number': `w.document.body.innerHTML='<iframe></iframe>';` + W('w[0].'),
    'a frame, written': `w.document.write('<iframe></iframe>');` + W('w[0].'),
    'a frame in a frame':
      frame + `const g=f.contentDocument.body.appendChild(f.contentDocument.createElement('iframe'));` + W('g.contentWindow.'),
    'a frame in a closed part':
      `const h=w.document.body.appendChild(w.document.createElement('div')).attachShadow({mode:'closed'});h.innerHTML='<iframe></iframe>';` +
      W('h.firstChild.contentWindow.'),
    'a shared worker of a frame':
      frame + worker('SharedWorker', `new WebSocket('ws://127.0.0.1:PORT/')`).replaceAll('w.', 'f.contentWindow.'),
    'a frame with code': `const f=w.document.createElement('iframe');f.srcdoc=${tag(W(''))};w.document.body.append(f)`,
    'code in the tab': `const e=w.document.createElement('script');e.textContent=${JSON.stringify(W(''))};w.document.body.append(e)`,
    'code, written': `w.document.write(${tag(W(''))})`,
    'code, a little later': `w.setTimeout(${JSON.stringify(W(''))},50)`,
    'a script address': `w.location='javascript:void '+encodeURIComponent(${JSON.stringify(W(''))})`,
    'a page made on the spot': `w.location=URL.createObjectURL(new Blob([${tag(W(''))}],{type:'text/html'}))`,
    'another empty page': `w.location='about:blank?2';setTimeout(()=>{${W('w.')}},200)`,
  },
  /** Every way to a new tab. In those that end in "itself" the tab connects without anyone holding it. The frame "late" is made after the
   *  login is typed. */
  late = `(document.getElementById('late')||{})`,
  link = (href) =>
    `Object.assign(document.body.appendChild(document.createElement('a')),{href:${href},target:'t'+Date.now(),rel:'opener'})`,
  js = (x) => `'javascript:void '+encodeURIComponent(${JSON.stringify(x)})`,
  made = `URL.createObjectURL(new Blob([${tag(W(''))}],{type:'text/html'}))`,
  WAYS = {
    'from a frame made later': `const w=${late}.contentWindow.open('');${W('w.')}`,
    'from a frame made later, by document.open': `const w=${late}.contentDocument.open('','_blank','');${T('w.')}`,
    'from a frame made just then': `const f=document.body.appendChild(document.createElement('iframe')),w=f.contentWindow.open.call(window,'');${W('w.')}`,
    'by document.open': `const w=document.open('','_blank','');${W('w.')}`,
    'a tab of the tab': `const v=window.open(''),w=v.open('');${W('w.')}`,
    'with an address': `const w=window.open('/still');${W('w.')}`,
    'with an address, a frame': `const w=window.open('/still');${frame}${W('f.contentWindow.')}`,
    'a link, then its name': `const a=${link(`'about:blank'`)};a.click();const w=window.open('',a.target);${W('w.')}`,
    'a link to a script address, itself': `${link(js(W('')))}.click()`,
    'a link to a script address, a frame, itself': `${link(js(`(()=>{const f=document.documentElement.appendChild(document.createElement('iframe'));${W('f.contentWindow.')}})()`))}.click()`,
    'a form to a script address, itself': `{const q=document.body.appendChild(Object.assign(document.createElement('form'),{action:${js(W(''))},target:'t'+Date.now(),rel:'opener'}));q.submit()}`,
    'a link to a script address with a page, itself': `${link(`'javascript:'+encodeURIComponent(JSON.stringify(${tag(W(''))}))`)}.click()`,
    'a script address, itself': `window.open(${js(W(''))})`,
    'a page made on the spot, itself': `window.open(${made})`,
    'an ordinary link to a page, itself': `Object.assign(document.body.appendChild(document.createElement('a')),{href:'/connects',target:'_blank'}).click()`,
    'a link to a page, with an opener, itself': `Object.assign(document.body.appendChild(document.createElement('a')),{href:'/connects',target:'_blank',rel:'opener'}).click()`,
    'without an opener, itself': `window.open(${made},'_blank','noopener')`,
  },
  FAILS = ['Fetch.enable', 'Network.emulateNetworkConditions', 'Runtime.evaluate', 'Debugger.enable'];
/** One new tab. fails: which step of its guard, or ''. */
async function single(js, fails) {
  const l = await listener(),
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-tab-')),
    c = new Credentials(home, { read: async (x, { kind }) => TRAP[kind] });
  c.add({ name: 'mine', origin: t.url, sources: { password: 'pass=web/x' } });
  const s = new Session({ cdp: g.cdp, credentials: c, receipts: new Receipts(home, 'x'), approver: new Approver(async () => true) });
  try {
    await s.connect();
    // It tries again: Chrome sometimes drops the first attempt of a page that has just loaded, also without Hands (5 times in 360).
    t.page(
      '/connects',
      `<p>Page</p><script>const c=()=>{const k=${W('').replace('PORT', l.port)};k.ready.catch(()=>{});k.closed.catch(()=>setTimeout(c,300))};c()</script>`,
    );
    t.page(
      '/single',
      `<label>Password <input id=p type=password></label><button type=button id=go>Go on</button><script>go.onclick=()=>{window.began=1;try{${js.replaceAll('PORT', l.port)}}catch(e){window.odd=e.name+': '+e.message}window.after=1}</script>`,
    );
    await s.act({
      steps: [
        { do: 'goto', value: t.url + '/single' },
        { do: 'fill', name: 'Password', credential: 'mine', field: 'password' },
      ],
    });
    await s.page.evaluate(
      () => new Promise((r) => document.body.appendChild(Object.assign(document.createElement('iframe'), { id: 'late', onload: r }))),
    );
    const first = s.page,
      real = s.workers.send.bind(s.workers);
    // Chrome's own list: Playwright does not know every tab.
    const list = async () => (await real('Target.getTargets', { filter: [{ type: 'page' }] })).targetInfos.map((x) => x.targetId),
      before = await list(),
      others = async () => (await list()).filter((x) => !before.includes(x));
    let early, tab;
    s.workers.send = async (m, a, sid) => {
      if (sid && m === 'Network.emulateNetworkConditions') tab ??= sid; // a new tab begins with this
      if (tab && sid === tab && m === 'Fetch.enable') {
        await pause(900);
        early ??= l.opened;
      }
      if (fails && tab && sid === tab && m === fails && (m !== 'Runtime.evaluate' || !/^'?1'?$/.test(a.expression)))
        throw new Error('invented');
      return real(m, a, sid);
    };
    s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
    await until(() => early !== undefined, 15000);
    let ends;
    for (const end = Date.now() + (fails ? 15000 : 9000); !ends && Date.now() < end; await pause(25))
      ends = fails ? !(await others()).length : l.opened;
    await pause(fails ? 2500 : 0);
    const say = (js) => Promise.race([first.evaluate(js), pause(4000)]).catch((e) => e.message),
      r = { early, ends: !!ends, end: l.opened, after: await say('window.after'), odd: await say('window.odd') };
    s.workers.send = real;
    // What is still open would try again, and could reach the listener of the next round.
    for (const targetId of await others()) await real('Target.closeTarget', { targetId }).catch(() => {});
    return r;
  } finally {
    await s.close();
    l.close();
  }
}
const all = [
  ...Object.entries(USES).map(([k, js]) => [`window.open, ${k}`, `const w=window.open('');${js}`]),
  ...Object.entries(WAYS),
].flatMap(([k, js]) => [
  [k, js, ''],
  [k, js, 'Fetch.enable'],
]);
all.push(
  ...FAILS.slice(1).flatMap((f) => [
    ['window.open, WebTransport', `const w=window.open('');${USES.WebTransport}`, f],
    ['window.open, a frame', `const w=window.open('');${USES['a frame']}`, f],
  ]),
);
const PARTS = 6;
for (let part = 0; part < PARTS; part++)
  test(`blank tab: no way to a connection before its guard (${part + 1} of ${PARTS})`, { timeout: 280000 }, async (T) => {
    const wrong = [];
    for (const [k, js, fails] of all.filter((_, i) => i % PARTS === part)) {
      const r = await single(js, fails),
        what = `${k}${fails ? `, ${fails} fails` : ''}`;
      T.diagnostic(`${what}: ${JSON.stringify(r)}`);
      if (r.early !== 0) wrong.push(`${what}: ${r.early} before the guard`);
      if (fails && r.end) wrong.push(`${what}: ${r.end} without the guard`);
      if (fails && !r.ends) wrong.push(`${what}: the tab is still there`);
      if (!fails && !r.end) wrong.push(`${what}: does not work afterwards`);
      if (r.after !== 1) wrong.push(`${what}: the first tab does not go on: ${r.after}`);
    }
    assert.deepEqual(wrong, []);
  });

/** A worker that the first tab starts for itself, with a saved login on the page. */
const SOCKET = `new WebSocket('ws://127.0.0.1:PORT/')`,
  start = (kind, js) => `window.k=new ${kind}(URL.createObjectURL(new Blob([${JSON.stringify(js)}])))`,
  WORKERS = {
    'a worker, a socket': start('Worker', SOCKET),
    'a worker, WebTransport': start('Worker', W('')),
    'a shared worker, a socket': start('SharedWorker', SOCKET),
    'a shared worker, WebTransport': start('SharedWorker', W('')),
    'a worker of a worker, a socket': start('Worker', `new Worker(URL.createObjectURL(new Blob([${JSON.stringify(SOCKET)}])))`),
    // Last: one that may not start stays there.
    'a service worker, a socket': `navigator.serviceWorker.register('/connects.js')`,
  };
/** odd: a connection to Chrome is there and answers, but the script that holds the worker's socket messages has failed in it. */
const started = (modes) => async (T) => {
  const wrong = [];
  for (const [k, js] of Object.entries(WORKERS))
    for (const fails of modes) {
      const l = await listener(),
        home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-tab-')),
        c = new Credentials(home, { read: async (x, { kind }) => TRAP[kind] });
      c.add({ name: 'mine', origin: t.url, sources: { password: 'pass=web/x' } });
      const s = new Session({ cdp: g.cdp, credentials: c, receipts: new Receipts(home, 'x'), approver: new Approver(async () => true) });
      try {
        await s.connect();
        t.script('/connects.js', SOCKET.replace('PORT', l.port));
        t.page(
          '/starts',
          `<label>Password <input id=p type=password></label><button type=button id=go>Go on</button><script>go.onclick=()=>{${js.replaceAll('PORT', l.port)};window.after=1}</script>`,
        );
        await s.act({
          steps: [
            { do: 'goto', value: t.url + '/starts' },
            { do: 'fill', name: 'Password', credential: 'mine', field: 'password' },
          ],
        });
        const real = s.workers.send.bind(s.workers),
          first = s.page;
        let early,
          threw = 0,
          twice = 0;
        s.workers.send = async (m, a, sid) => {
          if (sid && m === 'Runtime.addBinding') {
            // Hands can see such a worker through two connections. The second one must not let it go either.
            if (/^a (shared|service)/.test(k)) {
              const { targetInfos } = await real('Target.getTargets');
              for (const x of targetInfos)
                if (/^(shared|service)_worker$/.test(x.type))
                  twice += !!(await real('Target.attachToTarget', { targetId: x.targetId, flatten: true }));
            }
            await pause(900);
            early = l.opened;
            if (fails === true) throw new Error('invented');
          }
          if (fails === 'odd' && sid && m === 'Runtime.evaluate' && a.expression.includes('Raw(')) {
            const r = await real(m, { expression: "throw new Error('invented')" }, sid);
            threw += !!r.exceptionDetails;
            return r;
          }
          return real(m, a, sid);
        };
        s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(() => {});
        await until(() => early !== undefined, 15000);
        await until(() => l.opened, fails ? 2500 : 9000);
        const what = `${k}${fails === 'odd' ? ', its hold is not confirmed' : fails ? ', its guard fails' : ''}`,
          after = await Promise.race([first.evaluate(() => window.after), pause(4000)]);
        T.diagnostic(`${what}: ${early} before, ${l.opened} in the end`);
        if (/^a (shared|service)/.test(k) && !twice) wrong.push(`${what}: was not seen twice`);
        if (fails === 'odd' && !threw) wrong.push(`${what}: the script did not fail`);
        if (early !== 0) wrong.push(`${what}: ${early} before the guard`);
        if (fails ? l.opened : !l.opened) wrong.push(`${what}: ${l.opened} in the end`);
        if (after !== 1) wrong.push(`${what}: the first tab does not go on`);
        s.workers.send = real;
        const ends = first.evaluate(async () => {
          for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
        });
        await Promise.race([ends.catch(() => {}), pause(2000)]);
        await Promise.race([first.goto('about:blank').catch(() => {}), pause(3000)]);
      } finally {
        await s.close();
        l.close();
      }
    }
  assert.deepEqual(wrong, []);
};
test('blank tab: a new worker connects nothing before its own guard, or without it', { timeout: 200000 }, started([false, true]));
test('blank tab: a worker connects nothing if Chrome answers but does not confirm its guard', { timeout: 200000 }, started(['odd']));

/** The guard's own connection to Chrome ends in the middle of it, while Playwright's goes on. */
const LOST = {
  ...Object.fromEntries(Object.entries(WORKERS).filter(([k]) => /socket$/.test(k) && !/of a worker/.test(k))),
  'an empty tab': `const w=window.open();w.eval(${JSON.stringify(W(''))})`,
  'a tab with an address': "window.open('/connects')",
  'an ordinary link': "Object.assign(document.body.appendChild(document.createElement('a')),{href:'/connects',target:'_blank'}).click()",
};
for (const mode of ['its connection ends', 'the first of two connections to a worker ends'])
  test(`blank tab: nothing connects without a guard: ${mode}`, { timeout: 200000 }, async (T) => {
    const wrong = [];
    for (const [k, js] of Object.entries(LOST).filter(([k]) => mode.startsWith('its') || /^a (shared|service)/.test(k))) {
      const l = await listener(),
        home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-tab-')),
        c = new Credentials(home, { read: async (x, { kind }) => TRAP[kind] });
      c.add({ name: 'mine', origin: t.url, sources: { password: 'pass=web/x' } });
      const s = new Session({ cdp: g.cdp, credentials: c, receipts: new Receipts(home, 'x'), approver: new Approver(async () => true) });
      try {
        await s.connect();
        t.script('/connects.js', SOCKET.replace('PORT', l.port));
        t.page('/connects', `<p>Page</p><script>${W('').replace('PORT', l.port)}</script>`);
        t.page(
          '/starts',
          `<label>Password <input id=p type=password></label><button type=button id=go>Go on</button><script>go.onclick=()=>{try{${js.replaceAll('PORT', l.port)}}catch{};window.after=1}</script>`,
        );
        await s.act({
          steps: [
            { do: 'goto', value: t.url + '/starts' },
            { do: 'fill', name: 'Password', credential: 'mine', field: 'password' },
          ],
        });
        const guard = s.workers,
          real = guard.send.bind(guard),
          first = s.page,
          raw = (m) => guard.ws.send(JSON.stringify({ id: 1e9, ...m }));
        let early,
          own = 0,
          done = false;
        guard.send = async (m, a, sid) => {
          if (sid && !done && m === (/tab|link/.test(k) ? 'Fetch.enable' : 'Runtime.addBinding')) {
            done = true;
            if (mode.startsWith('its')) {
              guard.ws.close();
              await until(() => guard.ws.readyState === 3, 3000);
            } else {
              for (const x of (await real('Target.getTargets')).targetInfos)
                if (/^(shared|service)_worker$/.test(x.type) && x.url.includes('127.0.0.1'))
                  await real('Target.attachToTarget', { targetId: x.targetId, flatten: true });
              raw({ method: 'Target.detachFromTarget', params: { sessionId: sid } });
            }
            await pause(1500);
            early = l.opened;
          } else if (sid && done && m === 'Runtime.addBinding') {
            await pause(2500); // the second one's own guard takes a while
            own = l.opened + 1;
          }
          return real(m, a, sid);
        };
        const o = s.act({ steps: [{ do: 'click', name: 'Go on' }] }).catch(String);
        await until(() => early !== undefined, 15000);
        if (mode.startsWith('its')) await pause(1500);
        else await until(() => l.opened, 9000);
        const after = await Promise.race([first.evaluate(() => window.after).catch(String), pause(4000)]);
        await Promise.race([o, pause(9000)]);
        T.diagnostic(`${k}: ${early} without a guard, ${l.opened} in the end, own guard ${own}`);
        if (early !== 0) wrong.push(`${k}: ${early} without a guard`);
        if (after !== 1) wrong.push(`${k}: the first tab does not go on: ${after}`);
        if (mode.startsWith('its')) {
          if (l.opened) wrong.push(`${k}: ${l.opened} in the end`);
          // The next step connects anew, with a guard. What was refused does not start then either.
          const p = await s.act({ steps: [{ do: 'wait', value: 'Go on' }] });
          await pause(700);
          if (/step 1/.test(p) || s.workers === guard || s.workers.ws.readyState !== 1) wrong.push(`${k}: Hands does not go on: ${p}`);
          if (l.opened) wrong.push(`${k}: ${l.opened} after Hands has connected again`);
        } else {
          if (own !== 1) wrong.push(`${k}: before the second one had its own guard: ${own - 1}`);
          if (!l.opened) wrong.push(`${k}: does not work afterwards`);
        }
        const ends = (s.page || first).evaluate(async () => {
          for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
        });
        await Promise.race([ends.catch(() => {}), pause(2000)]);
        await Promise.race([(s.page || first).goto('about:blank').catch(() => {}), pause(3000)]);
      } finally {
        await s.close();
        l.close();
      }
    }
    assert.deepEqual(wrong, []);
  });
