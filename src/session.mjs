// SPDX-License-Identifier: Apache-2.0
// One browser, one account. Playwright is the plumbing; the rules, approvals and receipts are here.
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { Hatch } from './cdp.mjs';
import { Relay } from './relay.mjs';
import { Field, Next, recording, takes } from './field.mjs';
import { covers } from './manifest.mjs';
import { BINDING, KEY, answer, hook, release } from './sockets.mjs';
import { Payments, cents as toCents, money, show } from './payments.mjs';
import { REDACTED, Redactor } from './redact.mjs';
import {
  PASSKEY,
  SENT_CODE,
  SIGNIN,
  SIGNIN_NEXT,
  SIGNIN_SEND,
  actingUrl,
  counter,
  devSocket,
  graphqlRead,
  hasToken,
  lookupPost,
  needsApproval,
  ownAddress,
  sameSite,
  signedRequest,
  socketRead,
  unclear,
} from './rules.mjs';
import { BRACE, BRACE_FRAMES, UNBRACE, Workers } from './workers.mjs';
import { Stop, clip as cut, hash, oneLine, originOf, place, plain as oneLinePlain, sleep, sq } from './util.mjs';

const ACT = new Set([
  'link',
  'button',
  'textbox',
  'searchbox',
  'combobox',
  'checkbox',
  'radio',
  'switch',
  'tab',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'option',
  'slider',
  'spinbutton',
  'treeitem',
]);
const SECRET_FIELD =
  'input[type=password], input[autocomplete*="one-time-code"], input[autocomplete*="cc-number"], input[autocomplete*="cc-csc"], input[autocomplete*="cc-exp"], input[name="cardnumber"], input[name="cvc"], input[name="cvv"]';
const BOX = new Set([
  'navigation',
  'main',
  'dialog',
  'alertdialog',
  'form',
  'banner',
  'contentinfo',
  'complementary',
  'alert',
  'status',
  'table',
  'region',
  'search',
  'menu',
  'listbox',
  'iframe',
]);
const FIND = [
  'link',
  'button',
  'textbox',
  'searchbox',
  'combobox',
  'checkbox',
  'radio',
  'switch',
  'tab',
  'menuitem',
  'option',
  'spinbutton',
];
const CHALLENGE = /recaptcha\/.*\/(anchor|bframe)|hcaptcha\.com|challenges\.cloudflare\.com|captcha-delivery\.com|arkoselabs|funcaptcha/;
const bare = (ls) => ls.map((l) => l.replace(/\b(f?\d*e|c)\d+ /, '')).join('\n');
const textOf = (n) => (typeof n === 'string' ? n : sq([n.text, ...(n.children || []).map(textOf)].filter(Boolean).join(' ')));
const FIELDS = 'hands.fields'; // fields whose content is never shown
const LATE = 10000; // a write this long after an action is still put down to that action

/** As long as a saved login is remembered, that is until Hands leaves: socket messages are looked at all that time. */
const KEPT = 1e10;
const GONE = /context|object/i, // Chrome no longer knows the field: its document has gone
  unwatched = (x) => (/could not be watched/.test(x?.message) ? oneLine(x) : `this page could not be watched (${oneLine(x)})`);
/** Would a click on this element, in the middle of what can be seen of it, land on it? Playwright does not look at that when it is told not to wait. */
async function uncovered(h) {
  const ok = await h.evaluate((e) => {
    for (const r of e.getClientRects()) {
      const [l, t, x, y] = [Math.max(r.left, 0), Math.max(r.top, 0), Math.min(r.right, innerWidth), Math.min(r.bottom, innerHeight)];
      if (x - l < 1 || y - t < 1) continue;
      let hit = document.elementFromPoint((l + x) / 2, (t + y) / 2);
      for (let n; (n = hit?.shadowRoot?.elementFromPoint((l + x) / 2, (t + y) / 2)) && n !== hit;) hit = n;
      if (hit?.closest('label')?.control === e) return true;
      for (; hit; hit = hit.assignedSlot || hit.parentNode || hit.host) if (hit === e) return true;
      return false;
    }
    return false;
  });
  if (!ok) throw new Error('something covers the element');
}
/** The very page: its address and which document it is, so that the same address loaded again is another page. */
const spot = (p) => `${p?.__docs || 0} ${p?.url() || ''}`;
export class Session {
  /** sites: origins this account may be used on (null: any). links: 'ask' asks before every link the manifest does not list. */
  constructor({
    cdp,
    approver,
    receipts,
    manifests = [],
    account = '',
    sites = null,
    links = '',
    downloads = '',
    credentials = null,
    payments = null,
    replaying = false,
    vouched = true,
  }) {
    Object.assign(this, {
      cdp,
      approver,
      receipts,
      manifests,
      account,
      sites,
      links,
      replaying,
      downloads: downloads || path.join(path.dirname(receipts?.file || '.'), 'downloads'),
    });
    this.credentials = credentials;
    /** Does the person see the questions for sure? false: they go through an AI tool that nobody vouched for (server.mjs). */
    this.vouched = vouched;
    this.payments = payments;
    this.redact = new Redactor();
    this.typed = new Set();
    this.signin = null;
    this.ended = null; // the last one, if its page cancelled the form
    this.kept = []; // saved passwords and codes that were typed, each with the one site it is for
    if (receipts) this.receipts = Object.assign(Object.create(receipts), { add: (r) => receipts.add(this.redact.any(r)) });
    this.live = new Map();
    this.listed = []; // which page Chrome lists each request under, for the last seconds
    this.lastNet = 0;
    this.nodes = new Map();
    this.lastLines = null;
    this.lastKey = '';
    this.notes = [];
    this.since = 0;
    this.stuckOn = '';
    this.log = [];
    this.asking = 0;
    this.askedMs = 0;
    this.win = null;
    this.told = new Set();
    this.lastUrl = '';
  }
  // ---------- browser ----------
  async watch(p) {
    if (p.__hands) return p.__hands;
    return (p.__hands = (async () => {
      p.setDefaultTimeout(5000);
      p.on('request', (r) => {
        const at = Date.now();
        while (this.listed[0]?.at < at - 5000) this.listed.shift();
        this.listed.push({ p, at, method: r.method(), url: r.url().split('#')[0], by: new Set() });
        if (['document', 'xhr', 'fetch', 'script', 'stylesheet'].includes(r.resourceType())) {
          this.live.set(r, Date.now());
          this.lastNet = Date.now();
        }
      });
      const end = (r) => {
        if (this.live.delete(r)) this.lastNet = Date.now();
      };
      p.on('requestfinished', end);
      p.on('requestfailed', end);
      p.on('popup', (q) => {
        this.popup = q;
        this.watch(q).catch(() => {});
      });
      p.on('dialog', async (d) => {
        let ok = d.type() === 'alert' || d.type() === 'beforeunload';
        if (d.type() === 'confirm') {
          const a = await this.approve(`answer OK to: "${this.plain(d.message(), 200)}"`);
          ok = a.ok;
          if (ok && this.win) Object.assign(this.win, { approved: true, by: a.by, wrote: true });
        } // that was the question: what follows is its answer
        this.notes.push(`${d.type()} dialog "${this.clip(d.message(), 200)}" ${ok ? 'accepted' : 'dismissed'}`);
        await (ok ? d.accept() : d.dismiss()).catch(() => {});
      });
      p.on('download', (d) => this.saveDownload(d).catch((e) => this.notes.push(`download failed: ${oneLine(e)}`)));
      await p.exposeBinding(BINDING, ({ frame }, m) => {
        this.onSend({ method: 'WS', url: m.url, body: m.text, all: m.all, unread: m.unread })
          .catch(() => false)
          .then((ok) => frame.evaluate(answer, { KEY, id: m.id, ok }))
          .catch(() => {});
      });
      await this.arm(p, this.kept.length ? KEPT : 0);
      await this.sockets(p);
      p.__hatch = await Hatch.page(this.ctx, p);
      p.__hatch.s.on('Runtime.bindingCalled', (e) => Next.said(p, e));
      p.__hatch.s.on('Page.frameRequestedNavigation', (e) => e.frameId === p.__target && Next.asks(p, e));
      p.__hatch.s.on('Page.frameStartedNavigating', (e) => e.frameId === p.__target && Next.goes(p, e));
      p.__target = (await p.__hatch.send('Target.getTargetInfo')).targetInfo.targetId;
      await this.workers.page(p.__target);
      await p.__hatch.guard(
        (r) => this.onSend(r),
        (loader) => {
          p.__docs = (p.__docs || 0) + 1;
          p.__loader = loader;
          this.workers.again().catch(() => {});
          // The login's own form or button leads to one next page. A second one is somewhere else.
          const g = this.signin;
          if (g?.sent && g.page === p) {
            if (g.moved) this.signin = null;
            g.moved = true;
          }
          if (this.win) this.win.newPage = true;
          // Signed in and on the next page: the name may now be part of ordinary addresses.
          this.kept = this.kept.filter((k) => k.what !== 'username' || !k.fields.has('password'));
        },
        async (r, q) => (await this.leaks(r)) || !(await this.workers.clear(q, 'page', p.__target)),
      );
      if (this.kept.length) await p.__hatch.wide();
    })());
  }
  /** Kept in the Hands folder, never over an existing file, never opened. */
  async saveDownload(d) {
    const name =
        path
          .basename(d.suggestedFilename())
          .replace(/[^\w. ()-]/g, '_')
          .replace(/^\.+/, '') || 'download',
      { name: n, ext } = path.parse(name);
    fs.mkdirSync(this.downloads, { recursive: true, mode: 0o700 });
    let f = path.join(this.downloads, name);
    for (let i = 2; fs.existsSync(f); i++) f = path.join(this.downloads, `${n} (${i})${ext}`);
    await d.saveAs(f);
    this.notes.push(`downloaded ${f}`);
    this.receipts.add({
      account: this.account || undefined,
      do: 'download',
      target: path.basename(f),
      url: place(d.url()),
      approval: 'not needed',
      changed: false,
      done: true,
    });
  }
  async connect() {
    if (this.broken) {
      this.broken = false;
      return this.reconnect();
    }
    if (this.page && !this.page.isClosed()) return;
    if (!this.ctx) {
      // Playwright wants a new tab or worker to start: may it? Without a guard nothing does.
      let guard;
      const relay = await new Relay(
        async (x) => {
          for (const end = Date.now() + 15000; !guard && Date.now() < end;) await sleep(10); // still connecting
          return !!guard && guard.may(x);
        },
        { brace: BRACE, frames: BRACE_FRAMES, unbrace: UNBRACE },
      ).open(this.cdp);
      this.browser = await chromium.connectOverCDP(relay).catch((e) => {
        relay.close();
        throw e;
      });
      this.ctx = this.browser.contexts()[0];
      this.bye = new Promise((r) => {
        this.leave = () => r({ ok: false, by: 'Hands was closed' });
      });
      try {
        this.workers = guard = await Workers.open(
          this.cdp,
          (r) => this.onSend(r),
          (u, why) => this.notes.push(`a background worker or frame (${this.plain(place(u))}) could not be watched: ${this.plain(why)}`),
          (r) => this.leaks(r),
          (r, since, by) => this.whose(r, since, by),
          (target) => this.placed(target),
          (ids) => {
            // New tabs, workers and frames are not watched any more. So the sign-in ends, new tabs close, and the next step connects anew.
            this.broken = true;
            this.signin = null;
            ids.forEach((id) => relay.end(id));
            if (relay.live)
              this.notes.push('Hands lost its watch over new tabs and background workers, and connects again with the next step');
          },
        );
        // Saved logins that were typed before are still looked for.
        if (this.kept.length) {
          for (const x of this.ctx.pages()) x.__name ??= Promise.resolve();
          await this.workers.wide();
          await this.workers.hold(KEPT);
        }
      } catch (e) {
        await this.browser.close().catch(() => {});
        this.ctx = null;
        throw e;
      }
    }
    for (let n = 0; ; n++) {
      const ps = this.ctx.pages().filter((p) => !p.url().startsWith('devtools:') && !p.isClosed());
      this.page = ps.find((p) => p.url() === this.lastUrl) || ps[0] || (await this.ctx.newPage());
      try {
        return await this.watch(this.page);
      } catch (e) {
        // One that was just closing: take another. Its own news of that can come a little later.
        for (const end = Date.now() + 1000; !this.page.isClosed() && Date.now() < end;) await sleep(20);
        if (n === 3 || !this.page.isClosed()) throw e;
      }
    }
  }
  /** Every frame, each with a limit: a frame that does not answer must not hold up the rest. */
  sockets(p, hold = 0, fn = hook, arg = { BINDING, KEY, hold }) {
    return Promise.all([
      hold ? this.workers.hold(hold) : 0,
      ...p.frames().map((f) => Promise.race([f.evaluate(fn, arg), sleep(2000)]).catch(() => {})),
    ]);
  }
  /** Is the hold on socket messages in place for every new document of this tab? No answer within three seconds counts as no. */
  async placed(target) {
    for (const end = Date.now() + 3000; Date.now() < end; await sleep(10))
      for (const p of this.ctx?.pages() || []) {
        p.__name ??= this.arm(p, this.kept.length ? KEPT : 0)
          .then(() => this.ctx.newCDPSession(p))
          .then(async (c) => {
            const { targetInfo } = await c.send('Target.getTargetInfo');
            c.detach().catch(() => {});
            p.__placed = targetInfo.targetId;
          })
          .catch(() => {});
        if (p.__placed === target) return true;
      }
    return false;
  }
  /** Puts the hold on socket messages into every document this page opens from now on. */
  async arm(p, hold) {
    if (p.__armed >= hold) return;
    await p.addInitScript(hook, { BINDING, KEY, hold });
    p.__armed = hold;
  }
  /** The page that Chrome lists this request under. Each entry counts once for each guard that asks. '': none, after three seconds. */
  async whose({ method, url }, since, by) {
    for (const end = Date.now() + 3000; ; await sleep(10)) {
      const i = this.listed.findIndex(
        (x) => x.at > since - 300 && x.method === method && x.url === url.split('#')[0] && x.p.__target && !x.by.has(by),
      );
      if (i >= 0) {
        this.listed[i].by.add(by);
        return this.listed[i].p.__target;
      }
      if (Date.now() > end) return '';
    }
  }
  /** Before a saved login is typed: every request and socket message of this page, its frames, workers and new tabs is looked at from now
   *  on. Throws if that is not certain for any of them. */
  async contain(p, ms) {
    for (const x of this.ctx.pages()) x.__name ??= Promise.resolve(); // tabs that are there already are not new ones (placed)
    await Promise.all([
      this.arm(p, ms),
      // In this order: Chrome holds what an open page loads for the whole browser only once the page's own guard is set again.
      this.workers.wide().then(() => p.__hatch.wide()),
      this.workers.hold(ms, true),
      ...p.frames().map(async (f) => {
        const ok = await Promise.race([f.evaluate(hook, { BINDING, KEY, hold: ms }), sleep(3000)]).catch(() => false);
        if (ok !== true && !f.isDetached()) throw new Error('a frame of this page could not be watched');
      }),
    ]);
  }
  /** Is a saved login still in this document? Until it has been sent, yes: the page can have moved it to another field. After that, as long
   *  as a field that Hands filled in still has something in it. */
  async holds(p) {
    const x = p.__typed;
    if (!x || x.docs !== p.__docs) return false;
    if (!x.sent) return true;
    return (await Promise.all(x.els.map((e) => e.full().catch((y) => !GONE.test(y?.message))))).some(Boolean);
  }
  /** The same check as before a saved login is typed, now before a step that could send it. If it fails, the step is not done, the approval
   *  ends, what the page tries to send because of the steps so far is blocked, and the fields are emptied. */
  async secure(p) {
    try {
      await this.contain(p, KEPT);
    } catch (x) {
      const why = unwatched(x);
      this.signin = null;
      if (this.win) this.win.refused = why;
      const before = p.__typed?.sent,
        out = await this.empty(p);
      this.receipts.add({
        account: this.account || undefined,
        do: 'saved login',
        target: 'the next step with the login on the page',
        url: place(p.url()),
        risky: true,
        approval: `refused: ${why}`,
        changed: false,
        done: false,
      });
      throw new Stop(
        `stopped: ${why}, so this step was not done${before ? '' : ' and the login was not sent'}. ${
          out ? 'The fields that Hands had filled in were emptied.' : 'The login may still be filled in.'
        } Ask the user to sign in.`,
      );
    }
  }
  /** Before a step: strict while a saved login is on the page, and otherwise as well as it goes. */
  async renew(p) {
    if (await this.holds(p)) await this.secure(p);
    else await this.sockets(p, LATE);
  }
  /** Takes a saved login out of the fields again. All of them first, and only then does the page hear of it. */
  async empty(p) {
    const els = p.__typed?.docs === p.__docs ? p.__typed.els : [],
      each = (f) => Promise.all(els.map((e) => Promise.race([f(e), sleep(2000)]).catch((x) => GONE.test(x?.message))));
    const out = await each((e) => e.empty());
    await each((e) => e.told());
    return out.every((x) => x === true);
  }
  /** Anything still waiting for an answer is refused first: letting go of the browser would send it. */
  async close() {
    this.leave?.();
    await sleep(this.asking ? 100 : 0);
    // Every page where messages are held, not only the current one: they must go through again once Hands has left.
    const pages = new Set([this.page, ...(this.ctx?.pages() || []).filter((p) => p.__armed)]);
    await Promise.all([...pages].map((p) => p && !p.isClosed() && this.sockets(p, 0, release, KEY)));
    await this.workers?.close().catch(() => {});
    await this.browser?.close().catch(() => {});
    this.ctx = this.page = null;
  }
  async reconnect() {
    await Promise.race([this.close(), sleep(3000)]);
    this.ctx = this.page = this.popup = null;
    this.live.clear();
    await this.connect();
  }
  /** A time limit that stands still while a person is being asked. After it passes, the abandoned step can no longer act. */
  async within(p, ms, what, tk) {
    const t0 = Date.now(),
      a0 = this.askedMs;
    let done = false;
    const guard = (async () => {
      while (!done) {
        await sleep(100);
        if (!this.asking && Date.now() - t0 - (this.askedMs - a0) > ms && !done) {
          if (tk) {
            tk.dead = true;
            this.signin = null;
          }
          throw new Error(`${what}: no answer from the page after ${ms / 1000} s`);
        }
      }
    })();
    guard.catch(() => {});
    p.catch(() => {});
    try {
      return await Promise.race([p, guard]);
    } finally {
      done = true;
    }
  }
  /** One step with its time limit. */
  run(st, opts = {}, ms = 75000) {
    const tk = { dead: false };
    return this.within(this.step(st, { ...opts, tk }), ms, 'step', tk);
  }
  /** Every page read is bounded: a page that stops answering must not hang the task. */
  ev(fn, arg, ms = 6000) {
    let t;
    return Promise.race([
      this.page.evaluate(fn, arg),
      new Promise((_, no) => {
        t = setTimeout(() => no(new Error('the page is not answering')), ms);
      }),
    ]).finally(() => clearTimeout(t));
  }
  /** Settled: no recent page request in flight, nothing changing, no visible loading label, nobody being asked. */
  async settle(max = 8000, all = true) {
    let t0 = Date.now();
    const cap = Math.min(max, this.replaying ? 5000 : 3000);
    let label = false,
      silent = 0;
    await sleep(60);
    if (this.popup) {
      const q = this.popup;
      this.popup = null;
      // One that has closed meanwhile is nowhere to go on.
      const there = await this.watch(q).then(
        () => true,
        (e) => {
          if (!q.isClosed()) throw e;
        },
      );
      if (there) this.page = q;
    }
    while (Date.now() < t0 + max) {
      if (this.page.isClosed()) {
        await this.connect();
        this.lastNet = Date.now();
      } // a small window that closed itself: go on in the page that opened it
      if (this.asking) {
        await sleep(50);
        t0 = Date.now();
        continue;
      }
      const now = Date.now();
      for (const [r, t] of this.live) if (now - t > (this.replaying ? 10000 : 3000)) this.live.delete(r);
      const busy = all ? this.live.size : [...this.live.values()].some((t) => t >= this.since);
      if (busy || (now - this.lastNet < 120 && now - t0 < 3000)) {
        await sleep(40);
        continue;
      }
      if (this.still !== this.page.url()) {
        const kind = await this.ev(
          () =>
            document.readyState !== 'complete' ? '' : document.contentType !== 'text/html' ? 'file' : self.origin === 'null' ? 'boxed' : '',
          undefined,
          2000,
        ).catch(() => '');
        if (
          kind === 'file' ||
          (kind === 'boxed' && !(await this.ev(() => new Promise((r) => setTimeout(() => r(true), 10)), undefined, 700).catch(() => false)))
        )
          this.still = this.page.url();
      }
      if (this.still === this.page.url()) {
        const a = await this.size();
        await sleep(120);
        if (a && a === (await this.size())) return;
        continue;
      }
      const st = await this.ev(
        (wait) =>
          new Promise((done) => {
            let t;
            const fin = () => {
              o.disconnect();
              done(
                document.readyState === 'loading'
                  ? 'busy'
                  : wait &&
                      ([...document.querySelectorAll('[aria-busy=true]')].some((e) => e.getClientRects().length) ||
                        /(^|\n)\s*loading\b[^\n]{0,30}(\.\.\.|…)/i.test(document.body?.innerText || ''))
                    ? 'label'
                    : 'ok',
              );
            };
            const o = new MutationObserver(() => {
              clearTimeout(t);
              t = setTimeout(fin, 120);
            });
            o.observe(document, { subtree: true, childList: true, characterData: true, attributes: true });
            t = setTimeout(fin, 120);
            setTimeout(fin, 900);
          }),
        this.stuckOn !== this.page.url() && Date.now() < t0 + cap,
        2500,
      ).catch(() => 'silent');
      if (st === 'silent') {
        if (++silent > 1 && (await this.size())) this.still = this.page.url();
        continue;
      }
      if (st === 'label') label = true;
      else if (label && st === 'ok' && Date.now() >= t0 + cap) this.stuckOn = this.page.url();
      if (st === 'ok') return;
      await sleep(80);
    }
  }
  /** Timers do not run in a page that may not run scripts (raw files, sandboxed pages), so it is measured from outside. '' if it does not answer. */
  size() {
    return this.ev(
      () =>
        document.readyState === 'loading'
          ? ''
          : `${document.getElementsByTagName('*').length}/${document.documentElement?.textContent.length}`,
      undefined,
      1500,
    ).catch(() => '');
  }
  // ---------- reading ----------
  // Saved and typed secrets are taken out before a text is searched, counted, compared or cut (redact.mjs).
  clip(s, n) {
    return cut(this.redact.text(s), n);
  }
  plain(s, n) {
    return oneLinePlain(this.redact.text(String(s ?? '')), n);
  }
  async pageText() {
    return this.redact.text(await this.rawText());
  }
  async rawText() {
    await this.learn();
    return (
      await this.ev(() =>
        [document.body?.innerText || '', ...[...document.querySelectorAll('textarea')].map((t) => t.value)].join('\n'),
      ).catch(() => '')
    )
      .split('\n')
      .map((l) => l.trimEnd())
      .filter(Boolean)
      .join('\n');
  }
  async mainHash() {
    return hash(sq(await this.ev(() => (document.querySelector('main,[role=main]') || document.body)?.innerText || '').catch(() => '')));
  }
  /** Parts of the page Playwright cannot see. Asked for only when the page has a component that hides its inside. */
  async closed() {
    if (
      !(await this.ev(() =>
        [...document.querySelectorAll('*')].some(
          (e) => e.localName.includes('-') && !e.shadowRoot && customElements.get(e.localName) && e.getClientRects().length,
        ),
      ).catch(() => false))
    )
      return [];
    return this.redact.any(await this.page.__hatch.closed().catch(() => []));
  }
  /** What is in password, code and card fields, whoever typed it, and in the fields Hands filled. A field stays on the list when the page
   *  makes it readable. Read only to keep it out of everything Hands says or writes. */
  async learn() {
    await Promise.all(
      this.page.frames().map((f) =>
        Promise.race([
          f.locator(SECRET_FIELD).evaluateAll((es, key) => {
            const K = Symbol.for(key),
              l = globalThis[K] ?? Object.defineProperty(globalThis, K, { value: new Set() })[K];
            for (const e of es) l.add(e);
            for (const e of l) if (!e.isConnected) l.delete(e);
            return [...l].map((e) => e.value).filter(Boolean);
          }, FIELDS),
          sleep(800).then(() => []),
        ])
          .catch(() => [])
          .then((vs) => {
            for (const v of vs) this.secret(v);
          }),
      ),
    );
  }
  secret(v, o) {
    this.typed.add(sq(v));
    this.redact.add(v, o);
  }
  /** Only a whole value is hidden in a field: hiding the start of one would tell whoever types a guess that it is right. */
  mask(n, field = false) {
    if (typeof n === 'string') return field && n && this.typed.has(sq(n)) ? '•••' : this.redact.text(n);
    if (!n || typeof n !== 'object') return n;
    if (Array.isArray(n)) return n.map((x) => this.mask(x, field));
    const f = ['textbox', 'searchbox', 'combobox', 'spinbutton'].includes(n.role);
    return { ...n, name: this.redact.text(n.name), text: this.mask(n.text, f), children: n.children && this.mask(n.children, f) };
  }
  async snapshot() {
    let tree;
    await this.learn();
    try {
      tree = await this.page.ariaSnapshotJSON({ mode: 'ai', timeout: 8000 });
    } catch {
      tree = [];
    }
    await this.learn();
    if (!this.redact.empty) tree = this.mask(tree);
    const nodes = (this.nodes = new Map()),
      lines = [],
      seen = new Map();
    let run = [];
    const put = (d, s) => lines.push('  '.repeat(d) + s),
      flush = (d) => {
        const t = sq(run.join(' '));
        run = [];
        if (t) put(d, this.clip(t, 400));
      };
    const walk = (n, d) => {
      if (typeof n === 'string') return void run.push(n);
      const role = n.role,
        name = sq(n.name),
        kids = n.children || [];
      if (role === 'text') return void run.push(n.text ?? n.name ?? '');
      const go = (k) => {
        if (n.text) run.push(n.text);
        for (const c of kids) walk(c, k);
      };
      if (n.ref && (ACT.has(role) || n.cursor === 'pointer')) {
        const own = name || this.clip(textOf(n), 120),
          key = role + '\0' + name,
          nth = seen.get(key) || 0;
        seen.set(key, nth + 1);
        nodes.set(n.ref, { ref: n.ref, role, name, own, nth });
        if (ACT.has(role) || own) {
          flush(d);
          let s = `${n.ref} ${role === 'generic' ? 'clickable' : role} "${this.clip(own, 120)}"`;
          const val = ['textbox', 'searchbox', 'combobox', 'spinbutton'].includes(role) ? sq(n.text) : '';
          if (val) s += ` value="${this.clip(val, 80)}"`;
          for (const f of ['checked', 'selected', 'expanded', 'disabled', 'pressed']) if (n[f] && n[f] !== 'false') s += ' ' + f;
          put(d, s);
          const inner = textOf(n);
          if (!val && inner && inner !== own && !own.includes(inner)) put(d + 1, this.clip(inner, 200));
          const deep = (c) => {
            if (typeof c === 'string') return;
            if (ACT.has(c.role)) walk(c, d + 1);
            else (c.children || []).forEach(deep);
          };
          kids.forEach(deep);
          run = [];
          return;
        }
      }
      if (role === 'heading') {
        flush(d);
        put(d, '# ' + this.redact.text(name || textOf(n)));
        const at = lines.length;
        go(d);
        run = [];
        lines.splice(at, lines.length - at, ...lines.slice(at).filter((l) => /^\s*f?\d*e\d+ /.test(l)));
        return;
      }
      if (role === 'row') {
        flush(d);
        const at = lines.length;
        for (const c of kids) {
          walk(c, d + 1);
          flush(d + 1);
        }
        const cells = lines.splice(at).map((l) => l.trim());
        if (cells.length) put(d, this.redact.text(cells.join(' | ')));
        return;
      }
      if (role === 'img') {
        if (name) run.push(`[img ${this.clip(name, 60)}]`);
        return;
      }
      if (BOX.has(role)) {
        flush(d);
        put(d, `[${role}${name ? ' ' + this.clip(name, 60) : ''}]`);
        const at = lines.length;
        go(d + 1);
        flush(d + 1);
        if (lines.length === at) lines.pop();
        return;
      }
      const block = !['generic', 'strong', 'emphasis', 'code', 'superscript', 'subscript'].includes(role);
      if (block) flush(d);
      go(d);
      if (block) flush(d);
    };
    for (const n of [].concat(tree || [])) walk(n, 0);
    flush(0);
    const hidden = await this.closed();
    if (hidden.length) {
      put(0, '[closed component]');
      for (const c of hidden) {
        if (c.text) put(1, this.clip(c.text, 400));
        else {
          nodes.set(c.ref, c);
          put(1, `${c.ref} ${c.role} "${this.clip(c.own, 120)}"${c.disabled ? ' disabled' : ''}`);
        }
      }
    }
    if (!lines.length) lines.push(...(await this.pageText()).split('\n'));
    return { lines, url: this.page.url(), title: this.redact.text(await this.ev(() => document.title).catch(() => '')) };
  }
  render(s, { query, full, diff } = {}) {
    const m = this.manifestFor(s.url);
    let extra = '';
    if (m && !this.told.has(m.site)) {
      this.told.add(m.site);
      extra = `declared actions on this site (do:"use", name, inputs): ${m.summary()}. ${m.other === 'read' ? 'Any other change here is refused.' : ''}\n`;
    }
    const o = originOf(s.url),
      mine = this.told.has('$' + o)
        ? []
        : [
            ...(this.credentials?.view() || [])
              .filter((c) => c.origin === o && !c.paused)
              .map((c) => `saved login "${c.name}" (${c.holds.join(', ')}): fill with credential and field, not with a value`),
            ...(this.payments?.list() || [])
              .filter((c) => c.merchants.includes(o))
              .map((c) => `card "${c.name}" ending ${c.last4}: do:"pay" with card, amount, currency`),
          ];
    this.told.add('$' + o);
    extra += mine.map((x) => x + '\n').join('');
    const head = `url: ${s.url}\ntitle: ${s.title}\n${extra}${this.notes.map((n) => n + '\n').join('')}`;
    this.notes = [];
    const key = s.url.split('#')[0],
      prev = this.lastKey === key ? this.lastLines : null;
    this.lastKey = key;
    this.lastLines = s.lines;
    let ls = s.lines,
      note = '';
    if (query) {
      const qs = String(query)
          .toLowerCase()
          .split('|')
          .map((q) => q.trim())
          .filter(Boolean),
        keep = new Set();
      ls.forEach((l, i) => {
        if (qs.some((q) => l.toLowerCase().includes(q))) for (let k = i - 2; k <= i + 3; k++) keep.add(k);
      });
      ls = ls.filter((_, i) => keep.has(i));
      note = `(${ls.length} of ${s.lines.length} lines match)\n`;
    } else if (diff && prev) {
      const c = new Map();
      prev.forEach((l) => c.set(l, (c.get(l) || 0) + 1));
      const add = [];
      for (const l of s.lines) {
        const k = c.get(l) || 0;
        if (k) c.set(l, k - 1);
        else add.push('+ ' + l.trim());
      }
      const del = [];
      for (const [l, k] of c) for (let i = 0; i < k; i++) del.push('- ' + l.trim());
      if (add.length + del.length < s.lines.length * 0.5) {
        if (!add.length && !del.length) return head + 'page unchanged';
        ls = [...add, ...(del.length > 15 ? [`- (${del.length} lines removed)`] : del)];
        note = 'changes (other refs still valid):\n';
      }
    }
    let body = ls.join('\n');
    const lim = full ? 40000 : 9000;
    if (body.length > lim) body = body.slice(0, lim) + `\n… ${body.length - lim} more characters: use query or full`;
    return head + note + body;
  }
  async observe(a = {}) {
    return this.redact.text(await this.look(a));
  }
  async look(a) {
    await this.connect();
    await this.within(
      this.ev(() => 1),
      7000,
      'read',
    ).catch(() => this.reconnect());
    await this.settle(1500);
    const s = await this.snapshot();
    if (!a.text) return this.render(s, a);
    const k = [this.lastKey, this.lastLines],
      o = this.render({ ...s, lines: (await this.pageText()).split('\n') }, a);
    [this.lastKey, this.lastLines] = k;
    return o;
  }
  // ---------- rules ----------
  manifestFor(url) {
    const o = originOf(url);
    return this.manifests.find((m) => m.site === o);
  }
  async approve(what) {
    const t = Date.now();
    this.asking++;
    try {
      return await Promise.race([
        this.approver.request({ account: this.account, site: originOf(this.page.url()), what: this.redact.text(what) }),
        this.bye,
      ]);
    } finally {
      this.asking--;
      this.askedMs += Date.now() - t;
    }
  }
  async stopAtChallenge() {
    let hit = /^(just a moment|attention required|access denied|are you a robot)/i.test(await this.ev(() => document.title).catch(() => ''))
      ? 'a challenge page'
      : '';
    for (const f of this.page.frames()) {
      if (hit || !CHALLENGE.test(f.url()) || /size=invisible/.test(f.url())) continue;
      let shown = true;
      try {
        const e = await f.frameElement(),
          b = await e.boundingBox();
        shown = !!b && b.width > 60 && b.height > 40 && (await e.isVisible());
      } catch {}
      if (shown) hit = 'a CAPTCHA';
    }
    if (hit)
      throw new Stop(
        `stopped: this page shows ${hit}. Hands does not solve these. Ask the user to finish it in the browser, then continue.`,
      );
  }
  checkPlace(url, about) {
    if (url === 'about:blank') return;
    if (!/^https?:/.test(url)) throw new Stop(`stopped: ${about} is not an ordinary web page.`);
    if (this.sites && !this.sites.includes(originOf(url)))
      throw new Stop(`stopped: account "${this.account}" may only be used on ${this.sites.join(', ')}, not ${originOf(url)}.`);
    const m = this.manifestFor(url);
    if (m && !m.pageOk(url)) throw new Stop(`stopped: ${place(url)} is outside the pages declared for ${m.site}.`);
  }
  /** A link that gives no sign of being a page, on a site where the user is signed in. Returns why, or ''. */
  async unsure(to) {
    let u;
    try {
      u = new URL(to);
    } catch {
      return '';
    }
    if (!/^https?:/.test(to)) return '';
    const m = this.manifestFor(to),
      here = this.page.url();
    if (m?.isRead('GET', to) || (m?.pages && m.pageOk(to)) || place(to) === place(here)) return '';
    if (this.links === 'ask') return u.pathname === '/' && !u.search ? '' : 'you asked to be asked before every link';
    const why = unclear(to);
    if (!why || hasToken(to)) return why;
    if (!(await this.ctx.cookies(to).catch(() => [1])).length) return ''; // nobody is signed in there, so it cannot act for anyone
    const out =
      sameSite(to, here) &&
      (await this.ev(
        () => {
          const t = [...document.querySelectorAll('a,button')],
            is = (r) => (e) => r.test((e.textContent || '').trim());
          return t.some((e) => is(/^(sign|log) ?in\b/i)(e) && e.getClientRects().length) && !t.some(is(/^(sign|log) ?(out|off)\b/i));
        },
        undefined,
        1500,
      ).catch(() => false));
    return out ? '' : why;
  }
  /** Does this request carry a saved password or code to a place it is not for? Looked at before it is sent, whoever sends it and however late. */
  async leaks({ method, url, body, unread, headers = {}, document, script }) {
    if (!this.kept.length) return false;
    const block = (why) => {
      const what = `${method} ${this.plain(place(url), 160)}`,
        w = this.win;
      if (w && !w.over) {
        if (!w.held.includes(what)) w.held.push(what);
        w.why = why;
      } else this.notes.push(`the page tried to send ${what} (blocked: ${why})`);
      this.signin = null; // the approval ends here
      this.receipts.add({
        account: this.account || undefined,
        do: 'request',
        target: 'saved login',
        url: place(url),
        approval: `refused: ${why}`,
        held: [what],
        done: false,
      });
      return true;
    };
    if (document && /\bhands-stopped\b/.test(`${url} ${body}`)) return block('the page changed its form as it was being sent'); // field.mjs
    const to = originOf(url.replace(/^ws/i, 'http'));
    // Which site is asking, as far as it can be seen: the page, and what the request says about where it comes from.
    const from = ['origin', 'referer']
        .map((n) => Object.entries(headers).find(([k, v]) => k.toLowerCase() === n && v !== 'null')?.[1])
        .find(Boolean),
      own = originOf(this.page.url()) === to && (!from || originOf(from) === to);
    let open = url;
    try {
      open = decodeURIComponent(url.replace(/\+/g, ' '));
    } catch {}
    // The username last: whoever may have the password may have the name too.
    for (const k of [...this.kept].sort((a, b) => (a.what === 'username') - (b.what === 'username'))) {
      const away = to !== k.origin;
      if (Date.now() > k.until || (!away && !(document && method === 'GET'))) continue;
      if (away && own && this.kept.some((x) => x.origin === to && x.same === k.same)) continue; // the same password, saved for that site too, and it is that site which sends it
      const seen =
        k.redact.has(url) ||
        k.redact.has(open) ||
        (away &&
          ((unread && (document || method === 'WS')) ||
            k.redact.has(body) ||
            Object.values(headers || {}).some((v) => k.redact.has(String(v)))));
      if (!seen) continue;
      // Some sites sign in through an address below their own. The person sees which one, and the answer is for that very address, for the
      // time of one sign-in.
      if (away && script && (/^https:/.test(url) || /^http:/.test(k.origin)) && ownAddress(url, k.origin)) {
        if (k.what === 'username' && (await this.allowed(to, k.origin))) continue;
        if (!this.answered(k, to))
          k.asked[to] = {
            open: true,
            g: this.signin,
            ok: this.approve(`send your saved ${k.what} for ${k.origin} to a different address: ${to}`),
          };
        const a = k.asked[to],
          { ok } = await a.ok;
        a.open = false;
        // The sign-in may have ended while the question was open. Then the answer came too late.
        if (ok && a.g === this.signin && !this.lapsed(a.g)) continue;
      }
      return block(
        away
          ? `it carries your saved ${k.what}, which is only for ${k.origin}`
          : `it would put your saved ${k.what} in the address of a page`,
      );
    }
    return false;
  }
  /** Called by the write guard for every request that is not a plain read. Decides by what the user agreed to, not by the button's label. */
  async onSend({ method, url, body, all, unread, headers, document, main, acting, redirected, worker, beacon, frame }) {
    const w = this.win,
      what = `${method} ${this.plain(place(url), 160)}`;
    if (method === 'WS' && (await this.leaks({ method, url, body: all ?? body, unread }))) return false;
    if (!w || Date.now() - w.at > LATE + (this.askedMs - w.askedMs)) return true; // the page's own traffic, not caused by Hands
    if (worker && !sameSite(worker, this.page.url()) && !sameSite(worker, w.from)) return true;
    if (worker && method === 'GET') {
      acting = actingUrl(url, true);
      if (!acting) return true;
    }
    if (frame && sameSite(frame.url, this.page.url())) frame = null;
    const near = (u) => sameSite(u, this.page.url()) || (!!frame && sameSite(u, frame.url));
    if (frame) {
      // a frame from another site: judged like the page itself if Hands acted in it or a person could fill something in there
      if (w.newPage || (!near(url) && !signedRequest(headers))) return true;
      if (w.inside !== originOf(frame.url) && !frame.fields && !w.approved) {
        if (!w.others.has(originOf(frame.url))) {
          w.others.add(originOf(frame.url));
          this.receipts.add({
            account: this.account || undefined,
            do: 'request',
            target: `after ${w.what}`,
            url: place(url),
            approval: 'not asked: sent by a frame with nothing to fill in',
            sent: [what],
            passed: true,
            done: true,
          });
        }
        return true;
      }
    }
    const m = this.manifestFor(this.page.url()) || this.manifestFor(url),
      never = m?.isNever('', method, url);
    const late = (x) => {
      if (w.over) {
        this.notes.push(`after ${w.what} the page ${x.sent ? 'sent' : 'tried to send'} ${what}${x.sent ? '' : ' (blocked)'}`);
        this.receipts.add({
          account: this.account || undefined,
          do: 'late request',
          target: w.what,
          url: place(this.page.url()),
          approval: w.by || 'not approved',
          done: !!x.sent,
          changed: false,
          ...x,
        });
      }
    };
    const no = (why) => {
        if (!(worker || frame) || !w.held.includes(what)) w.held.push(what);
        w.why = why;
        this.signin = null; // a refusal ends the approval to sign in
        late({ held: [what] });
        return false;
      },
      yes = () => {
        if (!(worker || frame) || !w.sent.includes(what)) w.sent.push(what);
        late({ sent: [what] });
        return true;
      };
    if (never) return no(`the manifest never allows "${never}"`);
    if (w.refused && (method !== 'GET' || acting)) return no(w.refused); // secure()
    if (m?.isRead(method, url) || graphqlRead(url, body)) return true;
    if (beacon && !w.approved && !w.newPage && near(url) && counter(url)) {
      w.dropped.add(what);
      return false;
    }
    if (!m && this.links !== 'ask' && lookupPost(method, url, body)) {
      this.notes.push(`let through without asking: ${what} (its address reads like a search)`);
      this.receipts.add({
        account: this.account || undefined,
        do: 'request',
        target: `after ${w.what}`,
        url: place(url),
        approval: 'not asked: the address reads like a search',
        sent: [what],
        passed: true,
        done: true,
      });
      return true;
    }
    let quiet = false;
    if (method === 'GET' && !acting) {
      if (!main || w.newPage || redirected || w.approved || place(url) === w.to) return true;
      acting = await this.unsure(url);
      if (!acting) return true;
      quiet = true;
    }
    if (method === 'WS' && (socketRead(body) || devSocket(url))) return true;
    if (method === 'GET' && !main && (w.newPage || !near(url))) return true;
    if (w.sends)
      return w.sends.some((r) => covers(r, m.site, method, url))
        ? yes()
        : (method === 'WS' || frame || sameSite(url, m.site) || signedRequest(headers)) && (document || !w.newPage)
          ? no('that request is not declared for this action')
          : true;
    if (w.login && document && method !== 'GET' && originOf(url) !== w.login)
      return no(`the sign-in the user allowed is only for ${w.login}`);
    // An approval to sign in is for the login's own address, and one the user has just allowed by name.
    if (w.approved && (!w.login || originOf(url) === w.login || (await this.allowed(originOf(url))))) return yes();
    if (w.newPage && !document) return true; // a page that has just opened loads its own data
    if (method !== 'WS' && !near(url) && !document && !signedRequest(headers)) return true; // other sites: usage counters and the like
    if (m?.other === 'read' && !quiet) return no(`it is not declared for ${m.site}`);
    w.ask ??= this.approve(
      `let ${worker ? "the site's background worker" : frame ? `a frame from ${this.plain(originOf(frame.url))}` : 'the page'} ${quiet ? 'open' : 'send'} ${what} (after ${w.what}${acting ? `; it may change something: ${this.plain(acting)}` : ''})`,
    );
    const r = await w.ask;
    if (!r.ok) return no(`it needs the user's approval (${r.by})`);
    w.by = r.by;
    w.wrote = true;
    return yes();
  }
  open(what, granted) {
    this.win = {
      at: Date.now(),
      askedMs: this.askedMs,
      what,
      approved: !!granted,
      by: granted?.by,
      sends: granted?.sends || null,
      login: granted?.login || '',
      sent: [],
      held: [],
      dropped: new Set(),
      others: new Set(),
      inside: '',
      newPage: false,
      from: this.page.url(),
      to: '',
    };
    return this.win;
  }
  // ---------- saved logins ----------
  /** May this login go into this field, and will the form send it to its own site only? Throws the reason if not. Everything is read in
   *  our own script world (field.mjs). */
  judge(i, { name, origin, field = '' }, t) {
    if (!i?.here) return 'stopped: this field cannot be checked, so nothing was typed. Ask the user to sign in.';
    const other = i.origins.find((o) => o !== origin);
    if (other !== undefined)
      return `stopped: the saved login "${name}" is only for ${origin}, and this field is in a frame from ${other === 'null' ? 'a closed-off page' : other}.`;
    if (field && (!i.input || !takes(i)[field]))
      return `stopped: "${this.plain(t.own)}" is not a ${field} field, so the saved ${field} was not typed there.`;
    if (field && !i.usable) return `stopped: "${this.plain(t.own)}" cannot be typed into.`;
    if (!i.form) return '';
    for (const u of [i.form.action, ...i.form.buttons.map((b) => b[0])]) {
      if (!u || /^javascript:/i.test(u) || originOf(u) === origin) continue;
      return /^https:/i.test(u)
        ? `stopped: this form sends the login to ${originOf(u)}, and it is only for ${origin}. Ask the user to sign in.`
        : 'stopped: this form sends the login over an unprotected connection.';
    }
    if ([i.form.target, ...i.form.buttons.map((b) => b[1])].some((x) => !/^(_self|_top|_parent|)$/i.test(x)))
      return 'stopped: this form sends the login from another window. Ask the user to sign in.';
    return '';
  }
  /** The last check before a saved login is sent, for every way to send it: the same login, approval, field, form and button. */
  async ready(sg, button = null) {
    const no = (why) => {
        this.signin = null;
        throw new Stop(why);
      },
      i = await sg.el.look().catch(() => null),
      why = i?.here
        ? this.judge(i, { name: sg.name, origin: sg.origin })
        : 'stopped: the page changed its form after the login was typed, so it was not sent. Look at the page again.';
    if (why) no(why);
    // What is left between this and the click is one more look at the form, which takes a moment, and what is read here without waiting.
    await this.secure(sg.page);
    const asked = [sg.name, sg.origin, { counted: true }];
    try {
      await this.credentials.prove(...asked); // a login of the store is proven with its key, which takes a moment too
    } catch (x) {
      no(x instanceof Stop ? x.message : `stopped: ${oneLine(x)}, so the login was not sent. Ask the user.`);
    }
    if (!/^(form|loose|yes)$/.test(await (button ? sg.el.button(button) : sg.el.enter()).catch(() => '')))
      no('stopped: the page changed its form after the login was typed, so it was not sent. Look at the page again.');
    const r = recording();
    if (r) no(`stopped: ${r}, and that would hold the saved login. It was not sent.`);
    if (this.signin !== sg || Date.now() > sg.until)
      no('stopped: the approval to sign in has ended, so the login was not sent. Ask the user again.');
    let e;
    try {
      e = this.credentials.again(...asked);
    } catch (x) {
      no(x instanceof Stop ? x.message : `stopped: ${oneLine(x)}, so the login was not sent. Ask the user.`);
    }
    if (e.key !== sg.key) no('stopped: the saved login was changed meanwhile, so it was not sent. Ask the user.');
  }
  /** Where has the sign-in come to, after its form or button was used? The approval goes along to one other page only, and only if
   *  Chrome says that this page is what sending the login's form led to, and it is clear until then that the next step has not come yet. A form
   *  can be sent without a new page, and then the page goes elsewhere: that is another way in, so there the user is asked again. In every other case it is for the page it was given on. */
  async arrived(g) {
    const n = g.next;
    if (!g.sent) return;
    const r = await n.look();
    if (!g.sent || g.next !== n) return;
    const docs = g.page.__docs;
    if (r === 'new' || Date.now() - g.led > 15000) this.stays(g);
    else if (docs === g.docs + 1) this.stays(g, n.led(g.page.__loader) && !g.cancelled ? docs : g.docs);
  }
  /** From now on the approval is for this one document. */
  stays(g, docs = g.docs) {
    const here = () => g.page.__docs === docs;
    Object.assign(g, { sent: false, docs, at: here() ? spot(g.page) : '', near: true });
    g.next.stop();
    // The page may still be setting its address, as part of the same step. That is counted from the end of the click, which itself takes
    // longer on a busy computer.
    (async () => {
      for (const end = Date.now() + 10000; g.busy && Date.now() < end;) await sleep(25);
      await sleep(150);
      if (g.near && here()) Object.assign(g, { at: spot(g.page), near: false });
    })();
  }
  /** The login's own form or button is about to be used. */
  next(g) {
    const n = new Next(
      g.page,
      g.origin,
      () => g.sent && g.next === n && this.stays(g),
      () => (g.cancelled = true),
    );
    return n.start([...g.fields]);
  }
  leads(g, next) {
    if (g.page.__typed) g.page.__typed.sent = true;
    Object.assign(g, {
      sent: true,
      went: true,
      moved: false,
      near: false,
      busy: true,
      next,
      led: Date.now(),
      docs: g.page.__docs,
      at: spot(g.page),
    });
    if (next.unclear) return this.stays(g);
    (async () => {
      while (this.ctx && this.signin === g && g.next === next && g.sent && !g.page.isClosed() && !this.lapsed(g)) {
        await this.arrived(g);
        await sleep(100);
      }
      next.stop();
    })().catch(() => {});
  }
  /** Is there an answer about this address that still counts, or is the question open? An answer is for the sign-in it was given in. */
  answered(k, to) {
    const a = k.asked[to];
    return !!a && a.g === this.signin && !this.lapsed(a.g) && (a.open || !!a.g);
  }
  lapsed(g) {
    return !!g && Date.now() > g.until;
  }
  /** Has the user allowed a saved login to go to this address, for the sign-in that is going on? */
  async allowed(to, origin) {
    for (const k of this.kept)
      if ((!origin || k.origin === origin) && this.answered(k, to) && (await k.asked[to].ok).ok && this.answered(k, to)) return true;
    return false;
  }
  /** Did the page change its form while it was being sent? Then it was stopped inside the page (field.mjs). Returns the reason, or ''. */
  async turned(sg) {
    const f = await sg.el.refused().catch(() => ''), // the page has been left: it was sent as it stood
      to = f && [f.action, ...f.buttons.map((b) => b[0])].find((u) => u && originOf(u) !== sg.origin);
    return f
      ? `stopped: the page changed its form as it was being sent${to ? `, so that the login would go to ${originOf(to)}` : ''}. It was blocked.`
      : '';
  }
  /** Types one value of a saved login. The model gives a name and gets back whether it worked. The checks run again after the question, on the very field that is typed into: a page that moved on in between has no such field any more. */
  async fillSecret(st, { t, loc, saved, before }, alive) {
    const name = String(st.credential),
      field = st.field,
      what = `${field === 'code' ? 'one-time code' : field} of saved login "${this.plain(name, 40)}"`,
      page = this.page,
      here = originOf(page.url());
    const rec = (x) =>
        this.receipts.add({
          account: this.account || undefined,
          do: 'saved login',
          target: what,
          url: place(page.url()),
          risky: true,
          changed: false,
          ...x,
        }),
      no = (why, by = 'refused') => {
        this.signin = null; // nothing that went wrong leaves an approval behind
        rec({ approval: by, done: false });
        throw new Stop(why);
      };
    if (!['username', 'password', 'code'].includes(field)) no('stopped: field must be username, password or code.');
    if (!this.credentials) no('stopped: no saved logins here. Ask the user to sign in.');
    if (st.value !== undefined) no('stopped: give a saved login by name, never with a value.');
    if (t.closed) no('stopped: saved logins are not typed into closed components. Ask the user to sign in.');
    let el = null,
      g = null;
    // Is this the next field of a sign-in the user has agreed to? Not on another page, unless the sign-in itself led there.
    const goes = (s) =>
        !!s &&
        s.name === name &&
        s.origin === here &&
        Date.now() <= s.until &&
        !s.fields.has(field) &&
        s.page === page &&
        (s.at === spot(page) || (s.docs === page.__docs && (s.sent || s.near))),
      h = await loc.elementHandle({ timeout: 5000 }),
      reason = (x, did) =>
        x instanceof Stop ? x.message : `stopped: the saved login "${name}" could not be ${did}: ${oneLine(x)}. Ask the user.`,
      quiet = () => {
        const r = recording();
        if (r) no(`stopped: ${r}, and that would hold the saved login. Switch it off, then try again.`);
      },
      counted = () => ({ counted: g ? g.counted : goes(this.signin) && this.signin.counted }),
      login = async () => {
        quiet();
        let e;
        try {
          e = await this.credentials.prove(name, here, counted());
          this.credentials.holds(e, field); // before the user is asked for something that cannot be done
        } catch (x) {
          no(reason(x, 'used'));
        }
        quiet();
        if (e.local && !this.vouched)
          no(
            'stopped: a login from the login store is typed only when the user can be asked for certain. If this AI tool shows the questions of Hands to the user and never answers them itself, the user can say so by starting Hands with --trust-client yes.',
          );
        return e;
      },
      // The login as it is at this moment, with no wait: right after `login`, or after its use was counted.
      last = () => {
        quiet();
        try {
          return this.credentials.again(name, here, counted());
        } catch (x) {
          no(reason(x, 'used'));
        }
      },
      // The login is read again at the very end: checking the field takes time, and it may have been changed in between.
      check = async (pin) => {
        const e = await login();
        let f = await h.ownerFrame();
        if (!f) no('stopped: this field cannot be checked, so nothing was typed. Ask the user to sign in.');
        for (; f; f = f.parentFrame()) {
          if (originOf(f.url()) !== e.origin)
            no(
              `stopped: the saved login "${name}" is only for ${e.origin}, and this field is in a frame from ${originOf(f.url()) || 'an unnamed page'}.`,
            );
        }
        await el?.drop();
        el = await Field.of((m, p) => page.__hatch.send(m, p), h);
        const i = await el?.look(pin),
          why = this.judge(i, { name, origin: e.origin, field }, t);
        if (why) no(why);
        if (!pin && !i.same) no('stopped: the page changed its form meanwhile, so nothing was typed. Look at the page again.');
        return last();
      };
    if (this.signin) await this.arrived(this.signin);
    const e = await check(true);
    // The approval is for the very login that was asked about. One that has taken its name since, or has other rules, is a new question.
    const same = (n) => n.key === e.key || no('stopped: the saved login was changed meanwhile, so nothing was typed. Ask the user.');
    let by = 'approved by the user, with this sign-in';
    if (goes(this.signin) && this.signin.key === e.key) g = this.signin;
    else {
      this.signin = null;
      g = { name, key: e.key, origin: e.origin, until: Infinity, fields: new Set(), counted: false };
      await login();
      by = 'allowed in advance by the user';
      if (e.ask_each_time) {
        const a = await this.approve(`sign in to ${e.origin} with your saved login "${name}"`);
        if (!a.ok) no(`not done: signing in with "${name}" needs the user's approval (${a.by}).`, a.by);
        by = a.by;
      }
      alive();
      same(await check());
      g.until = Date.now() + 300000;
    }
    let v;
    await login();
    try {
      v = await this.credentials.value(e, field);
    } catch (x) {
      no(reason(x, 'read'));
    }
    for (const x of [v.secret, v.typed]) this.secret(x, { known: true, word: field === 'username' });
    if (field !== 'username')
      await h
        .evaluate((e, key) => {
          const K = Symbol.for(key);
          (globalThis[K] ?? Object.defineProperty(globalThis, K, { value: new Set() })[K]).add(e);
        }, FIELDS)
        .catch(() => {});
    {
      const k = {
        origin: e.origin,
        what: field === 'code' ? 'one-time code' : field,
        redact: new Redactor(),
        same: hash(v.typed),
        asked: {},
        fields: g.fields,
        until: field === 'password' ? Infinity : Date.now() + 300000,
      };
      for (const x of [v.secret, v.typed]) k.redact.add(x, { known: true, word: field === 'username' });
      this.kept = this.kept.filter((x) => x.origin !== k.origin || x.same !== k.same || x.what !== k.what); // typed again: one entry, one question
      this.kept.push(k);
    }
    try {
      await this.contain(page, KEPT);
    } catch (x) {
      no(`stopped: ${unwatched(x)}, so nothing was typed. Ask the user to sign in.`);
    }
    alive();
    same(await check());
    const w = this.open(`typing the ${what}`, { by });
    w.login = e.origin;
    this.lastAct = { label: w.what, w };
    this.ended = null;
    // Kept until the document goes, to know whether the login is still there and to take it out again.
    if (page.__typed?.docs !== page.__docs) page.__typed = { docs: page.__docs, els: [] };
    page.__typed.els.push(el);
    page.__typed.sent = false;
    this.signin = Object.assign(g, { el, fresh: true, page, at: spot(page), sent: false, went: false, near: false, next: null });
    let ok = false;
    try {
      same(await login());
      if (!g.counted) await this.credentials.used(name, e.key); // a sign-in counts from its first field on, not before
      g.counted = true;
      alive();
      if (Date.now() > g.until) no('stopped: the approval has run out. Ask the user again.');
      same(last()); // nothing happens between this and the writing, which compares the form in the same breath
      ok = await el.write(v.typed);
    } catch (x) {
      if (!g.counted || x instanceof Stop) no(reason(x, 'used'));
    } finally {
      v = null; // no error from here is passed on: it could repeat the value
    }
    if (!ok) {
      this.signin = null;
      rec({ approval: by, done: false });
      throw new Error(`the ${what} could not be typed: the page changed its form or the field`);
    }
    g.fields.add(field);
    this.since = Date.now();
    let missed = null;
    if (st.submit) {
      const next = await this.next(g);
      try {
        await this.ready(g);
      } catch (x) {
        no(x.message, by);
      }
      this.leads(g, next);
      await h.press('Enter').catch((x) => (missed = x)); // also when the page is left at once, which is fine
      g.fresh = false;
    }
    await this.settle(st.submit ? 8000 : 1500, false);
    w.over = true;
    this.lastUrl = this.page.url();
    const turned = st.submit ? await this.turned(g) : '';
    if (turned) no(turned, by);
    if (w.held.length) {
      this.signin = null;
      rec({ approval: by, done: false, held: w.held, sent: w.sent.length ? w.sent : undefined });
      throw new Stop(`stopped: after ${w.what} the page tried to send ${w.held[0]}. It was blocked: ${w.why}.`);
    }
    this.checkPlace(this.lastUrl, 'the page it opened');
    const changed = this.lastUrl !== before.url || bare((await this.snapshot()).lines) !== before.text;
    if (missed && !w.sent.length && this.lastUrl === before.url) throw new Error(`the ${what} was typed, but Enter could not be pressed`);
    rec({ approval: by, done: true, changed, sent: w.sent.length ? w.sent : undefined });
    return {
      do: 'fill',
      credential: name,
      field,
      submit: st.submit,
      target: saved,
      risky: false,
      changed,
      main: before.main,
      path: place(this.lastUrl),
      label: w.what,
    };
  }
  // ---------- acting ----------
  /** Does the name or content of one of these elements hold a secret? Then finding it by a guessed name would confirm the guess. */
  async hides(l) {
    if (this.redact.empty) return false;
    try {
      const es = await l.all();
      for (let i = 0; i < es.length; i += 25)
        if ((await Promise.all(es.slice(i, i + 25).map((e) => e.ariaSnapshot({ timeout: 1000 })))).some((x) => this.redact.has(x)))
          return true;
      return false;
    } catch {
      return true; // not certain, so only the masked names count
    }
  }
  async locate(st, wait = 5000) {
    if (st.ref) {
      let t = this.nodes.get(st.ref);
      if (!t) {
        await this.snapshot();
        t = this.nodes.get(st.ref);
      }
      if (!t) throw new Error(`unknown ref ${st.ref}`);
      return { loc: t.closed ? null : this.page.locator('aria-ref=' + st.ref), t };
    }
    if (!st.name) throw new Error('needs ref or name');
    const roles = st.role ? (st.role === 'textbox' ? ['textbox', 'searchbox', 'combobox'] : [st.role]) : FIND,
      end = Date.now() + wait;
    const any = (exact) => roles.map((r) => this.page.getByRole(r, { name: st.name, exact })).reduce((a, b) => a.or(b));
    for (;;) {
      if (!st.closed)
        for (const exact of st.nth === undefined ? [true, false] : [true]) {
          const l = any(exact);
          let n = await l.count().catch(() => 0);
          if (n && (await this.hides(l))) n = 0; // found by its real name, which holds a secret: only the masked name below may match
          if (st.nth !== undefined && n > st.nth && n === st.of)
            return { loc: l.nth(st.nth), t: { role: st.role, name: st.name, own: st.name, nth: st.nth } };
          if (st.nth === undefined && n === 1) {
            // rules judge the element's real role and label, not the words the model used for it
            await this.snapshot();
            const c = [...this.nodes.values()].filter(
              (x) =>
                !x.closed &&
                roles.includes(x.role) &&
                (exact ? x.name === sq(st.name) : x.name.toLowerCase().includes(sq(st.name).toLowerCase())),
            );
            return c.length === 1
              ? { loc: this.page.locator('aria-ref=' + c[0].ref), t: c[0] }
              : { loc: l, t: exact && st.role ? { role: st.role, name: st.name, own: st.name, nth: 0 } : { role: '', name: '', own: '' } };
          }
          if (n > 1 && st.nth === undefined) {
            await this.snapshot();
            const c = [...this.nodes.values()].filter(
              (x) => roles.includes(x.role) && x.name.toLowerCase().includes(st.name.toLowerCase()),
            );
            if (c.length === 1) return { loc: this.page.locator('aria-ref=' + c[0].ref), t: c[0] };
            throw new Error(
              `"${st.name}" matches several: ` +
                c
                  .slice(0, 6)
                  .map((x) => `${x.ref} ${x.role} "${this.clip(x.name, 50)}"`)
                  .join(', '),
            );
          }
        }
      if (!st.closed) {
        // inside a frame, which the search above does not enter
        await this.snapshot();
        const all = [...this.nodes.values()].filter((x) => !x.closed && roles.includes(x.role)),
          same = all.filter((x) => x.name === sq(st.name)),
          f =
            st.nth !== undefined
              ? (st.frame || st.name.includes(REDACTED)) && same.length === st.of
                ? [same[st.nth]]
                : []
              : same.length
                ? same
                : all.filter((x) => x.name.toLowerCase().includes(sq(st.name).toLowerCase()));
        if (f.length === 1) return { loc: this.page.locator('aria-ref=' + f[0].ref), t: f[0] };
        if (f.length > 1)
          throw new Error(
            `"${st.name}" matches several: ` +
              f
                .slice(0, 6)
                .map((x) => `${x.ref} ${x.role} "${this.clip(x.name, 50)}"`)
                .join(', '),
          );
      }
      const c = (await this.closed()).filter((x) => x.ref && roles.includes(x.role) && x.name === st.name);
      if (st.nth !== undefined ? c.length === st.of && c[st.nth] : c.length === 1) return { loc: null, t: c[st.nth || 0] };
      if (Date.now() > end) throw new Error(`no ${st.role || 'element'} named "${st.name}"`);
      await sleep(150);
    }
  }
  /** Runs one step. granted: the step belongs to a declared action the user has already approved. A step that is refused, or fails while it
   *  acts, ends an approval to sign in. One that finds no such element has done nothing. */
  async step(st, opts = {}) {
    try {
      const from = spot(this.page);
      // The page took the login's form and did not send it. What it did instead cannot be seen, so the approval was for that step only.
      if (this.signin?.cancelled && !['wait', 'scroll'].includes(st.do)) {
        this.ended = this.signin;
        this.signin = null;
      }
      const sg = this.signin;
      // Whatever is pressed next, the page is now the one the sign-in goes on with.
      if (sg?.sent && !['wait', 'scroll', 'fill'].includes(st.do)) {
        await this.arrived(sg);
        if (sg.sent) this.stays(sg);
      }
      if (sg?.near && st.do !== 'wait')
        Object.assign(sg, sg.page.__docs === sg.docs ? { at: spot(sg.page), near: false } : { near: false });
      const r = await this.once(st, opts);
      // Leaving the page ends it too, unless the login's own form or button led on.
      if (sg && sg === this.signin) {
        await this.arrived(sg);
        const now = spot(this.page);
        // The step after this one has to start on the page that this one ended on.
        if (sg.near && this.page === sg.page && sg.page.__docs === sg.docs) Object.assign(sg, { at: now, near: false });
        if (['goto', 'back'].includes(st.do) || this.page !== sg.page) this.signin = null;
        else if (!sg.sent && st.do !== 'fill' && now !== from && now !== sg.at) this.signin = null;
      }
      return r;
    } catch (e) {
      if (e instanceof Stop || opts.tk?.dead || !(e.lookup || ['wait', 'scroll'].includes(st.do))) this.signin = null;
      throw e;
    }
  }
  async once(st, { replay = false, granted = null, tk = {} } = {}) {
    const alive = () => {
      if (tk.dead) throw new Error('step was abandoned');
    };
    alive();
    if (st.do === 'use') return this.use(st, tk);
    await this.connect();
    const k = st.do,
      page = this.page;
    this.since = Date.now();
    this.lastAct = null;
    if (k === 'goto') this.checkPlace(new URL(st.value).href, 'that address');
    else if (k !== 'back') this.checkPlace(page.url(), 'this page');
    const before = { url: page.url(), text: bare((await this.snapshot()).lines), main: await this.mainHash() },
      m = this.manifestFor(page.url());
    let t = null,
      loc,
      ap = { by: 'not needed' };
    if (!['goto', 'wait', 'back', 'scroll'].includes(k)) await this.stopAtChallenge();
    if (['click', 'pay', 'fill', 'select', 'upload', 'hover', 'drag'].includes(k) || (k === 'press' && (st.ref || st.name)))
      ({ loc, t } = await this.locate(st, replay ? 15000 : 5000).catch((e) => {
        throw Object.assign(e, { lookup: true });
      }));
    const sg = this.signin,
      open = sg && sg.origin === originOf(page.url()) && Date.now() < sg.until && !!sg.el,
      find = (h) => Field.of((m, p) => page.__hatch.send(m, p), h).catch(() => null);
    // Does this step belong to the form a saved login was typed into? Then it is this one element, from here to the click.
    const enters =
      (k === 'press' && /(enter|space| )$/i.test(st.value || '')) || (k === 'fill' && st.submit && st.credential === undefined);
    let bh = null,
      button = null,
      same = '';
    if (open && !granted && ((k === 'click' && loc) || (enters && !t?.closed))) {
      bh = await (loc ? loc.elementHandle({ timeout: 5000 }) : page.evaluateHandle(() => document.activeElement)).catch(() => null);
      button = bh && (await find(bh));
      same = button ? await sg.el.button(button).catch(() => '') : '';
      if (enters && !same && (await bh?.evaluate((e) => e?.localName === 'iframe').catch(() => true)))
        same = await sg.el.enter().catch(() => ''); // the keys go to something inside a frame
      if (!same && k === 'click') bh = null;
      // The form with the login in it is not what it was, so whatever would send it now is not what was approved.
      if (!same && !sg.went && (enters || SIGNIN_SEND.test(t.own))) {
        const i = await sg.el.look().catch(() => null);
        if (!i?.here || !i.same)
          throw new Stop('stopped: the page changed its form after the login was typed, so it was not sent. Look at the page again.');
      }
    }
    // The form still holds the login, and its page has cancelled it once: sending it again is a new question.
    const old = this.ended;
    if (old && !sg && !granted && old.page === page && old.docs === page.__docs && (enters || (k === 'click' && loc))) {
      const h = k === 'click' ? await loc.elementHandle({ timeout: 5000 }).catch(() => null) : null,
        b = h && (await find(h)),
        its = b ? await old.el.button(b).catch(() => '') : '',
        submits =
          its &&
          ([SIGNIN, SIGNIN_SEND, SIGNIN_NEXT].some((x) => x.test(t.own)) ||
            (await h.evaluate((e) => e.type === 'submit' || e.type === 'image').catch(() => true)));
      if (enters ? (await old.el.look().catch(() => null))?.here : submits)
        throw new Stop(
          'stopped: the page did not send the login the first time, and the approval to sign in ended with that. Fill it in again to ask the user.',
        );
    }
    // The Enter key would send what was typed under an approval that has run out.
    if (
      enters &&
      !granted &&
      sg?.el &&
      sg.origin === originOf(page.url()) &&
      Date.now() >= sg.until &&
      (await sg.el.look().catch(() => null))?.here
    )
      throw new Stop('stopped: the approval to sign in has run out, so the login was not sent. Fill it in again to ask the user.');
    const sends = k === 'click' && !!same && (SIGNIN_SEND.test(t.own) || (sg.fresh && same !== 'loose' && SIGNIN_NEXT.test(t.own)));
    if (sends) {
      await this.ready(sg, button);
      if (same === 'loose') {
        // Neither the field nor the button has a form, so nothing shows that they belong together. That is for the user to say.
        const a = await this.approve(`press "${this.plain(t.own, 60)}" on ${sg.origin}, where your saved login "${sg.name}" is filled in`);
        if (!a.ok) throw new Stop(`not done: "${this.plain(t.own, 60)}" needs the user's approval (${a.by}).`);
        alive();
      }
      granted = { by: `approved by the user, with saved login "${sg.name}"`, login: sg.origin };
    }
    // Only what sends the login, or a "Next" button, may lead on to another page. "Cancel" in the same form does not.
    const leading = same && (sends || enters || SIGNIN_SEND.test(t.own) || SIGNIN_NEXT.test(t.own)),
      next = leading && (await this.next(sg)),
      lead = () => leading && this.leads(sg, next),
      led = () => leading && (sg.busy = false);
    if (sg && k !== 'wait') sg.fresh = false;
    if (['click', 'press'].includes(k) && t && PASSKEY.test(t.own))
      throw new Stop('stopped: a passkey, a security key or a fingerprint is for the user to do in the browser.');
    if (k === 'click' && !sends && SIGNIN.test(t.own))
      throw new Stop('stopped: signing in or creating an account is for the user to do in the browser.');
    const mark = async () =>
      t && {
        role: t.role,
        name: t.name,
        nth: t.nth,
        closed: t.closed,
        of: !t.name
          ? 0
          : t.closed
            ? (await this.closed()).filter((x) => x.role === t.role && x.name === t.name).length
            : await page
                .getByRole(t.role, { name: t.name, exact: true })
                .count()
                .catch(() => 0),
      };
    if (k === 'fill' && st.credential !== undefined) {
      if (granted) throw new Stop('stopped: a site manifest cannot use saved logins.');
      return this.fillSecret(st, { t, loc, saved: await mark(), before }, alive);
    }
    if (
      k === 'fill' &&
      (SENT_CODE.test(t.own || '') ||
        (t.closed
          ? t.secret
          : SENT_CODE.test(
              await loc.evaluate((e) =>
                e.type === 'password' || /password|one-time-code/.test(e.autocomplete || '')
                  ? 'otp'
                  : [e.name, e.id, e.placeholder]
                      .map((x) =>
                        String(x || '')
                          .replace(/([a-z])([A-Z])/g, '$1 $2')
                          .replace(/_/g, ' '),
                      )
                      .join(' | '),
              ),
            )))
    )
      throw new Stop(
        'stopped: Hands does not type passwords or codes that it is given. Ask the user to sign in' +
          ((this.credentials?.view() || []).some((c) => c.origin === originOf(page.url()) && !c.paused)
            ? ', or use the saved login by name.'
            : '.'),
      );
    if (
      k === 'fill' &&
      !t.closed &&
      (await loc.evaluate(
        (e) => /\bcc-(number|csc|exp)/.test(e.autocomplete || '') || /^(cardnumber|cc-?num|cvc|cvv|csc)$/i.test(e.name || ''),
      ))
    )
      throw new Stop('stopped: Hands does not type card details. Ask the user to fill in the card.');
    let drop;
    if (k === 'drag') drop = await this.locate({ name: st.to });
    let file = '';
    if (k === 'upload') {
      file = path.resolve(String(st.value || ''));
      if (!fs.existsSync(file) || !fs.statSync(file).isFile()) throw new Error(`no file at ${file}`);
      const own = path.resolve(path.dirname(this.receipts.file));
      if (fs.realpathSync(file).startsWith(own + path.sep) && !fs.realpathSync(file).startsWith(path.resolve(this.downloads) + path.sep))
        throw new Stop('stopped: Hands does not hand out its own files.');
    }
    const saved = await mark();
    if (saved && t.name && !t.closed && !saved.of) {
      saved.frame = true;
      saved.of = [...this.nodes.values()].filter((x) => x.role === t.role && x.name === t.name).length;
    }
    // Where a link leads, asked before it is opened: some sites change data on a plain link.
    const to =
      k === 'goto'
        ? st.value
        : ['click', 'pay'].includes(k) && loc
          ? await loc
              .evaluate((e) => {
                const a = e.closest('a[href]');
                return a ? (a.matches('[data-method],[data-confirm],[data-turbo-method],[data-turbo-confirm]') ? 'marked' : a.href) : '';
              })
              .catch(() => '')
          : '';
    const acting =
      to === 'marked'
        ? 'the link is marked as an action'
        : this.manifestFor(to || page.url())?.isRead('GET', to || page.url())
          ? ''
          : actingUrl(to);
    const unsure = !granted && !acting && to && to !== 'marked' ? await this.unsure(to) : '';
    // A form that only looks something up (method get, with a field to type or choose in) is a read, and says so itself.
    const lookup =
      ['click', 'fill', 'press'].includes(k) && !to && !t?.closed
        ? await (loc || page.locator(':focus'))
            .evaluate(
              (e) => {
                const f = e.form;
                return f &&
                  f.method === 'get' &&
                  [...f.elements].some((x) => /^(text|search|select-one|select-multiple|checkbox|radio|date|number)$/.test(x.type))
                  ? f.action
                  : '';
              },
              undefined,
              { timeout: 500 },
            )
            .catch(() => '')
        : '';
    const at =
      t ||
      (k === 'press'
        ? await this.ev(() => {
            const e = document.activeElement;
            return {
              role: e?.matches('a[href]') ? 'link' : e?.matches('button,[type=submit],[type=button],[role=button]') ? 'button' : '',
              own: (e?.getAttribute('aria-label') || e?.innerText || e?.value || '').slice(0, 200),
            };
          }).catch(() => undefined)
        : undefined);
    const plainRead =
        lookup && !actingUrl(lookup) && k === 'click' && /^(submit|go|ok|apply|search|filter|find|show)\b[^,]{0,20}$/i.test(t.own),
      known = (needsApproval(st, at) && !plainRead) || !!acting || ['upload', 'pay'].includes(k),
      risky = known || !!unsure,
      hint = acting || unsure,
      label =
        k === 'upload'
          ? `give the page the file ${this.plain(file, 200)} (${fs.statSync(file).size} bytes), in "${this.plain(t.own)}"`
          : `${k}${t ? ` ${t.role} "${this.plain(t.own)}"` : ` ${this.plain(st.value)}`}${hint ? ` (may change something: ${this.plain(hint, 160)})` : ''}`;
    const refuse = (by) => {
      this.receipts.add({
        account: this.account || undefined,
        do: k,
        target: t && this.plain(t.own),
        url: place(page.url()),
        risky: true,
        approval: by,
        done: false,
      });
      throw new Stop(`not done: "${label}" ${by.startsWith('refused') ? 'is ' + by : `needs the user's approval (${by})`}.`);
    };
    const nm = to && to !== 'marked' && /^https?:/.test(to) ? this.manifestFor(to) : null,
      never = (m && t && m.isNever(t.own)) || nm?.isNever('', 'GET', to);
    if (never) refuse(`refused: the manifest never allows "${never}"`);
    if (granted) ap = granted;
    else if (risky) {
      if (known && (k === 'goto' ? nm : m)?.other === 'read') refuse(`refused: it is not declared for ${(k === 'goto' ? nm : m).site}`);
      ap = k === 'pay' ? await this.allowPayment(st, t, loc) : await this.approve(label);
      if (!ap.ok) refuse(ap.by);
    }
    alive();
    // Waiting and scrolling cause nothing themselves: what the page sends meanwhile still belongs to the action before.
    const prior = this.win,
      w = this.open(label, granted || (risky ? ap : null)),
      v = String(st.value ?? '');
    if (['wait', 'scroll'].includes(k)) this.win = prior;
    w.wrote = risky;
    w.to = place(to && to !== 'marked' ? to : lookup);
    this.lastAct = { label, w };
    if (loc && page.frames().length > 1)
      w.inside = originOf(
        (await (await loc.elementHandle({ timeout: 2000 }).catch(() => null))?.ownerFrame().catch(() => null))?.url() || '',
      );
    if (!['goto', 'back', 'wait', 'scroll'].includes(k)) await this.renew(page);
    alive();
    if (k === 'goto') {
      const go = () => page.goto(v, { waitUntil: 'domcontentloaded', timeout: 60000 });
      w.newPage = true;
      await go().catch(async (e) => {
        if (!/net::ERR_(EMPTY|CONNECTION|NETWORK)/.test(e.message)) throw e;
        await sleep(2000);
        return go();
      });
      await this.settle(this.replaying ? 12000 : 6000);
    } else if (k === 'back') {
      w.newPage = true;
      await page.goBack({ waitUntil: 'domcontentloaded' });
      await this.settle();
    } else if (k === 'click' || k === 'pay') {
      this.since = Date.now();
      if (t.closed) {
        const p = await page.__hatch.point(t.node);
        await page.mouse.click(p.x, p.y);
      } else if (sends) {
        // Playwright waits until the button stands still, in a window behind others for a second or two. So it waits first, and after the
        // checks the click comes without another wait.
        await bh.click({ trial: true });
        await this.ready(sg, button);
        await uncovered(bh);
        lead();
        await bh.click({ force: true }).finally(led);
      } else if (await this.holds(page)) {
        const h = await loc.elementHandle({ timeout: 5000 });
        await h.click({ trial: true });
        await this.secure(page);
        await uncovered(h);
        alive();
        lead();
        await h.click({ force: true }).finally(led);
      } else {
        lead();
        await loc.click().finally(led);
      }
      await this.settle(8000, false);
    } else if (k === 'fill') {
      if (t.closed) await page.__hatch.type(t.node, v);
      else await loc.fill(v);
      this.since = Date.now();
      if (st.submit) {
        if (same) await this.ready(sg);
        else await this.renew(page);
        alive();
        lead();
        await page.keyboard.press('Enter').finally(led);
      }
      await this.settle(st.submit ? 8000 : 1500, false);
    } else if (k === 'select') {
      if (!loc) throw new Error('this list cannot be set');
      await loc.selectOption(v);
      await this.settle(8000, false);
    } else if (k === 'press') {
      if (t?.closed) await page.__hatch.type(t.node, '');
      if (same) await this.ready(sg);
      lead();
      await (loc ? loc.press(v) : page.keyboard.press(v)).finally(led);
      await this.settle(8000, false);
    } else if (k === 'upload') {
      if (await loc.evaluate((e) => e.type === 'file')) await loc.setInputFiles(file);
      else {
        const [c] = await Promise.all([page.waitForEvent('filechooser', { timeout: 8000 }), loc.click()]);
        await c.setFiles(file);
      }
      await this.settle(8000, false);
    } else if (k === 'hover') {
      await loc.hover();
      await this.settle(2000, false);
    } else if (k === 'drag') {
      await this.drag(loc, drop.loc);
      await this.settle(8000, false);
    } else if (k === 'scroll') {
      await page.evaluate((d) => scrollBy(0, innerHeight * d), v === 'up' ? -0.9 : 0.9);
      await this.settle(2000);
    } else if (k === 'wait') {
      const q = v.toLowerCase(),
        end = Date.now() + 20000;
      for (;;) {
        alive();
        await this.learn();
        const x = await this.ev(() => document.body?.innerText ?? '')
          .then(async (a) =>
            [
              a,
              ...(await Promise.all(
                page
                  .frames()
                  .slice(1)
                  .map((f) => Promise.race([f.evaluate(() => document.body?.innerText ?? ''), sleep(1000).then(() => '')]).catch(() => '')),
              )),
            ]
              .map((t) => this.redact.text(t).toLowerCase())
              .join('\n'),
          )
          .catch(() => null);
        if (x !== null && x.includes(q) !== !!st.gone) break;
        if (Date.now() > end) throw new Error(`"${this.clip(v, 80)}" ${st.gone ? 'was still there' : 'did not appear'} after 20 s`);
        await sleep(100);
      }
      await this.settle(3000);
    } else throw new Error('unknown step');
    w.over = true;
    const turned = same ? await this.turned(sg) : '';
    const now = this.page,
      changed = now.url() !== before.url || bare((await this.snapshot()).lines) !== before.text;
    this.lastUrl = now.url();
    if (!['wait', 'scroll'].includes(k))
      this.receipts.add({
        account: this.account || undefined,
        do: k,
        target: t ? this.plain(t.own) : undefined,
        payment: ap.payment,
        url: place(now.url()),
        typed: k === 'fill' ? `${v.length} characters` : undefined,
        risky: risky || w.wrote || undefined,
        approval: w.by || ap.by,
        sent: w.sent.length ? w.sent : undefined,
        held: w.held.length ? w.held : undefined,
        dropped: w.dropped.size ? [...w.dropped] : undefined,
        changed,
        done: !w.held.length && !turned,
      });
    if (turned) throw new Stop(turned);
    if (w.held.length) throw new Stop(`stopped: after ${label} the page tried to send ${w.held[0]}. It was blocked: ${w.why}.`);
    if (k !== 'goto') this.checkPlace(now.url(), 'the page it opened');
    return {
      do: k,
      value: st.value,
      submit: st.submit,
      gone: st.gone,
      to: st.to,
      card: st.card,
      amount: st.amount,
      currency: st.currency,
      target: saved,
      risky: risky || !!w.wrote,
      changed,
      main: before.main,
      path: place(now.url()),
      label,
    };
  }
  /** With several Chrome windows on one screen, Chrome often does not start a drag at all (measured: 0 of 36). Then the same events are sent to the page directly, once. */
  async drag(from, to) {
    const src = await from.elementHandle({ timeout: 5000 }),
      dst = await to.elementHandle({ timeout: 5000 });
    const native = await src.evaluate((e) => {
      const d = e.closest('[draggable=true]');
      if (!d) return false;
      const K = Symbol.for('hands.drag');
      d[K] = 0;
      d.addEventListener(
        'dragstart',
        () => {
          d[K] = 1;
        },
        { once: true, capture: true },
      );
      return true;
    });
    await from.dragTo(to);
    if (!native || (await src.evaluate((e) => e.closest('[draggable=true]')?.[Symbol.for('hands.drag')] !== 0).catch(() => true))) return; // it started, or the page has moved on
    if ((await src.ownerFrame()) !== (await dst.ownerFrame()))
      throw new Error('the drag did not start. Close the other Hands windows and try again');
    await src.evaluate((e, to) => {
      const from = e.closest('[draggable=true]'),
        dt = new DataTransfer(),
        fire = (el, type) => {
          const r = el.getBoundingClientRect();
          return el.dispatchEvent(
            new DragEvent(type, {
              bubbles: true,
              cancelable: true,
              composed: true,
              dataTransfer: dt,
              clientX: r.x + r.width / 2,
              clientY: r.y + r.height / 2,
            }),
          );
        };
      if (!fire(from, 'dragstart')) return;
      fire(to, 'dragenter');
      if (!fire(to, 'dragover')) fire(to, 'drop');
      fire(from, 'dragend');
    }, dst);
  }
  /** Inside the user's limits a payment needs no question. Anything else is asked, with the reason. It is booked before the click. */
  async allowPayment(st, t, loc) {
    const cents = toCents(String(st.amount ?? '').trim()),
      currency = String(st.currency || '').toUpperCase(),
      card = String(st.card || ''),
      merchant = originOf(this.page.url());
    if (!cents || !/^[A-Z]{3}$/.test(currency) || !card) throw new Error('pay needs card, amount (like 42.00) and currency (like USD)');
    if (!this.payments) throw new Error('no payment limits here: use click, which asks the user');
    const q = { card, merchant, cents, currency, label: t.own, page: await this.pageText() },
      payment = { amount: show(cents, currency), card, merchant },
      framed = !loc || (await (await loc.elementHandle({ timeout: 5000 })).ownerFrame()) !== this.page.mainFrame(),
      why = framed ? 'the button is inside a frame' : this.payments.reserve(q);
    if (!why) return { ok: true, by: 'inside the limits set by the user', payment };
    const a = await this.approve(
      `pay ${payment.amount} with card "${this.plain(card, 40)}" by pressing "${this.plain(t.own)}" (you are asked because ${why})`,
    );
    if (a.ok) {
      const seen = money(t.own).filter((m) => m.currency === currency && m.cents > cents)[0];
      this.payments.book({ ...q, cents: seen?.cents || cents }, a.by);
    }
    return { ...a, payment };
  }
  /** Runs an action the site's manifest declares: one question for the whole action, only the declared requests, then a check on the site. */
  async use(st, tk = {}) {
    await this.connect();
    const here = this.manifestFor(this.page.url()),
      all = this.manifests.filter((m) => Object.hasOwn(m.actions, st.name)),
      m = here && Object.hasOwn(here.actions, st.name) ? here : all.find((x) => x.site === st.value) || (all.length === 1 ? all[0] : null);
    if (!m)
      throw new Error(
        all.length
          ? `"${st.name}" is declared for several sites: open one first`
          : `"${st.name}" is not declared${here ? `. Declared here: ${here.summary()}` : ' for any site'}`,
      );
    const a = m.fill(st.name, st.inputs),
      label = `use ${a.name}`,
      given = Object.entries(a.inputs)
        .map(([k, v]) => `${k}=${this.plain(v, 60)}`)
        .join(', ');
    this.lastAct = null;
    if (this.sites && !this.sites.includes(m.site)) throw new Stop(`stopped: account "${this.account}" may not be used on ${m.site}.`);
    let ap = { ok: true, by: 'not needed (declared as read)' };
    const rec = (x) =>
      this.receipts.add({
        account: this.account || undefined,
        do: 'use',
        target: a.name,
        url: place(this.page.url()),
        risky: a.risk === 'write',
        approval: ap.by,
        ...x,
      });
    if (a.risk === 'write') {
      const t = Date.now();
      this.asking++;
      try {
        ap = await Promise.race([
          this.approver.request({
            account: this.account,
            site: m.site,
            what: this.redact.text(`${this.plain(a.title, 120)}${given ? ` (${given})` : ''}`),
          }),
          this.bye,
        ]);
      } finally {
        this.asking--;
        this.askedMs += Date.now() - t;
      }
      if (!ap.ok) {
        rec({ done: false });
        throw new Stop(`not done: "${a.name}" needs the user's approval (${ap.by}).`);
      }
    }
    const granted = { by: ap.by, sends: a.sends },
      sent = [];
    let did = null,
      changed = false;
    if (a.steps)
      for (const s of a.steps) {
        try {
          const r = await this.step(s, { replay: true, granted, tk });
          changed ||= r.changed;
        } finally {
          if (this.lastAct) {
            sent.push(...this.lastAct.w.sent);
            did = this.lastAct;
          }
        }
      }
    else {
      if (originOf(this.page.url()) !== m.site) await this.step({ do: 'goto', value: m.site + '/' }, { granted, tk });
      await this.stopAtChallenge();
      if (tk.dead) throw new Error('step was abandoned');
      const w = this.open(label, granted);
      w.wrote = a.risk === 'write';
      did = this.lastAct = { label, w };
      await this.renew(this.page);
      const r = await this.ev(
        async (q) => {
          const r = await fetch(q.path, {
            method: q.method,
            credentials: 'same-origin',
            redirect: 'error',
            headers: q.body === undefined ? {} : { 'content-type': 'application/json' },
            body: q.body === undefined ? undefined : JSON.stringify(q.body),
          });
          return { status: r.status, text: (await r.text()).slice(0, 4000) };
        },
        a.request,
        30000,
      );
      sent.push(...w.sent);
      changed = true;
      if (r.status >= 400) {
        rec({ done: false, sent });
        throw new Error(`${a.name}: the site answered ${r.status}`);
      }
      this.notes.push(`${a.name} answered: ${this.clip(r.text, 1500)}`);
    }
    this.lastAct = did && { label: `${label}${given ? ` (${given})` : ''}`, w: { ...did.w, sent, wrote: a.risk === 'write' } };
    let verified;
    if (a.check) {
      if (did) did.w.over = true;
      this.win = null;
      if (a.check.goto) await this.page.goto(m.site + a.check.goto, { waitUntil: 'domcontentloaded', timeout: 30000 });
      await this.settle(6000);
      const want = sq(a.check.find).toLowerCase();
      verified = false;
      for (const end = Date.now() + 8000; !verified && Date.now() < end;) {
        verified = sq(await this.pageText())
          .toLowerCase()
          .includes(want);
        if (!verified) await sleep(200);
      }
    }
    rec({ done: true, sent: sent.length ? sent : undefined, verified, changed });
    this.lastUrl = this.page.url();
    if (verified === false)
      throw new Stop(
        `"${a.name}" was sent, but the site does not show "${this.clip(a.check.find, 80)}". Do not repeat it; check with the user.`,
      );
    this.notes.push(`${a.name}: done${verified ? ', confirmed on the site' : ''}`);
    return {
      do: 'use',
      name: a.name,
      value: m.site,
      inputs: st.inputs,
      target: null,
      risky: a.risk === 'write',
      changed: true,
      path: place(this.page.url()),
      label: this.lastAct?.label || label,
    };
  }
  /** Runs steps for the model and says what changed. */
  async act(a) {
    return this.redact.text(await this.steps(a));
  }
  async steps(a) {
    await this.connect();
    const done = [];
    let err = '';
    for (const st of a.steps) {
      try {
        const r = await this.run(st);
        this.log.push(r);
        done.push(
          `#${this.log.length} ${st.do}${st.do === 'use' ? ' ' + st.name : ''}${r.changed || ['wait', 'scroll'].includes(st.do) ? '' : ' (no visible change)'}`,
        );
      } catch (e) {
        const l = this.lastAct;
        err = `step ${done.length + 1} (${st.do} ${st.ref || st.name || st.value || ''}) ${e instanceof Stop ? '' : 'failed: '}${this.clip(oneLine(e), 300)}${/[.]$/.test(oneLine(e)) ? '' : '.'}${l?.w.sent.length && !/Do not repeat/.test(e.message) ? ` It had already sent ${l.w.sent.join(', ')}: do not repeat it blindly.` : ''} Later steps were not run.\n`;
        break;
      }
    }
    if (err.includes('no answer from the page')) await this.reconnect();
    return (
      `ok: ${done.join(', ') || 'none'}\n${err}` +
      this.render(await this.within(this.snapshot(), 20000, 'read'), { query: err ? undefined : a.query, diff: true })
    );
  }
}
