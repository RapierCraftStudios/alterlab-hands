// SPDX-License-Identifier: Apache-2.0
// One browser, one account. Playwright is the plumbing; the rules, approvals and receipts are here.
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { Hatch } from './cdp.mjs';
import { covers } from './manifest.mjs';
import { BINDING, KEY, answer, hook, release } from './sockets.mjs';
import { Payments, cents as toCents, money, show } from './payments.mjs';
import { Redactor } from './redact.mjs';
import {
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
  sameSite,
  signedRequest,
  socketRead,
  unclear,
} from './rules.mjs';
import { Workers } from './workers.mjs';
import { Stop, clip, hash, oneLine, originOf, place, plain, sleep, sq } from './util.mjs';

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
const LATE = 10000; // a write this long after an action is still put down to that action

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
    this.payments = payments;
    this.redact = new Redactor();
    this.typed = new Set();
    this.signin = null;
    if (receipts) this.receipts = Object.assign(Object.create(receipts), { add: (r) => receipts.add(this.redact.any(r)) });
    this.live = new Map();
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
          const a = await this.approve(`answer OK to: "${plain(d.message(), 200)}"`);
          ok = a.ok;
          if (ok && this.win) Object.assign(this.win, { approved: true, by: a.by, wrote: true });
        } // that was the question: what follows is its answer
        this.notes.push(`${d.type()} dialog "${clip(d.message(), 200)}" ${ok ? 'accepted' : 'dismissed'}`);
        await (ok ? d.accept() : d.dismiss()).catch(() => {});
      });
      p.on('download', (d) => this.saveDownload(d).catch((e) => this.notes.push(`download failed: ${oneLine(e)}`)));
      await p.exposeBinding(BINDING, ({ frame }, m) => {
        this.onSend({ method: 'WS', url: m.url, body: m.text })
          .catch(() => false)
          .then((ok) => frame.evaluate(answer, { KEY, id: m.id, ok }))
          .catch(() => {});
      });
      await p.addInitScript(hook, { BINDING, KEY });
      await this.sockets(p);
      p.__hatch = await Hatch.page(this.ctx, p);
      await this.workers.page((await p.__hatch.send('Target.getTargetInfo')).targetInfo.targetId);
      await p.__hatch.guard(
        (r) => this.onSend(r),
        () => {
          if (this.win) this.win.newPage = true;
        },
      );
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
    if (this.page && !this.page.isClosed()) return;
    if (!this.ctx) {
      this.browser = await chromium.connectOverCDP(this.cdp);
      this.ctx = this.browser.contexts()[0];
      this.bye = new Promise((r) => {
        this.leave = () => r({ ok: false, by: 'Hands was closed' });
      });
      try {
        this.workers = await Workers.open(
          this.cdp,
          (r) => this.onSend(r),
          (u, why) => this.notes.push(`a background worker or frame (${plain(place(u))}) could not be watched: ${plain(why)}`),
        );
      } catch (e) {
        await this.browser.close().catch(() => {});
        this.ctx = null;
        throw e;
      }
    }
    const ps = this.ctx.pages().filter((p) => !p.url().startsWith('devtools:'));
    this.page = ps.find((p) => p.url() === this.lastUrl) || ps[0] || (await this.ctx.newPage());
    await this.watch(this.page);
  }
  /** Every frame, each with a limit: a frame that does not answer must not hold up the rest. */
  sockets(p, hold = 0, fn = hook, arg = { BINDING, KEY, hold }) {
    return Promise.all([
      hold ? this.workers.hold(hold) : 0,
      ...p.frames().map((f) => Promise.race([f.evaluate(fn, arg), sleep(2000)]).catch(() => {})),
    ]);
  }
  /** Anything still waiting for an answer is refused first: letting go of the browser would send it. */
  async close() {
    this.leave?.();
    await sleep(this.asking ? 100 : 0);
    if (this.page && !this.page.isClosed()) await this.sockets(this.page, 0, release, KEY);
    await this.workers?.close().catch(() => {});
    await this.browser?.close().catch(() => {});
    this.ctx = this.page = null;
  }
  async reconnect() {
    await Promise.race([this.close(), sleep(3000)]);
    this.ctx = this.page = null;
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
          if (tk) tk.dead = true;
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
      this.page = this.popup;
      this.popup = null;
      await this.watch(this.page);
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
  async pageText() {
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
    return this.page.__hatch.closed().catch(() => []);
  }
  /** What is in password, code and card fields, whoever typed it. Read only to keep it out of everything Hands says or writes. */
  async learn() {
    await Promise.all(
      this.page.frames().map((f) =>
        Promise.race([f.locator(SECRET_FIELD).evaluateAll((es) => es.map((e) => e.value).filter(Boolean)), sleep(800).then(() => [])])
          .catch(() => [])
          .then((vs) => {
            for (const v of vs) {
              this.typed.add(sq(v));
              this.redact.add(v);
            }
          }),
      ),
    );
  }
  mask(n, field = false) {
    if (typeof n === 'string')
      return field && n && [...this.typed].some((v) => v.startsWith(sq(n)) || sq(n) === v) ? '•••' : this.redact.text(n);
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
    if (this.typed.size) tree = this.mask(tree);
    const nodes = (this.nodes = new Map()),
      lines = [],
      seen = new Map();
    let run = [];
    const put = (d, s) => lines.push('  '.repeat(d) + s),
      flush = (d) => {
        const t = sq(run.join(' '));
        run = [];
        if (t) put(d, clip(t, 400));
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
        const own = name || clip(textOf(n), 120),
          key = role + '\0' + name,
          nth = seen.get(key) || 0;
        seen.set(key, nth + 1);
        nodes.set(n.ref, { ref: n.ref, role, name, own, nth });
        if (ACT.has(role) || own) {
          flush(d);
          let s = `${n.ref} ${role === 'generic' ? 'clickable' : role} "${clip(own, 120)}"`;
          const val = ['textbox', 'searchbox', 'combobox', 'spinbutton'].includes(role) ? sq(n.text) : '';
          if (val) s += ` value="${clip(val, 80)}"`;
          for (const f of ['checked', 'selected', 'expanded', 'disabled', 'pressed']) if (n[f] && n[f] !== 'false') s += ' ' + f;
          put(d, s);
          const inner = textOf(n);
          if (!val && inner && inner !== own && !own.includes(inner)) put(d + 1, clip(inner, 200));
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
        put(d, '# ' + (name || textOf(n)));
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
        if (cells.length) put(d, cells.join(' | '));
        return;
      }
      if (role === 'img') {
        if (name) run.push(`[img ${clip(name, 60)}]`);
        return;
      }
      if (BOX.has(role)) {
        flush(d);
        put(d, `[${role}${name ? ' ' + clip(name, 60) : ''}]`);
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
        if (c.text) put(1, clip(c.text, 400));
        else {
          nodes.set(c.ref, c);
          put(1, `${c.ref} ${c.role} "${clip(c.own, 120)}"${c.disabled ? ' disabled' : ''}`);
        }
      }
    }
    if (!lines.length) lines.push(...(await this.pageText()).split('\n'));
    return { lines, url: this.page.url(), title: await this.ev(() => document.title).catch(() => '') };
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
  /** Called by the write guard for every request that is not a plain read. Decides by what the user agreed to, not by the button's label. */
  async onSend({ method, url, body, headers, document, main, acting, redirected, worker, beacon, frame }) {
    const w = this.win,
      what = `${method} ${plain(place(url), 160)}`;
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
        late({ held: [what] });
        return false;
      },
      yes = () => {
        if (!(worker || frame) || !w.sent.includes(what)) w.sent.push(what);
        late({ sent: [what] });
        return true;
      };
    if (never) return no(`the manifest never allows "${never}"`);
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
    if (w.approved) return yes();
    if (w.newPage && !document) return true; // a page that has just opened loads its own data
    if (method !== 'WS' && !near(url) && !document && !signedRequest(headers)) return true; // other sites: usage counters and the like
    if (m?.other === 'read' && !quiet) return no(`it is not declared for ${m.site}`);
    w.ask ??= this.approve(
      `let ${worker ? "the site's background worker" : frame ? `a frame from ${plain(originOf(frame.url))}` : 'the page'} ${quiet ? 'open' : 'send'} ${what} (after ${w.what}${acting ? `; it may change something: ${plain(acting)}` : ''})`,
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
  /** Types one value of a saved login. The model gives a name and gets back whether it worked. The checks run again after the question, on the very field that is typed into: a page that moved on in between has no such field any more. */
  async fillSecret(st, { t, loc, saved, before }, alive) {
    const name = String(st.credential),
      field = st.field,
      what = `${field === 'code' ? 'one-time code' : field} of saved login "${plain(name, 40)}"`,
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
        rec({ approval: by, done: false });
        throw new Stop(why);
      };
    if (!['username', 'password', 'code'].includes(field)) no('stopped: field must be username, password or code.');
    if (!this.credentials) no('stopped: no saved logins here. Ask the user to sign in.');
    if (st.value !== undefined) no('stopped: give a saved login by name, never with a value.');
    if (t.closed) no('stopped: saved logins are not typed into closed components. Ask the user to sign in.');
    const h = await loc.elementHandle({ timeout: 5000 }),
      check = async () => {
        let e;
        try {
          e = this.credentials.usable(name, here);
        } catch (x) {
          no(x.message);
        }
        for (let f = await h.ownerFrame(); ; f = f.parentFrame()) {
          if (!f) break;
          if (originOf(f.url()) !== e.origin)
            no(
              `stopped: the saved login "${name}" is only for ${e.origin}, and this field is in a frame from ${originOf(f.url()) || 'an unnamed page'}.`,
            );
        }
        const i = await h.evaluate((x) => ({
            input: x.tagName === 'INPUT',
            type: x.type,
            auto: x.autocomplete || '',
            hint: `${x.name} ${x.id} ${x.placeholder} ${x.getAttribute('aria-label') || ''} ${[...(x.labels || [])].map((l) => l.textContent).join(' ')}`,
            action: x.form ? x.form.action : '',
          })),
          otp = /one-time-code/.test(i.auto) || /\b(code|otp|2fa|mfa|token)\b/i.test(i.hint);
        if (
          !i.input ||
          (field === 'password'
            ? i.type !== 'password' || otp
            : field === 'code'
              ? !otp || !['text', 'tel', 'number', 'password'].includes(i.type)
              : !['text', 'email', 'tel'].includes(i.type))
        )
          no(`stopped: "${plain(t.own)}" is not a ${field} field, so the saved ${field} was not typed there.`);
        let to = '';
        if (i.action && originOf(i.action) !== e.origin) {
          if (!/^https:/.test(i.action)) no('stopped: this form sends the login over an unprotected connection.');
          to = originOf(i.action);
        }
        return { e, to };
      };
    let { e, to } = await check();
    const g = this.signin;
    let by = 'approved by the user, with this sign-in';
    if (!g || g.name !== name || g.origin !== e.origin || g.to !== to || Date.now() > g.until || g.fields.has(field)) {
      by = 'allowed in advance by the user';
      if (e.ask_each_time || to) {
        const a = await this.approve(`sign in to ${e.origin} with your saved login "${name}"${to ? `; the form sends it to ${to}` : ''}`);
        if (!a.ok) no(`not done: signing in with "${name}" needs the user's approval (${a.by}).`, a.by);
        by = a.by;
      }
      alive();
      ({ e } = await check());
      this.credentials.used(name);
      this.signin = { name, origin: e.origin, to, until: Date.now() + 300000, fields: new Set() };
    }
    let v;
    try {
      v = await this.credentials.value(e, field);
    } catch (x) {
      no(x instanceof Stop ? x.message : `stopped: the saved login "${name}" could not be read: ${oneLine(x)}. Ask the user.`);
    }
    for (const x of [v.secret, v.typed])
      if (field !== 'username') {
        this.redact.add(x);
        this.typed.add(sq(x));
      }
    alive();
    await check();
    const w = this.open(`typing the ${what}`, { by });
    this.lastAct = { label: w.what, w };
    let ok = false;
    try {
      await h.fill(v.typed, { timeout: 5000 });
      ok = true;
    } catch {
    } finally {
      v = null;
    }
    if (!ok) {
      rec({ approval: by, done: false });
      throw new Error(`the ${what} could not be typed: the page changed`);
    } // Playwright's own message would repeat the value
    this.signin.fields.add(field);
    this.signin.field = h;
    this.signin.fresh = true;
    this.since = Date.now();
    if (st.submit) {
      await h.press('Enter').catch(() => {});
      this.signin.fresh = false;
    }
    await this.settle(st.submit ? 8000 : 1500, false);
    w.over = true;
    this.lastUrl = this.page.url();
    this.checkPlace(this.lastUrl, 'the page it opened');
    const changed = this.lastUrl !== before.url || bare((await this.snapshot()).lines) !== before.text;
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
          const l = any(exact),
            n = await l.count().catch(() => 0);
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
                  .map((x) => `${x.ref} ${x.role} "${clip(x.name, 50)}"`)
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
              ? st.frame && same.length === st.of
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
                .map((x) => `${x.ref} ${x.role} "${clip(x.name, 50)}"`)
                .join(', '),
          );
      }
      const c = (await this.closed()).filter((x) => x.ref && roles.includes(x.role) && x.name === st.name);
      if (st.nth !== undefined ? c.length === st.of && c[st.nth] : c.length === 1) return { loc: null, t: c[st.nth || 0] };
      if (Date.now() > end) throw new Error(`no ${st.role || 'element'} named "${st.name}"`);
      await sleep(150);
    }
  }
  /** Runs one step. granted: the step belongs to a declared action the user has already approved. */
  async step(st, { replay = false, granted = null, tk = {} } = {}) {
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
      ({ loc, t } = await this.locate(st, replay ? 15000 : 5000));
    const sg = this.signin,
      open = sg && sg.origin === originOf(page.url()) && Date.now() < sg.until,
      same =
        k === 'click' && open && loc ? await loc.evaluate((e, h) => !!e.form && e.form === h.form, sg.field).catch(() => false) : false,
      sends = k === 'click' && open && !granted && (SIGNIN_SEND.test(t.own) || (sg.fresh && same && SIGNIN_NEXT.test(t.own)));
    if (sends) granted = { by: `approved by the user, with saved login "${sg.name}"` };
    if (sg && k !== 'wait') sg.fresh = false;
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
      (t.closed ? t.secret : await loc.evaluate((e) => e.type === 'password' || /password|one-time-code/.test(e.autocomplete || '')))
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
          ? `give the page the file ${plain(file, 200)} (${fs.statSync(file).size} bytes), in "${plain(t.own)}"`
          : `${k}${t ? ` ${t.role} "${plain(t.own)}"` : ` ${plain(st.value)}`}${hint ? ` (may change something: ${plain(hint, 160)})` : ''}`;
    const refuse = (by) => {
      this.receipts.add({
        account: this.account || undefined,
        do: k,
        target: t && plain(t.own),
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
    if (!['goto', 'back', 'wait', 'scroll'].includes(k)) await this.sockets(page, LATE);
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
      } else await loc.click();
      await this.settle(8000, false);
    } else if (k === 'fill') {
      if (t.closed) await page.__hatch.type(t.node, v);
      else await loc.fill(v);
      this.since = Date.now();
      if (st.submit) await page.keyboard.press('Enter');
      await this.settle(st.submit ? 8000 : 1500, false);
    } else if (k === 'select') {
      if (!loc) throw new Error('this list cannot be set');
      await loc.selectOption(v);
      await this.settle(8000, false);
    } else if (k === 'press') {
      if (t?.closed) await page.__hatch.type(t.node, '');
      await (loc ? loc.press(v) : page.keyboard.press(v));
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
        const x = await this.ev(() => document.body?.innerText.toLowerCase() ?? '')
          .then(async (a) =>
            [
              a,
              ...(await Promise.all(
                page
                  .frames()
                  .slice(1)
                  .map((f) =>
                    Promise.race([f.evaluate(() => document.body?.innerText.toLowerCase() ?? ''), sleep(1000).then(() => '')]).catch(
                      () => '',
                    ),
                  ),
              )),
            ].join('\n'),
          )
          .catch(() => null);
        if (x !== null && x.includes(q) !== !!st.gone) break;
        if (Date.now() > end) throw new Error(`"${clip(v, 80)}" ${st.gone ? 'was still there' : 'did not appear'} after 20 s`);
        await sleep(100);
      }
      await this.settle(3000);
    } else throw new Error('unknown step');
    w.over = true;
    const now = this.page,
      changed = now.url() !== before.url || bare((await this.snapshot()).lines) !== before.text;
    this.lastUrl = now.url();
    if (!['wait', 'scroll'].includes(k))
      this.receipts.add({
        account: this.account || undefined,
        do: k,
        target: t ? plain(t.own) : undefined,
        payment: ap.payment,
        url: place(now.url()),
        typed: k === 'fill' ? `${v.length} characters` : undefined,
        risky: risky || w.wrote || undefined,
        approval: w.by || ap.by,
        sent: w.sent.length ? w.sent : undefined,
        held: w.held.length ? w.held : undefined,
        dropped: w.dropped.size ? [...w.dropped] : undefined,
        changed,
        done: !w.held.length,
      });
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
      `pay ${payment.amount} with card "${plain(card, 40)}" by pressing "${plain(t.own)}" (you are asked because ${why})`,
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
        .map(([k, v]) => `${k}=${plain(v, 60)}`)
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
            what: this.redact.text(`${plain(a.title, 120)}${given ? ` (${given})` : ''}`),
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
      await this.sockets(this.page, LATE);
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
      this.notes.push(`${a.name} answered: ${clip(r.text, 1500)}`);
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
        `"${a.name}" was sent, but the site does not show "${clip(a.check.find, 80)}". Do not repeat it; check with the user.`,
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
        err = `step ${done.length + 1} (${st.do} ${st.ref || st.name || st.value || ''}) ${e instanceof Stop ? '' : 'failed: '}${clip(oneLine(e), 300)}${/[.]$/.test(oneLine(e)) ? '' : '.'}${l?.w.sent.length && !/Do not repeat/.test(e.message) ? ` It had already sent ${l.w.sent.join(', ')}: do not repeat it blindly.` : ''} Later steps were not run.\n`;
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
