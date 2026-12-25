// SPDX-License-Identifier: Apache-2.0
// What Hands does with the one field a saved login goes into. These functions run in a script world of Hands' own: they see the same page,
// but the page's scripts cannot change what they find there (its own `origin`, `form.action` and the like can be faked in the page's world).
import crypto from 'node:crypto';
import { chromium } from 'playwright-core';
import bundle from 'playwright-core/lib/utilsBundle';
import { sleep } from './util.mjs';
const { debug } = bundle;
/** What the page says about a field, and which values of a saved login it takes. One place for both: what may be typed where, and whether a
 *  sign-in has come to its next field. */
function about(e) {
  const get = (k) => Element.prototype.getAttribute.call(e, k) || '';
  return {
    type: e.type,
    auto: e.autocomplete || '',
    hint: `${e.name} ${e.id} ${e.placeholder} ${get('aria-label')} ${[...(e.labels || [])].map((l) => l.textContent).join(' ')}`,
    usable: e instanceof HTMLInputElement && !e.disabled && !e.readOnly && e.checkVisibility({ visibilityProperty: true }),
  };
}
export function takes({ type, auto, hint }) {
  const otp = /one-time-code/.test(auto) || /\b(code|otp|2fa|mfa|token)\b/i.test(hint);
  return {
    username: ['text', 'email', 'tel'].includes(type),
    password: type === 'password' && !otp,
    code: otp && ['text', 'tel', 'number', 'password'].includes(type),
  };
}
/** Everything Hands does with the field, in one function, so that looking, typing and sending all use the same check.
 *  A pin remembers the field's form and where that form sends. It is compared in the same breath as the value is written, and again whenever
 *  the form is sent, by whatever means: the button, the Enter key, or a script.
 *  op: 'set' (pin), 'look', 'write' (x: the value), 'button' (x: the element about to be clicked), 'enter', 'refused',
 *  'full' (is something in it?), 'empty' and 'told' (take it out, then tell the page). */
function bound(op, x) {
  const get = (C, k, o) => Object.getOwnPropertyDescriptor(C.prototype, k).get.call(o), // a field named "action" hides form.action
    attr = (e, k) => Element.prototype.getAttribute.call(e, k) || '',
    input = this instanceof HTMLInputElement,
    form = input ? get(HTMLInputElement, 'form', this) : null,
    all = (r, q) => [...(r instanceof Document ? Document : DocumentFragment).prototype.querySelectorAll.call(r, q)],
    /** The buttons that send a form. */
    senders = (f) => (f ? all(f.getRootNode(), 'button,input').filter((b) => b.form === f && /^(submit|image)$/.test(b.type)) : []),
    /** Where a form sends. */
    way = (f) => {
      const base = all(document, 'base[target]')[0];
      return (
        f && {
          action: get(HTMLFormElement, 'action', f),
          method: get(HTMLFormElement, 'method', f),
          target: attr(f, 'target') || (base ? attr(base, 'target') : ''),
          buttons: senders(f)
            .map((b) => [b.hasAttribute('formaction') ? b.formAction : '', attr(b, 'formtarget'), attr(b, 'formmethod')])
            .filter((b) => b.some(Boolean)),
        }
      );
    },
    sign = (w) => JSON.stringify(w && { ...w, action: w.action.split('#')[0] }),
    pins = (globalThis.pins ??= new WeakMap()),
    pin = pins.get(this),
    // Per form, for all the fields in it: how it stood when a value was typed, the one button that may send it, and whether it was stopped.
    marks = (globalThis.marks ??= new WeakMap()),
    mark = marks.get(form),
    same = () => !!pin && pin.form === (input ? get(HTMLInputElement, 'form', this) : null) && pin.now === sign(way(pin.form));
  // A button that has taken the place of the one that was there when the login was typed does not send it.
  const known = (p, b) => !p.subs.length || p.subs.includes(b);
  if (op === 'set') pins.set(this, { form, now: sign(way(form)), subs: senders(form) });
  const held = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  if (op === 'full') return this.isConnected && this.ownerDocument === document && held.get.call(this) !== '';
  if (op === 'empty') {
    held.set.call(this, '');
    return held.get.call(this) === '';
  }
  if (op === 'told') {
    for (const n of ['input', 'change']) this.dispatchEvent(new Event(n, { bubbles: true, composed: n === 'input' }));
    return true;
  }
  if (op === 'refused') return marks.get(pin?.form)?.refused || '';
  if (op === 'enter') {
    const first = senders(form)[0]; // the one that the Enter key presses
    if (!same() || (first && !known(pin, first))) return '';
    if (mark) mark.by = null;
    return 'yes';
  }
  if (op === 'button') {
    // The button of this very form. Or, where the field has no form either, a button that has none.
    const a = x.closest('a[href]'),
      f = x.form ?? x.closest('form');
    if (!pin || x.ownerDocument !== document || f !== pin.form) return '';
    if (a && a.protocol !== 'javascript:' && a.href.split('#')[0] !== location.href.split('#')[0]) return '';
    if (!same() || !this.isConnected) return 'changed';
    const b = x.closest('button,input');
    if (b && senders(form).includes(b) && !known(pin, b)) return 'changed';
    if (mark) mark.by = b && /^(submit|image)$/.test(b.type) ? b : null; // any other button sends through the page's own script
    return form ? 'form' : 'loose';
  }
  if (op === 'write') {
    const { type } = this,
      value = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value'),
      say = (C, n, o) => this.dispatchEvent(new C(n, { bubbles: true, composed: true, ...o })),
      still = () => this.isConnected && this.ownerDocument === document && this.type === type && same();
    if (!still()) return false;
    if (form && mark) Object.assign(mark, { now: pin.now, subs: pin.subs, by: null, refused: '' });
    else if (form) {
      const m = { now: pin.now, subs: pin.subs, by: null, refused: '' },
        sound = () => m.now === sign(way(form)),
        stop = () => (m.refused = JSON.stringify(way(form)));
      marks.set(form, m);
      // First of all listeners. A form that has changed, or that another button sends, does not go out.
      addEventListener(
        'submit',
        (e) => {
          if (e.composedPath()[0] !== form) return;
          if (sound() && (!e.submitter || (known(m, e.submitter) && (!m.by || e.submitter === m.by)))) return;
          stop();
          e.preventDefault();
          e.stopImmediatePropagation();
        },
        true,
      );
      // Last of all, when the content is put together, also for form.submit(). There is no stopping it here, so a mark takes the place of the content, and the request with the mark is blocked.
      addEventListener('formdata', (e) => {
        if (e.composedPath()[0] !== form || sound()) return;
        stop();
        for (const k of [...e.formData.keys()]) e.formData.delete(k);
        e.formData.set('hands-stopped', '1');
      });
    }
    // No keyboard, so the value cannot land where the focus has jumped to.
    this.focus();
    say(KeyboardEvent, 'keydown', { key: 'Unidentified', cancelable: true });
    if (!still()) return false;
    value.set.call(this, x);
    say(InputEvent, 'input', { inputType: 'insertText' });
    say(KeyboardEvent, 'keyup', { key: 'Unidentified' });
    say(Event, 'change', { composed: false });
    if (still()) {
      const typed = (globalThis.typed ??= { in: new WeakSet(), loose: false });
      typed.in.add(this);
      if (form) typed.in.add(form);
      else typed.loose = true;
      return true;
    }
    value.set.call(this, '');
    return false;
  }
  return {
    origins: [self.origin, ...location.ancestorOrigins],
    here: this.isConnected && this.ownerDocument === document,
    input,
    ...about(this),
    form: way(form),
    same: same(),
  };
}
const listen = (n) => {
    addEventListener(n, (e) => ((globalThis.found ??= {})[n] = e.composedPath()[0]), { capture: true, once: true });
  },
  take = (n) => {
    const e = globalThis.found?.[n];
    if (e) delete globalThis.found[n];
    return e ?? null;
  };
/** send: the page's Chrome connection. handle: Playwright's handle of the field. */
export class Field {
  constructor(send, id) {
    Object.assign(this, { send, id });
  }
  /** Finds the element in our own world, in whichever frame of the page it is. null: not there, or in a frame of another process. */
  static async of(send, handle) {
    const n = 'x' + crypto.randomBytes(12).toString('hex'),
      frames = (t) => [t.frame.id, ...(t.childFrames || []).flatMap(frames)],
      call = (contextId, f, plain) =>
        send('Runtime.callFunctionOn', {
          executionContextId: contextId,
          functionDeclaration: String(f),
          arguments: [{ value: n }],
          returnByValue: plain,
        }),
      worlds = (
        await Promise.all(
          frames((await send('Page.getFrameTree')).frameTree).map(async (frameId) => {
            try {
              const { executionContextId: c } = await send('Page.createIsolatedWorld', { frameId, worldName: 'hands' });
              await call(c, listen, true);
              return c;
            } catch {
              return 0; // the frame has gone
            }
          }),
        )
      ).filter(Boolean);
    await handle.evaluate((e, n) => void e.dispatchEvent(new CustomEvent(n, { bubbles: true, composed: true })), n);
    const hits = (await Promise.all(worlds.map((c) => call(c, take, false).catch(() => null))))
      .map((r) => r?.result)
      .filter((r) => r?.objectId && r.subtype === 'node');
    return hits.length === 1 ? new Field(send, hits[0].objectId) : null;
  }
  async #run(op, x) {
    const r = await this.send('Runtime.callFunctionOn', {
      objectId: this.id,
      functionDeclaration: `function (op, x) { ${about}; return (${bound}).call(this, op, x); }`,
      arguments: [{ value: op }, x instanceof Field ? { objectId: x.id } : { value: x }],
      returnByValue: true,
    });
    if (r.exceptionDetails) throw new Error('the page changed');
    return r.result.value;
  }
  look(pin = false) {
    return this.#run(pin ? 'set' : 'look');
  }
  write(value) {
    return this.#run('write', value);
  }
  /** The Enter key: may the form still go out as it was pinned? */
  enter() {
    return this.#run('enter');
  }
  /** Is this the button that sends the pinned form? 'form', 'loose' (neither has a form), 'changed' (its form is not as pinned) or ''. From here on only this button may send it. */
  button(b) {
    return this.#run('button', b);
  }
  /** Where the form would have gone when it was stopped, or ''. */
  async refused() {
    const w = await this.#run('refused');
    return w && JSON.parse(w);
  }
  full() {
    return this.#run('full');
  }
  empty() {
    return this.#run('empty');
  }
  told() {
    return this.#run('told');
  }
  drop() {
    return this.send('Runtime.releaseObject', { objectId: this.id }).catch(() => {});
  }
}
/** Runs in our own world of a frame, from just before the login's form or button is used. Says when a text field comes up that was not there,
 *  at once and before anything else the page does, so also of one that is gone again a moment later. Says too when the login's form is
 *  submitted, also if the page then goes on by script.
 *  op 'start' returns: is it unclear already how the page would show its next step? 'look': true (something new), false, or null (this
 *  document was not there at the start). */
function watching(op, { n, have, SAY }) {
  const text = /^(text|email|tel|number|password|url)$/,
    kind = (a) => JSON.stringify([a.type, takes(a)]),
    name = (a) => (a.hint.trim() ? JSON.stringify([a.type, a.auto, a.hint]) : ''),
    /** The document and every open shadow root in it. */
    roots = (r = document, l = []) => {
      l.push(r);
      for (const e of r.querySelectorAll('*')) if (e.shadowRoot) roots(e.shadowRoot, l);
      return l;
    },
    now = () => {
      const all = roots();
      return {
        all,
        fields: all
          .flatMap((r) => [...r.querySelectorAll('input')])
          .map((e) => ({ e, a: about(e) }))
          .filter(({ a }) => a.usable && text.test(a.type)),
        // A frame of this site can hold the next field too.
        frames: all
          .flatMap((r) => [...r.querySelectorAll('iframe')])
          .filter((e) => {
            const u = e.src ? new URL(e.src, location.href) : location;
            return (
              (u.origin === location.origin || u.origin === 'null') && e.checkVisibility({ visibilityProperty: true }) && e.offsetWidth > 1
            );
          }),
      };
    },
    count = (l) => l.reduce((m, { a }) => (name(a) && m.set(name(a), (m.get(name(a)) || 0) + 1), m), new Map());
  let W = globalThis.watcher;
  if (op === 'stop') {
    W?.end();
    return delete globalThis.watcher;
  }
  if (op === 'look') return W ? W.look() : now().fields.length ? null : false;
  W?.end();
  const typed = globalThis.typed,
    { all, fields, frames } = now(),
    had = new Map(fields.map(({ e, a }) => [e, { kind: kind(a), full: !!e.value }])),
    names = count(fields),
    known = new Set(frames),
    seen = new Set(all);
  W = globalThis.watcher = { new: false };
  W.look = () => {
    if (W.new) return true;
    const x = now(),
      many = count(x.fields);
    for (const r of x.all)
      if (!seen.has(r)) {
        seen.add(r);
        watch(r);
      }
    W.new =
      x.frames.some((f) => !known.has(f)) ||
      x.fields.some(({ e, a }) => {
        const h = had.get(e);
        if (h) return h.kind !== kind(a) || (h.full && !e.value);
        return !(names.get(name(a)) >= many.get(name(a))); // the same field drawn anew is not a new one
      });
    if (W.new) globalThis[SAY](String(n));
    return W.new;
  };
  all.how = { subtree: true, childList: true, attributes: true, characterData: true };
  W.o = new MutationObserver(() => W.look());
  globalThis.turn = n;
  // Was the login's own form really sent, or did the page cancel that? This is known once all of the page's own code has seen it. The page
  // cannot take it back: an event that is set up anew no longer counts as Chrome's own.
  const sent = (e) => {
      if (!e.isTrusted || !globalThis.typed?.in.has(e.target)) return;
      const get = (x, a) => (x ? Element.prototype.getAttribute.call(x, a) : null), // a field can be called getAttribute
        its = (a) => get(e.submitter, 'form' + a) ?? get(e.target, a) ?? '',
        leads = /^(|_self|_top|_parent)$/i.test(its('target')) && !/^dialog$/i.test(its('method'));
      const base = Object.getOwnPropertyDescriptor(Node.prototype, 'baseURI').get,
        to = () => {
          try {
            return its('action') ? new URL(its('action'), base.call(document)).href : location.href;
          } catch {
            return '';
          }
        };
      let said = false;
      const say = () => {
        if (said) return;
        said = true;
        if (e.defaultPrevented || !e.isTrusted) globalThis[SAY](globalThis.turn + ' cancelled');
        else if (leads) globalThis[SAY](globalThis.turn + ' sent ' + to());
      };
      setTimeout(say);
      addEventListener('pagehide', say, { capture: true, once: true });
    },
    heard = (globalThis.heard ??= new WeakSet()),
    watch = (r) => {
      W.o.observe(r, all.how);
      // It goes on when the rest is over: the form can be sent again, and cancelled, much later.
      if (!heard.has(r)) r.addEventListener('submit', sent, true);
      heard.add(r);
    };
  W.end = () => W.o.disconnect();
  for (const r of all) watch(r);
  return fields.some(({ e, a }) => {
    if (typed?.in.has(e)) return false;
    const t = takes(a);
    return (
      (t.password && !have.includes('password')) ||
      (t.code && !have.includes('code')) ||
      (!e.value && (e.form ? typed?.in.has(e.form) : typed?.loose))
    );
  });
}
const SAY = 'handsNewField',
  FOREIGN = 'input:not([type=hidden],[type=submit],[type=button],[type=image],[type=checkbox],[type=radio]):visible';
let turns = 0;
/** Has a sign-in come to its next step on the page it is on? */
export class Next {
  #seen = false;
  #others = new Map();
  /** Where was the login's own form sent since? */
  sent = '';
  #asks = 0;
  #form = '';
  #led = null;
  /** page: Playwright's. origin: the login's. seen(): called at once when a new field shows. */
  constructor(page, origin, seen, cancelled = () => {}) {
    Object.assign(this, { page, origin, seen, cancelled, n: ++turns });
    page.__next = page.__turn = this;
  }
  send(m, p) {
    return this.page.__hatch.send(m, p);
  }
  /** From the page's own world of Hands, through Chrome. It comes before the news of any later document. */
  static said(page, { name, payload }) {
    const x = page.__next;
    // This counts also when nothing else is waited for any more.
    if (name === SAY && page.__turn && payload === page.__turn.n + ' cancelled') page.__turn.cancelled();
    if (name !== SAY || !x) return;
    if (payload.startsWith(x.n + ' sent ')) x.sent ||= payload.slice(`${x.n} sent `.length);
    if (payload !== String(x.n)) return;
    x.#seen = true;
    x.seen();
  }
  /** The page asks Chrome for another document, and why. A move inside the document is none. */
  static asks(page, { reason, url }) {
    const x = page.__turn;
    if (!x || (!/^formSubmission/.test(reason) && url.includes('#'))) return;
    x.#asks++;
    x.#form = /^formSubmission/.test(reason) ? url : '';
  }
  /** Chrome sets out for it, and names the document that this leads to, if it leads to any. */
  static goes(page, { url, loaderId }) {
    const x = page.__turn;
    // Only the first one, and only if nothing else was asked for with it: a later one is not what the button led to.
    if (x?.#asks && !x.#led) x.#led = { loaderId, url: x.#asks === 1 && x.#form === url ? url : '' };
  }
  /** Is this document what sending the login's own form led to? */
  led(loaderId) {
    const at = (u) => u.split(/[?#]/)[0];
    return !!this.sent && !!this.#led?.url && this.#led.loaderId === loaderId && at(this.#led.url) === at(this.sent);
  }
  async #each(op, have = []) {
    const { frameTree } = await this.send('Page.getFrameTree'),
      flat = (t) => [t.frame, ...(t.childFrames || []).flatMap(flat)];
    return Promise.all(
      flat(frameTree).map(async (f) => {
        try {
          const { executionContextId } = await this.send('Page.createIsolatedWorld', { frameId: f.id, worldName: 'hands' }),
            r = await this.send('Runtime.callFunctionOn', {
              executionContextId,
              functionDeclaration: `function (op, x) { ${about}; ${takes}; return (${watching})(op, x); }`,
              arguments: [{ value: op }, { value: { n: this.n, have, SAY } }],
              returnByValue: true,
            });
          if (r.exceptionDetails) throw new Error('no answer');
          return { f, r: r.result.value };
        } catch {
          return { f, failed: true };
        }
      }),
    );
  }
  /** Frames of other sites may run where Page.getFrameTree does not show them. Throws if one cannot be counted. */
  async #foreign() {
    const out = new Map();
    await Promise.all(
      this.page.frames().map(async (f) => {
        const at = f.url();
        if (f === this.page.mainFrame() || at.startsWith(this.origin + '/') || !/^https?:/.test(at)) return;
        const n = () => Promise.race([f.locator(FOREIGN).count(), sleep(2000).then(() => Promise.reject(new Error('no answer')))]);
        try {
          out.set(f, await n().catch(() => sleep(100).then(n)));
        } catch (e) {
          if (!f.isDetached()) throw e;
        }
      }),
    );
    return out;
  }
  /** have: the values that were typed. unclear: the page already shows a field that could be the next step, or could not be looked at. */
  async start(have) {
    try {
      await this.send('Runtime.addBinding', { name: SAY, executionContextName: 'hands' });
      const [own, others] = await Promise.all([this.#each('start', have), this.#foreign()]);
      this.#others = others;
      this.main = own[0].f.loaderId;
      this.unclear = own.some((x) => x.failed || x.r !== false);
    } catch {
      this.unclear = true;
    }
    return this;
  }
  /** 'same' (nothing new yet), 'left' (another document), 'new' (a new field, or it cannot be told). */
  async look() {
    let own = [],
      odd = false;
    try {
      const [a, b] = await Promise.all([this.#each('look').then((l) => (own = l)), this.#foreign().catch(() => null)]);
      odd = a.some((x) => x.failed || x.r === null) || !b || [...b].some(([f, n]) => n > (this.#others.get(f) || 0));
    } catch {
      odd = true;
    }
    // What was found while the page went away counts only if this very document said it.
    if (this.#seen || own.some((x) => x.r === true)) return 'new';
    const t = await this.send('Page.getFrameTree').catch(() => null);
    if (t && t.frameTree.frame.loaderId !== this.main) return 'left';
    return odd || !t ? 'new' : 'same';
  }
  stop() {
    if (this.page.__next === this) this.page.__next = null;
    if (!this.page.isClosed()) this.#each('stop').catch(() => {});
  }
}
/** Would a log of Playwright or Node hold what is typed? The settings, read as Playwright 1.66 reads them. */
export function logging(env = process.env) {
  const at = ['PWDEBUG', 'npm_config_pwdebug', 'npm_package_config_pwdebug'].map((k) => env[k]).find((v) => v !== undefined);
  return (
    !['', '0', 'false'].includes(at ?? '') ||
    /\b(net|http|stream|tls|undici|websocket)\b|\*/i.test(env.NODE_DEBUG || '') ||
    String(env.DEBUG || '')
      .split(/[\s,]+/)
      .some((t) => {
        const [p, ...more] = t.split('*');
        return p.startsWith('pw:') || (more.length > 0 && 'pw:'.startsWith(p));
      })
  );
}
const LOGGED = logging(), // as Playwright found it when it was loaded
  LOGS = ['api', 'protocol', 'channel', 'server', 'server:channel', 'server:metadata', 'browser', 'error', 'recorder'];
/** Is anything being recorded that would hold a saved login: a log, a trace or a HAR file, by whoever uses this Playwright? Returns what, or
 *  ''. Playwright has no public way to ask, so this looks at 1.66.1 itself (the version is pinned). If that looks different, it counts as yes. */
export function recording(type = chromium) {
  if (LOGGED || logging()) return 'Playwright is logging (DEBUG, PWDEBUG or NODE_DEBUG)';
  try {
    if (LOGS.some((n) => debug.enabled(`pw:${n}`))) return 'Playwright is logging';
    for (const c of type._playwright._allContexts()) {
      const { tracing } = type._connection.toImpl(c);
      if (typeof tracing._started !== 'boolean' || !(tracing.harRecorders instanceof Map)) throw new Error('shape');
      if (tracing._state || tracing.harRecorders.size || c.tracing._isTracing) return 'Playwright is recording a trace or a HAR file';
    }
    return '';
  } catch {
    return 'it cannot be checked whether Playwright is recording';
  }
}
