// SPDX-License-Identifier: Apache-2.0
// Playwright's connection to Chrome. Everything passes through unchanged, except for one thing: Playwright tells each new tab and worker to
// start as soon as it sees it, and that could be before Hands' guard is in place. Here that message waits for the guard (workers.mjs).
// What may not start is closed before it runs anything.
const GO = 'Runtime.runIfWaitingForDebugger',
  OFF = 'Target.detachFromTarget',
  HELD = ['page', 'worker', 'shared_worker', 'service_worker'];
export async function endpoint(cdp) {
  if (/^wss?:/.test(cdp)) return cdp;
  return (await (await fetch(new URL('/json/version', cdp), { signal: AbortSignal.timeout(10000) })).json()).webSocketDebuggerUrl;
}
export class Relay {
  #ws;
  #new = new Map(); // what has just started and may not go on yet, by session: {id, held, no}
  #id = 2 ** 30; // Playwright counts its own from 1
  #mine = new Map(); // the relay's own commands: Playwright does not see their answers
  #pages = new Map(); // the pages and frames that Playwright is connected to, by session
  #braced = new Map(); // tabs that run already while their guard is not complete, by id: {sid, still}
  /** may({id, type, url}): resolves to true once this one may start, or to {until, held, goes} for a tab that may start with the brace on
   *  (workers.mjs, may and BRACE). Anything else, and no answer within the limit, means it may not at all. */
  constructor(may, { limit = 40000, brace = [], frames = [], unbrace = [] } = {}) {
    Object.assign(this, { may, limit, brace, frames, unbrace });
  }
  async open(cdp) {
    this.#ws = new WebSocket(await endpoint(cdp));
    await new Promise((ok, no) => {
      const t = setTimeout(() => {
        no(new Error('no answer from Chrome'));
        this.#ws.close();
      }, 30000);
      this.#ws.onopen = () => ok(clearTimeout(t));
      this.#ws.onerror = () => no(new Error('Chrome refused the connection'), clearTimeout(t));
    });
    this.#ws.onerror = null;
    this.#ws.onmessage = (m) => this.#in(JSON.parse(m.data));
    this.#ws.onclose = () => {
      this.#new.clear();
      this.onclose?.();
    };
    return this;
  }
  get live() {
    return this.#ws?.readyState === 1;
  }
  #in(m) {
    if (this.#mine.has(m.id)) {
      this.#mine.get(m.id)(m);
      return void this.#mine.delete(m.id);
    }
    const { sessionId, targetInfo: t, waitingForDebugger } = m.params || {};
    if (m.method === 'Target.attachedToTarget' && /^(page|iframe)$/.test(t.type)) this.#pages.set(sessionId, t.targetId);
    if (m.method === 'Target.attachedToTarget' && waitingForDebugger && HELD.includes(t.type)) this.#wait(sessionId, t);
    else if (m.method === 'Target.detachedFromTarget') {
      // It is gone, and so is what waited for it. A late yes finds nothing here to send.
      const x = this.#new.get(sessionId);
      this.#new.delete(sessionId);
      this.#pages.delete(sessionId);
      for (const [id, b] of this.#braced) if (b.sid === sessionId) this.#braced.delete(id);
      x?.left();
      if (x) this.#refuse(x, 'it has closed');
    }
    if (m.method === 'Debugger.paused') this.#new.get(m.sessionId)?.halted?.();
    if (/^Debugger\.(paused|resumed)$/.test(m.method))
      for (const b of this.#braced.values()) if (b.sid === m.sessionId) b.still = m.method.endsWith('paused');
    this.onmessage?.(m);
  }
  async #wait(sid, t) {
    const x = {
      id: t.targetId,
      type: t.type,
      sid,
      by: t.canAccessOpener ? [t.openerFrameId, t.openerId].filter(Boolean) : [],
      held: [],
      no: false,
    };
    x.gone = new Promise((r) => (x.left = r));
    this.#new.set(sid, x);
    let timer;
    const late = new Promise((r) => (timer = setTimeout(r, this.limit, false))),
      ok = await Promise.race([Promise.resolve(this.may({ id: t.targetId, type: t.type, url: t.url })).catch(() => false), late]);
    clearTimeout(timer);
    if (this.#new.get(sid) !== x) return;
    if (ok?.until ? await this.#early(x, ok) : ok === true) {
      if (this.#new.get(sid) !== x) return;
      this.#new.delete(sid);
      for (const m of x.held.splice(0)) this.#out(m);
      return;
    }
    x.no = true;
    this.end(x.id, x);
    this.#refuse(x, 'Hands could not watch it');
  }
  /** A tab that may start before its guard is complete: with the brace on. If that cannot be set it waits for the whole guard. */
  async #early(x, { until, held, goes }) {
    const b = { sid: x.sid, still: false };
    this.#braced.set(x.id, b);
    const on = (await Promise.all(this.brace.map(([m, p]) => this.#ask(m, p, x.sid)))).every(Boolean),
      ready = await (on ? Promise.race([until, Promise.resolve('soon')]) : Promise.race([until, x.gone]));
    const off = () => {
      this.#braced.delete(x.id);
      for (const [m, p] of this.unbrace) this.#ask(m, p, x.sid);
    };
    if (ready === true) off();
    else if (ready === 'soon') {
      goes();
      held.then((ok) => ok && this.#braced.has(x.id) && this.frames.forEach(([m, p]) => this.#ask(m, p, x.sid)));
      until.then((ok) => ok === true && off()); // if not, it stays on until the tab is gone
    } else return false;
    return true;
  }
  /** Whoever sent these gets an answer, so that nobody waits for good. */
  #refuse(x, why) {
    for (const m of x.held.splice(0))
      this.onmessage?.({ id: m.id, sessionId: m.sessionId, error: { code: -32000, message: `not started: ${why}` } });
  }
  /** Closes a tab or a worker. x: it still waits, and must not run anything before it is gone. */
  async end(targetId, x) {
    if (!x && [...this.#new.values()].some((w) => w.id === targetId)) return; // it still waits, and gets a no of its own
    // Chrome does not close a page's own worker like that, so that one is told to end before it has begun.
    if (x?.type === 'worker') return void this.#ask('Runtime.evaluate', { expression: 'close()' }, x.sid);
    const sid = x?.sid,
      by = (x?.by || []).map((f) => [...this.#pages].find(([, id]) => id === f)?.[0]).find(Boolean), // a frame from another site has its own connection
      close = () => this.#ask('Target.closeTarget', { targetId });
    if (x?.type === 'service_worker') {
      // Chrome says yes to closing one that is still being set up, and does not do it. So it is let go as far as its first line and ended there.
      const halted = new Promise((r) => (x.halted = r));
      if (!(await this.#ask('Debugger.enable', {}, sid))) return;
      if (!(await this.#ask('Debugger.setInstrumentationBreakpoint', { instrumentation: 'beforeScriptExecution' }, sid))) return;
      this.#go(x);
      await Promise.race([halted, x.gone]);
      if (await this.#ask('Runtime.terminateExecution', {}, sid)) await this.#ask('Debugger.resume', {}, sid);
      return;
    }
    const b = this.#braced.get(targetId);
    if (!x && b) {
      // It runs already. Chrome puts a tab online again as it closes, so it is emptied first. Where something stands still in it nothing goes on
      // anyway, and emptying it would end the script of the page that opened it too.
      if (!b.still)
        await Promise.race([this.#ask('Page.navigate', { url: 'about:blank' }, b.sid), new Promise((r) => setTimeout(r, 1000))]);
    }
    if (!by) return void close();
    // The page that opened it stands still in window.open() until the tab is let go. It could use the tab for a moment then, so it halts right
    // after that call, and goes on when the tab is gone. If it cannot be halted the tab is not let go.
    await this.#ask('Debugger.enable', {}, by);
    const halts = await this.#ask('Debugger.pause', {}, by);
    close();
    if (halts) {
      this.#go(x);
      await x.gone;
    }
    await this.#ask('Debugger.disable', {}, by); // and so it goes on
  }
  #go(x) {
    if (this.#new.get(x.sid) === x) this.#out({ id: this.#own(), method: GO, sessionId: x.sid });
  }
  #own() {
    this.#mine.set(++this.#id, () => {});
    return this.#id;
  }
  /** One of the relay's own commands. Resolves to whether Chrome did it. */
  #ask(method, params, sessionId) {
    const id = this.#own(),
      js = method === 'Runtime.evaluate' && params.returnByValue;
    return new Promise((r) => {
      const t = setTimeout(r, 5000, false);
      this.#mine.set(id, (m) => r(!m.error && (!js || m.result.result?.value === true), clearTimeout(t)));
      this.#out({ id, method, params, sessionId });
    });
  }
  send(m) {
    const x = this.#new.get(m.method === GO ? m.sessionId : m.method === OFF ? m.params?.sessionId : undefined);
    if (!x) return this.#out(m);
    // Leaving it could let it go too, so that waits in the same way. Only a service worker answers nobody until every page has left it, not even
    // Hands, and leaving that one does not let it go.
    if (m.method === OFF && x.type === 'service_worker') return this.#out(m);
    x.held.push(m);
    if (x.no) queueMicrotask(() => this.#refuse(x, 'Hands could not watch it'));
  }
  #out(m) {
    if (this.live) this.#ws.send(JSON.stringify(m));
  }
  close() {
    this.#ws?.close();
  }
}
