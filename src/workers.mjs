// SPDX-License-Identifier: Apache-2.0
// Background workers (service, shared and dedicated) and frames from another site send requests the page's own guard never sees. This attaches to each one as
// it starts, before its first line runs, and holds its requests and socket messages the same way. It needs its own connection:
// Playwright does not expose these sessions.
import { BINDING, HOLD, KEY, answer, hook, release } from './sockets.mjs';
import { sleep } from './util.mjs';
import { endpoint } from './relay.mjs';
import { asked, patterns } from './cdp.mjs';
import { actingAsset } from './rules.mjs';
export const WORKER_ALLOWED = Object.freeze([
  'Target.setAutoAttach',
  'Target.setDiscoverTargets',
  'Target.attachToTarget',
  'Target.getTargets',
  'Target.closeTarget', // a new tab that cannot be watched during a sign-in
  'Page.navigate', // only to an empty page, for a tab that is about to be closed
  'Runtime.runIfWaitingForDebugger',
  'Runtime.addBinding',
  'Runtime.evaluate',
  'Fetch.enable',
  'Fetch.continueRequest',
  'Fetch.failRequest',
  'Network.emulateNetworkConditions', // only the two forms below
  'Debugger.enable',
  'Debugger.setBreakpointOnFunctionCall', // only on window.open and document.open, and in a new tab on what cannot be held (LINES)
  'Debugger.setBreakpointByUrl', // only where the hold on socket messages starts: a new frame begins there
  'Debugger.evaluateOnCallFrame', // only there, to find those functions in the new frame
  'Debugger.getPossibleBreakpoints',
  'Debugger.setBreakpoint', // only in the function that opens the tab, until the next one of them is reached
  'Debugger.removeBreakpoint',
  'Debugger.setInstrumentationBreakpoint', // only before the first line of a worker that has just started, until it is guarded
  'Debugger.resume',
  'Debugger.disable',
  'DOM.enable',
  'DOM.getDocument',
  'DOMDebugger.setDOMBreakpoint', // only for the whole document of a new tab, until it is guarded
  'DOMDebugger.removeDOMBreakpoint',
]);
/** The only two things that may be said with it: off, and on again as it was. A new tab is offline until its guard is in place. */
export const OFFLINE = Object.freeze({ offline: true, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
export const ONLINE = Object.freeze({ ...OFFLINE, offline: false });
export const EMPTY = Object.freeze({ url: 'about:blank' });
export const NODE = Object.freeze({ nodeId: 1, type: 'subtree-modified' });
export const FIRST = Object.freeze({ instrumentation: 'beforeScriptExecution' });
const allowed = (method, params) =>
  WORKER_ALLOWED.includes(method) &&
  (!method.startsWith('Network.') || params === OFFLINE || params === ONLINE) &&
  (method !== 'Page.navigate' || params === EMPTY) &&
  (!method.startsWith('DOMDebugger.') || params === NODE) &&
  (method !== 'Debugger.setInstrumentationBreakpoint' || params === FIRST) &&
  (method !== 'Debugger.setBreakpointByUrl' || params.url === HOLD) &&
  (method !== 'Debugger.evaluateOnCallFrame' || OPENS.includes(params.expression));
const RAW = BINDING + 'Raw',
  SHARED = [{ type: 'service_worker' }, { type: 'shared_worker' }],
  OWN = [{ type: 'worker' }],
  INSIDE = [{ type: 'worker' }, { type: 'iframe' }],
  TABS = [...SHARED, { type: 'page' }];
/** The browser's own pages and workers, and its extensions'. */
const ITS_OWN = /^(chrome|devtools|chrome-extension|edge|extension):/;
/** The kinds of connection that Chrome neither pauses nor counts as part of a tab that is offline, and the worker that is not offline with it. */
const LINES = ['WebTransport', 'RTCPeerConnection', 'SharedWorker'],
  OPENS = ['window.open', 'Document.prototype.open'],
  /** Whoever makes one of them in this tab halts right there. */
  STOPS = `[${LINES.map((x) => `'${x}'`)}].every((x) => typeof globalThis[x] !== 'function' || (debug(globalThis[x]), true))`;
/** What Playwright's connection keeps on a new tab as well while it already runs and its guard is not complete (relay.mjs). If this connection
 *  ends just then, the tab is still offline, and whoever connects in it still halts, until it is closed. */
export const BRACE = [
    ['Network.emulateNetworkConditions', OFFLINE],
    ['Debugger.enable', {}],
    ['Runtime.evaluate', { expression: STOPS, includeCommandLineAPI: true, returnByValue: true }],
  ],
  /** The same for new frames in it, once this connection has that stop itself: it could not tell what stands still there before (#halted). */
  BRACE_FRAMES = [['Debugger.setBreakpointByUrl', { url: HOLD, lineNumber: 0 }]],
  UNBRACE = [
    ['Network.emulateNetworkConditions', ONLINE],
    ['Debugger.disable', {}],
  ];
/** At most this many places to stop at in one function. */
const PLACES = 300;
const call = (fn, arg) => `(${fn})(${JSON.stringify(arg)})`;
/** Chrome also answers when a script failed. Only the script's own true says that the hold on socket messages is there (sockets.mjs, hook). */
const sure = (r) => {
  if (r?.exceptionDetails || r?.result?.value !== true) throw new Error('its socket messages could not be held');
};
export class Workers {
  #id = 0;
  #wait = new Map();
  #kids = new Map();
  #seen = new Set();
  #pages = new Set();
  #frames = new Map();
  #until = 0;
  #tabs = new Map();
  /** The second connection to a page (page()), by session: which target it is. */
  #views = new Map();
  #wide = false;
  #tabsHeld = false;
  /** Tabs, by target, which is also the name of their main frame. old: there before a login was typed. fresh: opened since, each with a
   *  promise: is its guard in place? shut: it could not be guarded, so nothing of it gets out. */
  #old = new Set();
  #fresh = new Map();
  #shut = new Set();
  /** Per new tab: is it offline, and are its socket messages held? */
  #held = new Map();
  /** New tabs that are not guarded yet, or could not be: what an empty one loads carries the name of the tab that opened it. */
  #doubt = new Map();
  /** Per new tab: the tab and frame that opened it, and those that opened them. */
  #from = new Map();
  /** Open pages and frames in which opening a tab is halted: per session its breakpoints, and the steps taken in the halt it is in. */
  #halts = new Map();
  /** New tabs that are not guarded yet, by session. dom: every new part of the document halts too. waits: something does.
   *  realm: the document it began with. scripts: which document each script is of. */
  #stops = new Map();
  /** Pages that stand still because they are opening a tab, by session. */
  #opening = new Set();
  /** New tabs, by id: may they start? */
  #set = new Map();
  /** Further connections to a worker that is looked after through another one, by session. */
  #spare = new Map();
  /** New tabs in which something stands still. */
  #still = new Set();
  /** What is not watched as it should be, by session. While anything stands here, no saved login is typed. */
  #bad = new Map();
  #busy = new Map();
  /** decide: as in Hatch.guard, plus {worker}: the worker's address. trouble(url): a worker that could not be watched.
   *  whose(request, since, by): the target of the page that Chrome lists this request under, if it does so soon, or ''.
   *  placed(target): will the hold on socket messages be the first thing to run in every new frame of this tab?
   *  onlost(ids): this connection ended although Hands has not left. ids: new tabs that were not guarded yet. */
  constructor(decide, trouble, leaks = () => false, whose = async () => '', placed = async () => true, onlost = () => {}) {
    Object.assign(this, { decide, trouble, leaks, whose, placed, onlost, left: false, lost: false });
  }
  static async open(cdp, decide, trouble, leaks, whose, placed, onlost) {
    const w = new Workers(decide, trouble, leaks, whose, placed, onlost),
      url = await endpoint(cdp);
    w.ws = new WebSocket(url);
    await new Promise((ok, no) => {
      const t = setTimeout(() => no(new Error('cannot watch background workers: no answer from Chrome')), 10000);
      w.ws.onopen = () => {
        clearTimeout(t);
        ok();
      };
      w.ws.onerror = () => {
        clearTimeout(t);
        no(new Error('cannot watch background workers: Chrome refused the connection'));
      };
    });
    w.ws.onmessage = (m) => w.#on(JSON.parse(m.data));
    w.ws.onclose = () => {
      w.lost = !w.left; // first, so that nothing that fails now counts as a reason to go on
      for (const f of w.#wait.values()) f({ error: { message: 'closed' } });
      w.#wait.clear();
      if (w.lost) w.onlost([...w.#doubt.keys()]);
    };
    // Both ways, because Chrome versions differ in which workers they attach by themselves.
    await w.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: SHARED });
    await w.send('Target.setDiscoverTargets', { discover: true, filter: SHARED });
    return w;
  }
  send(method, params = {}, sessionId) {
    if (!allowed(method, params)) throw new Error(`CDP command not allowed: ${method}`);
    if (this.ws.readyState !== 1) return Promise.reject(new Error('closed'));
    const id = ++this.#id;
    return new Promise((ok, no) => {
      const t = setTimeout(() => {
        this.#wait.delete(id);
        no(new Error(`${method}: no answer from Chrome`));
      }, 10000);
      this.#wait.set(id, (m) => {
        clearTimeout(t);
        m.error ? no(new Error(m.error.message)) : ok(m.result);
      });
      this.ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }
  #on(m) {
    if (m.id) {
      this.#wait.get(m.id)?.(m);
      this.#wait.delete(m.id);
      return;
    }
    const p = m.params,
      sid = m.sessionId;
    if (m.method === 'Target.attachedToTarget') {
      this.#seen.add(p.targetInfo.targetId);
      if (p.targetInfo.type === 'page') {
        const id = p.targetInfo.targetId;
        if (!sid && !this.#old.has(id) && !this.#fresh.has(id) && this.#wide) {
          const ready = this.#tab(p.sessionId, p.targetInfo, p.waitingForDebugger);
          this.#fresh.set(id, ready);
          const t = p.targetInfo,
            by = [t.openerId, t.openerFrameId].filter(Boolean),
            from = new Set(by.flatMap((x) => [x, ...(this.#from.get(x) || [])]));
          this.#from.set(id, from);
          // With no opener named, it could be any.
          this.#doubt.set(id, {
            ready,
            held: this.#held.get(id),
            apart: t.canAccessOpener === false, // out of reach for the page that opened it
            at: Date.now(),
            of: (f) => f !== id && (from.has(f) || (!from.size && t.canAccessOpener !== false)),
          });
          ready.then((ok) => ok && this.#doubt.delete(id));
        }
      } else if (p.targetInfo.type === 'iframe') this.#frame(p.sessionId, p.targetInfo);
      else if (p.targetInfo.type.endsWith('worker')) {
        const id = p.targetInfo.targetId,
          tab = this.#tabs.get(sid) || this.#views.get(sid) || this.#kids.get(sid)?.tab;
        const ofPage = this.#pages.has(sid) || !!tab,
          first = this.#kid(id);
        // Seen through two connections: the first one looks after it, and this one does not let it go before that. If the first one ends,
        // its guard ends with it, and this one sets up its own.
        if (first) {
          const x = { id, waits: p.waitingForDebugger, takes: () => this.#setup(p.sessionId, p.targetInfo, ofPage, tab, x.waits) };
          this.#spare.set(p.sessionId, x);
          first.goes.then(async (ok) => {
            if (ok && this.#kid(id) === first && this.#spare.has(p.sessionId) && (await this.#start(p.sessionId, tab))) x.waits = false;
          });
        } else this.#setup(p.sessionId, p.targetInfo, ofPage, tab, p.waitingForDebugger);
      }
    } else if (m.method === 'Target.detachedFromTarget') {
      const kid = this.#kids.get(p.sessionId);
      this.#kids.delete(p.sessionId);
      this.#spare.delete(p.sessionId);
      const next = kid && [...this.#spare].find(([, x]) => x.id === kid.id);
      if (next) {
        this.#spare.delete(next[0]);
        next[1].takes();
      }
      this.#frames.delete(p.sessionId);
      this.#pages.delete(p.sessionId);
      this.#halts.delete(p.sessionId);
      this.#opening.delete(p.sessionId);
      this.#stops.delete(p.sessionId);
      this.#views.delete(p.sessionId);
      const tab = this.#tabs.get(p.sessionId);
      this.#fresh.delete(tab);
      // What a tab sent just before it closed can still come in.
      if (this.#doubt.has(tab)) sleep(2000).then(() => this.#doubt.delete(tab));
      this.#tabs.delete(p.sessionId);
      this.#bad.delete(p.sessionId);
      this.#busy.delete(p.sessionId);
    } else if (m.method === 'Target.targetCreated') {
      const t = p.targetInfo;
      sleep(150)
        .then(() => this.#seen.has(t.targetId) || this.send('Target.attachToTarget', { targetId: t.targetId, flatten: true }))
        .catch(() => {});
    } else if (m.method === 'Target.targetDestroyed') this.#seen.delete(p.targetId);
    else if (m.method === 'Fetch.requestPaused')
      !sid
        ? this.#anyPaused(p)
        : this.#tabs.has(sid)
          ? this.#tabPaused(sid, p)
          : this.#frames.has(sid)
            ? this.#framePaused(sid, p)
            : this.#paused(sid, p);
    else if (m.method === 'Debugger.scriptParsed') {
      const s = this.#stops.get(sid),
        a = p.executionContextAuxData;
      if (s) s.scripts.set(p.scriptId, p.executionContextId);
      if (s && a?.isDefault && a.frameId === this.#tabs.get(sid)) s.realm ||= p.executionContextId; // the empty document it began with
    } else if (m.method === 'Debugger.paused') this.#halted(sid, p).catch(() => this.send('Debugger.resume', {}, sid).catch(() => {}));
    else if (m.method === 'Runtime.bindingCalled' && p.name === RAW) this.#message(sid, p.payload);
  }
  /** May Playwright let this new tab or worker go (relay.mjs)? Only once its guard is in place. A tab that its opener can reach may go earlier,
   *  because that page stands still until then: once it is offline and whoever connects in it halts. The answer is {until, held, goes} then. until:
   *  resolves to whether the whole guard came. held: to whether new frames in it halt too. goes(): to be called as it is let go.
   *  If this connection has ended there is no guard, so the answer is no, unless Hands itself has left. */
  async may({ id, type, url }) {
    if (type !== 'page' && ITS_OWN.test(url)) return true;
    const ok = await this.#guarded(id, type);
    return this.left || (!this.lost && ok);
  }
  async #guarded(id, type) {
    for (let end = Date.now() + 2000; !this.left && !this.lost; await sleep(5)) {
      const kid = this.#kid(id);
      if (kid) {
        const ok = await kid.goes;
        if (this.#kid(id) === kid) return ok;
        end = Date.now() + 2000; // that connection has ended. Another one may take over.
      } else if (type === 'page' && this.#set.has(id)) return this.#set.get(id);
      else if (type === 'page' && (!this.#wide || this.#old.has(id))) return true;
      else if (Date.now() > end) return !this.#wide; // Hands does not see it
    }
    return false;
  }
  #kid(id) {
    return [...this.#kids.values()].find((k) => k.id === id);
  }
  /** A worker of a new tab starts once that tab is guarded: one that another worker started is not offline with the tab. Returns whether it does. */
  async #start(sid, tab) {
    if (this.#shut.has(tab) || (this.#fresh.has(tab) && !(await this.#fresh.get(tab)))) return false;
    if (!tab && this.#doubt.size) {
      // A shared worker does not say who started it, and it is never offline. So it waits for every new tab. One that belongs to a tab that
      // could not be guarded ends with that tab. If it is still there afterwards, another page uses it too.
      const ids = [...this.#doubt.keys()],
        good = await Promise.all([...this.#doubt.values()].map((d) => d.ready));
      if (!good.every(Boolean)) {
        await sleep(1500);
        const there = await this.#open().catch(() => ids);
        if (!(this.#kids.has(sid) || this.#spare.has(sid)) || ids.some((id, i) => !good[i] && there.includes(id))) return false;
      }
    }
    return this.send('Runtime.runIfWaitingForDebugger', {}, sid).then(
      () => true,
      () => false,
    );
  }
  /** Ends the workers of a new tab that could not be guarded, also those that only just start, until none has come for a moment. They outlive
   *  their page for a moment, and are not offline then. While this goes on the tab is there, and offline. */
  async #end(tab, sid) {
    const done = new Set(),
      ask = (s, expression) => Promise.race([this.send('Runtime.evaluate', { expression }, s).catch(() => {}), sleep(1000)]);
    await ask(sid, '1'); // the page has finished what it was doing
    for (let end = Date.now() + 3000, last = Date.now(); Date.now() < end && Date.now() - last < 300; await sleep(20)) {
      const mine = [...this.#kids].filter(([s, k]) => k.tab === tab && !done.has(s)).map(([s]) => s);
      if (!mine.length) continue;
      mine.forEach((s) => done.add(s));
      await Promise.all(mine.map((s) => ask(s, 'close()')));
      last = Date.now();
    }
  }
  /** The worker is let go once Chrome has confirmed every part of its guard. Without that it does not start at all. */
  #setup(sid, info, ofPage, tab, isNew) {
    const q = (method, params = {}) => this.send(method, params, sid);
    if (ITS_OWN.test(info.url)) {
      q('Runtime.runIfWaitingForDebugger').catch(() => {});
      return;
    } // the browser's own and its extensions': not ours to touch
    const kid = { url: info.url, id: info.targetId, tab };
    this.#kids.set(sid, kid);
    const must = [
      q('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }).catch((e) => {
        if (!ofPage || !/wasn't found/.test(e.message)) throw e;
      }), // a page's own workers have no such command: the page's guard sees their requests. Any other failure counts.
      q('Runtime.addBinding', { name: RAW }),
      q('Runtime.evaluate', {
        expression: `globalThis.${BINDING} ??= (m) => ${RAW}(JSON.stringify(m)); ${call(hook, { BINDING, KEY, hold: Math.max(0, this.#until - Date.now()) })}`,
      }).then(sure),
      q('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: OWN }), // the workers it starts
    ];
    // Another tool that is connected to this Chrome can let it go (Playwright cannot: relay.mjs). So it halts at its first line too (#halted).
    if (isNew) must.push(q('Debugger.enable'), q('Debugger.setInstrumentationBreakpoint', FIRST));
    // Only a guard that Chrome has confirmed counts, on a connection that is still there. That a worker is gone is no trouble (#track), but
    // it is no guard either: another connection may still see it.
    const there = () => this.#kids.get(sid) === kid && !this.lost,
      set = Promise.all(must),
      good = set.then(
        () => true,
        () => false,
      );
    kid.goes = this.#track(sid, set, info, () => this.#kids.has(sid))
      .catch(() => {})
      .then(async () => (await good) && there() && (await this.#start(sid, tab)) && there());
    if (isNew) kid.goes.then((ok) => ok && q('Debugger.disable').catch(() => {}));
  }
  /** A new tab, before its first request. Its own guard comes later (session.mjs, watch); this one only looks for saved logins. */
  async #tab(sid, info, isNew) {
    this.#tabs.set(sid, info.targetId);
    // Chrome cannot hold a socket or a call, so until its guard is in place the tab is offline. Its requests are not lost: they wait at
    // the browser's guard. What a socket sends later is held inside the tab, by the same means as in every page (sockets.mjs). The page
    // that opened the tab stands still until both are done (#halted), and then goes on while the rest is set up.
    const off = this.send('Network.emulateNetworkConditions', OFFLINE, sid);
    this.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: OWN }, sid).catch(() => {});
    const set = this.send('Fetch.enable', { patterns: patterns(true) }, sid);
    set.catch(() => {});
    const hooked = this.send(
      'Runtime.evaluate',
      { expression: call(hook, { BINDING, KEY, hold: Math.max(0, this.#until - Date.now()) }) },
      sid,
    ).then(sure);
    // A tab that its opener cannot reach has nothing in it before its own page, and that waits. Until it is let go only Chrome itself answers
    // for it: its requests are held. The rest is on its way, in this order, and is there before the page.
    const apart = info.canAccessOpener === false;
    if (apart) for (const p of [off, hooked]) p.catch(() => {});
    const marked = apart ? null : this.#stop(sid),
      held = apart ? set : Promise.all([off, hooked, marked, this.#begin(sid, info.targetId, marked)]);
    this.#held.set(
      info.targetId,
      held.then(
        () => true,
        () => false,
      ),
    );
    let whole,
      runs = false;
    const until = new Promise((r) => (whole = r)),
      goes = () => (runs = true);
    this.#set.set(
      info.targetId,
      apart
        ? until
        : Promise.all([off, hooked, marked]).then(
            () => ({ until, held: this.#held.get(info.targetId), goes }),
            () => false,
          ),
    );
    try {
      await Promise.all(apart ? [set] : [off, set, hooked, marked]);
      const on = this.send('Network.emulateNetworkConditions', ONLINE, sid);
      if (apart) on.catch(() => {});
      else await on;
      this.#stops.delete(sid);
      this.send('Debugger.disable', {}, sid).catch(() => {}); // with all its stops, and whoever stands still goes on
      this.send('Runtime.runIfWaitingForDebugger', {}, sid).catch(() => {});
      whole(true);
      return true;
    } catch (e) {
      whole(false);
      // Another tool can let the tab go, and closing it can do so too. What it sends is stopped at the browser (#anyPaused).
      this.#shut.add(info.targetId);
      if (!this.#tabs.has(sid)) return false; // closed meanwhile
      this.trouble(info.url, e.message);
      // Only a tab that has just been opened is closed, never one that was there.
      if (isNew) {
        // The relay closes it as it stands, and frees the page that opened it (relay.mjs). The rest is for one that runs already.
        for (const end = Date.now() + (info.canAccessOpener ? 8000 : 1000); !runs && this.#tabs.has(sid) && !this.lost && Date.now() < end;)
          await sleep(20);
        if (!this.#tabs.has(sid) || this.lost) return false;
        // Chrome puts a tab online again as it closes, and a call in it would still get out. So it is emptied first, which ends all calls.
        // It is not told to go on before that: something in it that still waits would start.
        await this.#end(info.targetId, sid);
        // Where something stands still in it nothing goes on anyway, and emptying it would end the script of the first tab too.
        if (!this.#still.has(info.targetId)) await Promise.race([this.send('Page.navigate', EMPTY, sid).catch(() => {}), sleep(2000)]);
        await this.send('Target.closeTarget', { targetId: info.targetId }).catch(() => {});
        for (const end = Date.now() + 5000; this.#tabs.has(sid) && Date.now() < end;) await sleep(20);
      }
      return false;
    }
  }
  /** Until this new tab is guarded, whoever makes one of the LINES in it halts right there. If the guard cannot be set they halt until the
   *  tab is gone, and then nothing can connect in it any more. */
  async #stop(sid) {
    const s = { dom: !this.#opening.size, realm: 0, scripts: new Map() };
    this.#stops.set(sid, s);
    // All in one breath: another tool can let the tab go (Playwright waits: relay.mjs), and a link can bring its own code. That is why Chrome's own
    // debug() sets the stops here, which needs no answer in between.
    const q = (m, p = {}) => this.send(m, p, sid),
      all = [q('Debugger.enable'), q('Runtime.evaluate', { expression: STOPS, includeCommandLineAPI: true, returnByValue: true })];
    // While the page that opened it stands still nothing runs in the tab. A link or a form opens one without that, so there any new part of
    // the document halts too, until new frames can be held (#begin). The first node that Chrome names is the document.
    if (s.dom) all.push(q('DOM.enable'), q('DOM.getDocument', { depth: 0 }), q('DOMDebugger.setDOMBreakpoint', NODE));
    const [, marked, , first] = await Promise.all(all);
    if (marked?.result?.value !== true) throw new Error('its connections could not be held');
    if (s.dom && first?.root?.nodeId !== NODE.nodeId) throw new Error('its document could not be held');
  }
  /** A new frame has functions of its own. So whoever makes one in the new tab halts too, where the hold on socket messages starts in it.
   *  Throws if the hold is not there in time. Then the page that opened the tab waits for the whole guard. */
  async #begin(sid, tab, marked) {
    await marked;
    if (!(await this.placed(tab))) throw new Error('its frames could not be held');
    const s = this.#stops.get(sid);
    if (!s) return;
    s.begins = await this.#begins(sid);
    if (!s.dom) return;
    s.dom = false;
    await this.send('DOMDebugger.removeDOMBreakpoint', NODE, sid);
    if (s.waits) this.send('Debugger.resume', {}, sid).catch(() => {});
  }
  /** Halts where the hold on socket messages starts. */
  async #begins(sid) {
    return (await this.send('Debugger.setBreakpointByUrl', { url: HOLD, lineNumber: 0 }, sid)).breakpointId;
  }
  async #mark(to, sid, { result } = {}) {
    if (result?.type !== 'function') return;
    try {
      to.push((await this.send('Debugger.setBreakpointOnFunctionCall', { objectId: result.objectId }, sid)).breakpointId);
    } catch (e) {
      if (!/already exists/i.test(e.message)) throw e;
    }
  }
  /** What to find in the frame that is about to begin. */
  #there(sid, { callFrameId }, expression) {
    return this.send('Debugger.evaluateOnCallFrame', { callFrameId, expression }, sid);
  }
  /** From now on a page or frame halts when it opens a tab, before it can use it. Nothing in the page is changed. Chrome keeps this only
   *  as long as the page's process lives, so it is set again for every new document. */
  async #halt(sid) {
    const h = this.#halts.get(sid) || { ids: [], next: [], begins: '' };
    this.#halts.set(sid, h);
    await this.send('Debugger.enable', {}, sid);
    for (const expression of OPENS) await this.#mark(h.ids, sid, await this.send('Runtime.evaluate', { expression }, sid));
    // A frame made later has functions of its own.
    h.begins ||= await this.#begins(sid);
  }
  /** It halts as the call starts, and again at the next place in the function that made the call, at the latest where that one returns. The
   *  tab is there by then, and it goes on once the tab is offline. Not by steps: a question to the page from outside can come in between, and
   *  if a step ends in there, Chrome loses it and the page stands still for good. */
  async #halted(sid, { reason, hitBreakpoints = [], callFrames = [] }) {
    const h = this.#halts.get(sid),
      starts = !!h && hitBreakpoints.some((x) => h.ids.includes(x)),
      resume = () => this.send('Debugger.resume', {}, sid).catch(() => {}),
      tab = this.#tabs.get(sid) || this.#views.get(sid);
    if (this.#kids.has(sid)) return (await this.#kids.get(sid).goes) ? resume() : undefined;
    if (this.#shut.has(tab)) return; // it ends with the tab
    if (this.#doubt.has(tab)) {
      // In a new tab that is not guarded yet. What may go on is Hands itself, which puts the hold into the document
      // the tab began with once more. Which document it is comes from Chrome: a new frame can look as if it had the hold already.
      const s = this.#stops.get(sid);
      if (reason === 'DOM' && s) {
        if (!s.dom) return resume();
        s.waits = true; // it goes on as soon as new frames can be held (#begin)
      }
      const old = !!s?.begins && hitBreakpoints.includes(s.begins) && s.scripts.get(callFrames[0]?.location.scriptId) === s.realm;
      if (!old) {
        this.#still.add(tab);
        if (!(await this.#doubt.get(tab)?.ready)) return;
        this.#still.delete(tab);
      }
      return resume();
    }
    if (h && hitBreakpoints.includes(h.begins)) {
      try {
        for (const x of OPENS) await this.#mark(h.ids, sid, await this.#there(sid, callFrames[0], x));
      } finally {
        await resume();
      }
      return;
    }
    if (!starts && !(h && hitBreakpoints.some((x) => h.next.includes(x)))) return resume(); // not ours
    try {
      for (const breakpointId of h.next.splice(0)) this.send('Debugger.removeBreakpoint', { breakpointId }, sid).catch(() => {});
      if (starts) {
        this.#opening.add(sid);
        const f = callFrames[0],
          { locations } = await this.send(
            'Debugger.getPossibleBreakpoints',
            { start: f.functionLocation || f.location, restrictToFunction: true },
            sid,
          ),
          at = (l) => l.lineNumber * 1e7 + (l.columnNumber || 0),
          // What comes after the call first. The rest is for a loop.
          all = [...locations.filter((l) => at(l) > at(f.location)), ...locations.filter((l) => at(l) < at(f.location))].slice(0, PLACES),
          set = await Promise.all(
            all.map(({ scriptId, lineNumber, columnNumber }) =>
              this.send('Debugger.setBreakpoint', { location: { scriptId, lineNumber, columnNumber } }, sid).catch(() => null),
            ),
          );
        h.next = set.filter(Boolean).map((x) => x.breakpointId);
      }
      await this.#open(); // news of the tab comes before the answer to this
      // One where that fails is closed first.
      await Promise.all([...this.#doubt.values()].map((d) => d.apart || Promise.race([d.ready, d.held.then((ok) => ok || d.ready)])));
    } finally {
      if (!starts) this.#opening.delete(sid);
      await resume();
    }
  }
  /** After a new document, for the page and its frames. */
  async again() {
    if (this.#wide) await Promise.all([...this.#pages].map((s) => this.#halt(s).catch(() => {})));
  }
  /** Every request of the whole browser, before the guard of its own tab sees it: one from a new tab waits here until that guard is in
   *  place, and does not go out if it cannot be. */
  async #anyPaused(p) {
    // Chrome shows a request to a tab's own guard only if that guard was there before it. For any other, saved logins are looked for here.
    const early = this.#doubt.size > 0 || !this.#old.has(p.frameId);
    const ok = (await this.clear(p).catch(() => false)) && !(early && (await this.#leaks(asked(p.request, p.resourceType))));
    await this.#answer(undefined, p.requestId, ok);
  }
  /** The tabs that are open now. Without a filter Chrome would use the one of setDiscoverTargets, and name none. */
  async #open() {
    return ((await this.send('Target.getTargets', { filter: [{ type: 'page' }] })).targetInfos || []).map((x) => x.targetId);
  }
  /** May this request go on, as far as new tabs are concerned? by: which guard asks. Chrome does not show a prefetch by a page that was
   *  already open to the browser's guard, only to the page's own, so that one asks too, and names its tab. */
  async clear({ frameId: frame, request, resourceType }, by = 'browser', tab = '') {
    if (!this.#wide) return true;
    // News of a new tab comes before the answer to this, whichever way the news of the request came.
    if (by !== 'browser') await this.#open();
    if (this.#shut.has(frame) || this.#shut.has(tab)) return false;
    // Those known now count, even if they are closed while this waits.
    const now = new Map(this.#fresh);
    for (const [id, d] of this.#doubt) now.set(id, d.ready);
    const known = this.#old.has(frame) || this.#fresh.has(frame),
      itself = this.#old.has(frame) || this.#fresh.get(frame),
      // Of a frame inside a tab only the tab is known, and not even that to the browser's guard.
      doubt = [...this.#doubt.values()].filter((d) => (known ? d.of(frame) : tab ? d.of(tab) || d.of(frame) : true));
    // A document names its own frame. Anything else may come from an empty tab that this one has opened.
    if (known && (!doubt.length || resourceType === 'Document')) return itself;
    if (doubt.length) {
      const good = (id) => this.#old.has(id) || (this.#fresh.has(id) && !this.#doubt.has(id)),
        shown = this.whose(request, Math.min(...doubt.map((d) => d.at)), by).then(good),
        all = Promise.all(doubt.map((d) => d.ready)).then((l) => l.every(Boolean));
      // Either Chrome lists it under a tab that is guarded, or every new tab turns out to be guarded.
      const ok = (await Promise.race([shown, all])) || (await shown) || (await all);
      if (known || ok || by !== 'browser') return ok && (itself ?? true);
    }
    if (by !== 'browser') return true;
    // A frame inside some tab, a worker, or a tab Chrome has not told about yet. Which one cannot be seen, so every new tab must be guarded.
    for (const x of this.#fresh) now.set(...x);
    const tabs = (await this.#open()).filter((id) => !this.#old.has(id) && !now.has(id));
    const ready = async (id) => {
      for (const end = Date.now() + 5000; !this.#fresh.has(id) && !this.#shut.has(id) && Date.now() < end;) await sleep(20);
      return !this.#shut.has(id) && !!(await this.#fresh.get(id));
    };
    return (await Promise.all(tabs.includes(frame) ? [ready(frame)] : [...now.values(), ...tabs.map(ready)])).every(Boolean);
  }
  /** Follows the set-up of a worker or frame. Fails if it did not work, unless the thing is gone. */
  #track(sid, set, info, there) {
    const p = set
      .then(() => this.#bad.delete(sid))
      .catch((e) => {
        if (e.message === 'closed' || !there()) return;
        this.#bad.set(sid, info.url);
        this.trouble(info.url, e.message);
        throw e;
      })
      .finally(() => this.#busy.delete(sid));
    this.#busy.set(sid, p);
    p.catch(() => {});
    return p;
  }
  async #tabPaused(sid, { requestId, frameId, request, resourceType }) {
    let ok = false;
    try {
      ok =
        !(await this.leaks(asked(request, resourceType))) &&
        (await this.clear({ frameId, request, resourceType }, 'tab', this.#tabs.get(sid)));
    } catch {}
    await this.#answer(sid, requestId, ok);
  }
  /** No clear answer counts as yes. */
  async #leaks(r) {
    try {
      return !!(await this.leaks(r));
    } catch {
      return true;
    }
  }
  #answer(sid, requestId, ok) {
    return (
      ok
        ? this.send('Fetch.continueRequest', { requestId }, sid)
        : this.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }, sid)
    ).catch(() => {});
  }
  /** Before a saved login is typed, and it throws if that cannot be done: hold new tabs from their first request, and every kind of request in the frames. */
  async wide() {
    this.#wide = true; // first, so that a frame that comes up in between is held in the same way
    if (!this.#tabsHeld) {
      for (const id of await this.#open()) this.#old.add(id);
      await this.send('Fetch.enable', { patterns: patterns(true) });
      await this.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: TABS });
    }
    this.#tabsHeld = true;
    await Promise.allSettled(this.#busy.values());
    await Promise.all(
      [...this.#frames.keys()].map((s) =>
        this.send('Fetch.enable', { patterns: patterns(true) }, s).catch((e) => {
          if (this.#frames.has(s)) throw e;
        }),
      ),
    );
    await Promise.all(
      [...this.#pages].map((s) =>
        this.#halt(s).catch((e) => {
          if (this.#pages.has(s)) throw e;
        }),
      ),
    );
    if (this.#bad.size) throw new Error('a background worker or frame could not be watched');
  }
  /** A frame from another site runs in its own process, out of sight of the page's guard. Its sockets are held by the page side (session.mjs, sockets). */
  #frame(sid, info) {
    const q = (method, params = {}) => this.send(method, params, sid);
    this.#frames.set(sid, info.url);
    this.#pages.add(sid);
    const run = () => q('Runtime.runIfWaitingForDebugger').catch(() => {}),
      must = Promise.all([
        q('Fetch.enable', { patterns: patterns(this.#wide) }),
        q('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: INSIDE }),
      ]);
    // With a saved login on the page, a frame that cannot be watched does not start at all.
    this.#track(sid, must, info, () => this.#frames.has(sid)).then(run, () => this.#wide || run());
  }
  async #framePaused(sid, { requestId, frameId, request, resourceType }) {
    let ok = true;
    const get = request.method === 'GET',
      acting = get ? actingAsset(request.url) : '';
    const r0 = asked(request, resourceType);
    if ((await this.#leaks(r0)) || !(await this.clear({ frameId, request, resourceType }, 'frame').catch(() => false))) ok = false;
    else if (get ? acting && resourceType !== 'Document' : !['HEAD', 'OPTIONS'].includes(request.method))
      try {
        // Which page is in the frame now, and can a person fill anything in there? No quick answer counts as yes.
        const r = await Promise.race([
          this.send(
            'Runtime.evaluate',
            {
              expression: `JSON.stringify([location.href, !!document.querySelector('input:not([type=hidden]),textarea,select,[contenteditable=true]')])`,
              returnByValue: true,
            },
            sid,
          ),
          sleep(600),
        ]).catch(() => null);
        let url = this.#frames.get(sid),
          fields = true;
        try {
          [url, fields] = JSON.parse(r.result.value);
        } catch {}
        ok = await this.decide({
          ...r0,
          acting,
          beacon: resourceType === 'Ping',
          frame: { url: /^https?:/.test(url) ? url : request.headers.Referer || request.headers.Origin || request.url, fields },
        });
      } catch {
        ok = false;
      }
    await this.#answer(sid, requestId, ok);
  }
  async #paused(sid, { requestId, frameId, request, resourceType }) {
    let ok = true;
    const r0 = asked(request, 'Fetch');
    // A service worker also makes the requests of a new tab, and Chrome shows those only here.
    if ((await this.#leaks(r0)) || !(await this.clear({ frameId, request, resourceType }, 'worker').catch(() => false))) ok = false;
    else if (!['HEAD', 'OPTIONS'].includes(request.method))
      try {
        ok = await this.decide({
          ...r0,
          worker: this.#kids.get(sid)?.url || request.url,
        });
      } catch {
        ok = false;
      }
    await this.#answer(sid, requestId, ok);
  }
  async #message(sid, payload) {
    let ok = false,
      m;
    try {
      m = JSON.parse(payload);
      ok = await this.decide({
        method: 'WS',
        url: m.url,
        body: m.text,
        all: m.all,
        unread: m.unread,
        worker: this.#kids.get(sid)?.url || m.url,
      });
    } catch {}
    if (m) await this.send('Runtime.evaluate', { expression: call(answer, { KEY, id: m.id, ok }) }, sid).catch(() => {});
  }
  /** Watch the workers this page starts for itself, and its frames from other sites. */
  async page(targetId) {
    const { sessionId } = await this.send('Target.attachToTarget', { targetId, flatten: true });
    this.#views.set(sessionId, targetId);
    this.#pages.add(sessionId);
    await this.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: INSIDE }, sessionId);
    if (this.#wide) await this.#halt(sessionId);
  }
  /** strict: throws if a worker that is still there does not do it. check: throws if this answer is no yes. */
  #all(expression, strict = false, check = () => {}) {
    const late = () => sleep(strict ? 3000 : 1000).then(() => Promise.reject(new Error('no answer')));
    return Promise.all(
      [...this.#kids.keys()].map((s) =>
        Promise.race([this.send('Runtime.evaluate', { expression }, s), late()])
          .then(check)
          .catch(() => {
            if (strict && this.#kids.has(s)) throw new Error('a background worker could not be watched');
          }),
      ),
    );
  }
  /** Hold socket messages for this many ms from now, in every worker. */
  hold(ms, strict) {
    this.#until = Math.max(this.#until, Date.now() + ms);
    return this.#all(call(hook, { BINDING, KEY, hold: ms }), strict, sure);
  }
  async close() {
    this.left = true;
    if (this.ws.readyState === 1) await this.#all(call(release, KEY));
    this.ws.close();
  }
}
