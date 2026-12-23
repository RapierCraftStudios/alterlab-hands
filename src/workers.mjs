// SPDX-License-Identifier: Apache-2.0
// Background workers (service, shared and dedicated) and frames from another site send requests the page's own guard never sees. This attaches to each one as
// it starts, before its first line runs, and holds its requests and socket messages the same way. It needs its own connection:
// Playwright does not expose these sessions.
import { BINDING, KEY, answer, hook, release } from './sockets.mjs';
import { sleep } from './util.mjs';
import { HELD } from './cdp.mjs';
import { actingAsset } from './rules.mjs';
export const WORKER_ALLOWED = Object.freeze([
  'Target.setAutoAttach',
  'Target.setDiscoverTargets',
  'Target.attachToTarget',
  'Runtime.runIfWaitingForDebugger',
  'Runtime.addBinding',
  'Runtime.evaluate',
  'Fetch.enable',
  'Fetch.continueRequest',
  'Fetch.failRequest',
]);
const RAW = BINDING + 'Raw',
  SHARED = [{ type: 'service_worker' }, { type: 'shared_worker' }],
  OWN = [{ type: 'worker' }],
  INSIDE = [{ type: 'worker' }, { type: 'iframe' }];
const call = (fn, arg) => `(${fn})(${JSON.stringify(arg)})`;
export class Workers {
  #id = 0;
  #wait = new Map();
  #kids = new Map();
  #seen = new Set();
  #pages = new Set();
  #frames = new Map();
  #until = 0;
  /** decide: as in Hatch.guard, plus {worker}: the worker's address. trouble(url): a worker that could not be watched. */
  constructor(decide, trouble) {
    Object.assign(this, { decide, trouble });
  }
  static async open(cdp, decide, trouble) {
    const w = new Workers(decide, trouble),
      url = /^wss?:/.test(cdp)
        ? cdp
        : (await (await fetch(new URL('/json/version', cdp), { signal: AbortSignal.timeout(10000) })).json()).webSocketDebuggerUrl;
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
      for (const f of w.#wait.values()) f({ error: { message: 'closed' } });
      w.#wait.clear();
    };
    // Both ways, because Chrome versions differ in which workers they attach by themselves.
    await w.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: SHARED });
    await w.send('Target.setDiscoverTargets', { discover: true, filter: SHARED });
    return w;
  }
  send(method, params = {}, sessionId) {
    if (!WORKER_ALLOWED.includes(method)) throw new Error(`CDP command not allowed: ${method}`);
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
      if (p.targetInfo.type === 'iframe') this.#frame(p.sessionId, p.targetInfo);
      else if (p.targetInfo.type.endsWith('worker')) this.#setup(p.sessionId, p.targetInfo, this.#pages.has(sid));
    } else if (m.method === 'Target.detachedFromTarget') {
      this.#kids.delete(p.sessionId);
      this.#frames.delete(p.sessionId);
      this.#pages.delete(p.sessionId);
    } else if (m.method === 'Target.targetCreated') {
      const t = p.targetInfo;
      sleep(150)
        .then(() => this.#seen.has(t.targetId) || this.send('Target.attachToTarget', { targetId: t.targetId, flatten: true }))
        .catch(() => {});
    } else if (m.method === 'Target.targetDestroyed') this.#seen.delete(p.targetId);
    else if (m.method === 'Fetch.requestPaused') this.#frames.has(sid) ? this.#framePaused(sid, p) : this.#paused(sid, p);
    else if (m.method === 'Runtime.bindingCalled' && p.name === RAW) this.#message(sid, p.payload);
  }
  /** Everything is queued before the worker is let go, so its first request is already held. */
  #setup(sid, info, ofPage) {
    const q = (method, params = {}) => this.send(method, params, sid);
    if (/^(chrome|devtools|chrome-extension|edge|extension):/.test(info.url)) {
      q('Runtime.runIfWaitingForDebugger').catch(() => {});
      return;
    } // the browser's own and its extensions': not ours to touch
    this.#kids.set(sid, { url: info.url });
    const must = [
      q('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }).catch((e) => {
        if (!ofPage) throw e;
      }), // a page's own workers have no such command: the page's guard sees their requests
      q('Runtime.addBinding', { name: RAW }),
      q('Runtime.evaluate', {
        expression: `globalThis.${BINDING} ??= (m) => ${RAW}(JSON.stringify(m)); ${call(hook, { BINDING, KEY, hold: Math.max(0, this.#until - Date.now()) })}`,
      }),
    ];
    q('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: OWN }).catch(() => {});
    q('Runtime.runIfWaitingForDebugger').catch(() => {});
    Promise.all(must).catch((e) => {
      if (e.message !== 'closed' && this.#kids.has(sid)) this.trouble(info.url, e.message);
    });
  }
  /** A frame from another site runs in its own process, out of sight of the page's guard. Its sockets are held by the page side (session.mjs, sockets). */
  #frame(sid, info) {
    const q = (method, params = {}) => this.send(method, params, sid);
    this.#frames.set(sid, info.url);
    this.#pages.add(sid);
    const must = q('Fetch.enable', { patterns: HELD.map((resourceType) => ({ urlPattern: '*', resourceType, requestStage: 'Request' })) });
    q('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: INSIDE }).catch(() => {});
    q('Runtime.runIfWaitingForDebugger').catch(() => {});
    must.catch((e) => {
      if (e.message !== 'closed' && this.#frames.has(sid)) this.trouble(info.url, e.message);
    });
  }
  async #framePaused(sid, { requestId, request, resourceType }) {
    let ok = true;
    const get = request.method === 'GET',
      acting = get ? actingAsset(request.url) : '';
    if (get ? acting && resourceType !== 'Document' : !['HEAD', 'OPTIONS'].includes(request.method))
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
          method: request.method,
          url: request.url,
          body: request.postData,
          headers: request.headers,
          acting,
          document: resourceType === 'Document',
          beacon: resourceType === 'Ping',
          frame: { url: /^https?:/.test(url) ? url : request.headers.Referer || request.headers.Origin || request.url, fields },
        });
      } catch {
        ok = false;
      }
    await (
      ok
        ? this.send('Fetch.continueRequest', { requestId }, sid)
        : this.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }, sid)
    ).catch(() => {});
  }
  async #paused(sid, { requestId, request }) {
    let ok = true;
    if (!['HEAD', 'OPTIONS'].includes(request.method))
      try {
        ok = await this.decide({
          method: request.method,
          url: request.url,
          body: request.postData,
          headers: request.headers,
          worker: this.#kids.get(sid)?.url || request.url,
        });
      } catch {
        ok = false;
      }
    await (
      ok
        ? this.send('Fetch.continueRequest', { requestId }, sid)
        : this.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }, sid)
    ).catch(() => {});
  }
  async #message(sid, payload) {
    let ok = false,
      m;
    try {
      m = JSON.parse(payload);
      ok = await this.decide({ method: 'WS', url: m.url, body: m.text, worker: this.#kids.get(sid)?.url || m.url });
    } catch {}
    if (m) await this.send('Runtime.evaluate', { expression: call(answer, { KEY, id: m.id, ok }) }, sid).catch(() => {});
  }
  /** Watch the workers this page starts for itself, and its frames from other sites. */
  async page(targetId) {
    const { sessionId } = await this.send('Target.attachToTarget', { targetId, flatten: true });
    this.#pages.add(sessionId);
    await this.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: INSIDE }, sessionId);
  }
  #all(expression) {
    return Promise.all(
      [...this.#kids.keys()].map((s) => Promise.race([this.send('Runtime.evaluate', { expression }, s), sleep(1000)]).catch(() => {})),
    );
  }
  /** Hold socket messages for this many ms from now, in every worker. */
  hold(ms) {
    this.#until = Date.now() + ms;
    return this.#all(call(hook, { BINDING, KEY, hold: ms }));
  }
  async close() {
    if (this.ws.readyState === 1) await this.#all(call(release, KEY));
    this.ws.close();
  }
}
