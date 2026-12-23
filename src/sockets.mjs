// SPDX-License-Identifier: Apache-2.0
// Holds what a page sends over WebSockets just after an action, until the user has agreed. Chrome has no way to pause a socket
// message from outside, so this wraps WebSocket.send inside the page. It hides nothing: the page can see it. When Hands is not
// acting, or has disconnected, messages go straight through. It works on sockets that were already open.
export const BINDING = '__handsSocket',
  KEY = 'hands.sockets';
/** Runs in the page. hold: for how many ms from now to hold messages (0: just install). */
export function hook({ BINDING, KEY, hold }) {
  if (typeof WebSocket === 'undefined') return;
  const K = Symbol.for(KEY);
  let S = globalThis[K];
  if (!S) {
    const real = WebSocket.prototype.send,
      alive = (d) =>
        typeof d === 'string' &&
        (/^\s*(ping|pong|heartbeat|[0123]|)\s*$/i.test(d) ||
          /^\s*\{\s*"(type|event|op)"\s*:\s*"(ping|pong|heartbeat)"\s*(,\s*"[a-z]{1,4}"\s*:\s*\d+\s*)?\}\s*$/i.test(d));
    S = { until: 0, held: [], n: 0 };
    Object.defineProperty(globalThis, K, { value: S });
    // Released in the order they were sent. One that is never answered is dropped, not sent.
    S.flush = () => {
      for (;;) {
        const h = S.held[0];
        if (!h || (h.ok === undefined && Date.now() - h.at < 600000)) return;
        S.held.shift();
        if (h.ok && h.ws.readyState === 1) real.call(h.ws, h.d);
      }
    };
    S.answer = (id, ok) => {
      const h = S.held.find((x) => x.id === id);
      if (h) h.ok = ok;
      S.flush();
    };
    S.release = () => {
      S.until = 0;
      for (const h of S.held) h.ok ??= false;
      S.flush();
    };
    WebSocket.prototype.send = function send(d) {
      S.flush();
      if (this.readyState !== 1 || alive(d) || (Date.now() > S.until && !S.held.length)) return real.call(this, d);
      const id = ++S.n;
      S.held.push({ id, ws: this, d, at: Date.now() });
      Promise.resolve()
        .then(() => globalThis[BINDING]({ id, url: this.url, text: typeof d === 'string' ? d.slice(0, 20000) : null }))
        .catch(() => S.answer(id, false));
    };
  }
  if (hold) S.until = Date.now() + hold;
}
export const answer = ({ KEY, id, ok }) => globalThis[Symbol.for(KEY)]?.answer(id, ok);
export const release = (KEY) => globalThis[Symbol.for(KEY)]?.release();
