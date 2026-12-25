// SPDX-License-Identifier: Apache-2.0
// Holds what a page sends over WebSockets just after an action, until the user has agreed. Chrome has no way to pause a socket
// message from outside, so this wraps WebSocket.send inside the page. It hides nothing: the page can see it. When Hands is not
// acting, or has disconnected, messages go straight through. It works on sockets that were already open.
export const BINDING = '__handsSocket',
  HOLD = 'hands-hold.js',
  KEY = 'hands.sockets';
/** Runs in the page. hold: for how many ms from now to hold messages (0: just install). Returns true only if the hold is there now:
 *  it looks again at every call, because a script can have replaced it since. */
export function hook({ BINDING, KEY, hold }) {
  //# sourceURL=hands-hold.js
  // The line above gives it a name, by which Chrome can halt where it starts: that is where a new frame begins (workers.mjs).
  const K = Symbol.for(KEY);
  let S = globalThis[K];
  if (!S && typeof WebSocket === 'undefined') return true;
  if (!S) {
    const P = WebSocket.prototype, // every socket made here has it, also one of a class that was built on it
      real = WebSocket.prototype.send,
      alive = (d) =>
        typeof d === 'string' &&
        (/^\s*(ping|pong|heartbeat|[0123]|)\s*$/i.test(d) ||
          /^\s*\{\s*"(type|event|op)"\s*:\s*"(ping|pong|heartbeat)"\s*(,\s*"[a-z]{1,4}"\s*:\s*\d+\s*)?\}\s*$/i.test(d));
    // All of it, to look for a saved login in. unread: that cannot be done.
    const whole = (d) => {
      const all = typeof d === 'string' ? d : d instanceof Blob ? null : new TextDecoder().decode(d);
      return all === null || all.length > 1e6 ? { all: '', unread: true } : { all, unread: false };
    };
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
    const send = function send(d) {
      S.flush();
      if (this.readyState !== 1 || alive(d) || (Date.now() > S.until && !S.held.length)) return real.call(this, d);
      const id = ++S.n;
      S.held.push({ id, ws: this, d, at: Date.now() });
      Promise.resolve()
        .then(() => globalThis[BINDING]({ id, url: this.url, text: typeof d === 'string' ? d.slice(0, 20000) : null, ...whole(d) }))
        .catch(() => S.answer(id, false));
    };
    P.send = send; // a script that ran before can have locked it
    const there = () =>
      Object.getOwnPropertyDescriptor(P, 'send')?.value === send &&
      (typeof WebSocket === 'undefined' || WebSocket.prototype === P || P.isPrototypeOf(WebSocket.prototype));
    Object.defineProperty(S, 'there', { value: there });
  }
  if (hold) S.until = Math.max(S.until, Date.now() + hold);
  return S.there();
}
export const answer = ({ KEY, id, ok }) => globalThis[Symbol.for(KEY)]?.answer(id, ok);
export const release = (KEY) => globalThis[Symbol.for(KEY)]?.release();
