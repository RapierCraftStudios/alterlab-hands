// SPDX-License-Identifier: Apache-2.0
// Escape hatch to Chrome's own protocol, for the few things Playwright cannot do. Internal only: the model never sees it,
// because raw access would go around approvals. Only the commands below can be sent. Anything that changes who or what the
// browser appears to be (user agent, headers, locale, device, scripts in the page before it loads) is deliberately not here.
import { actingAsset, actingUrl } from './rules.mjs';
export const ALLOWED = Object.freeze([
  'Fetch.enable',
  'Fetch.disable',
  'Fetch.continueRequest',
  'Fetch.failRequest', // hold a write until it is approved
  'Page.enable',
  'Page.getFrameTree', // tell a new page from an in-page change
  'Page.createIsolatedWorld', // look at the field of a saved login where the page's scripts cannot interfere (field.mjs)
  'DOM.getDocument',
  'DOM.getContentQuads',
  'DOM.scrollIntoViewIfNeeded',
  'DOM.focus',
  'DOM.getNodeForLocation', // closed shadow roots
  'DOM.resolveNode',
  'Runtime.callFunctionOn',
  'Runtime.releaseObject',
  'Runtime.addBinding', // only in Hands' own script world: a new field tells of itself (field.mjs)
  'Input.insertText',
  'Target.getTargetInfo', // which page this is; workers.mjs has its own short list
  'Browser.getWindowForTarget',
  'Browser.setWindowBounds',
  'Browser.close', // several account windows
]);
/** Everything that can carry a change to a server. Styles and fonts are left alone. */
export const HELD = ['XHR', 'Fetch', 'Document', 'Ping', 'Image', 'Script', 'Media', 'EventSource', 'Other'];
export const patterns = (wide) =>
  wide
    ? [{ urlPattern: '*', requestStage: 'Request' }]
    : HELD.map((resourceType) => ({ urlPattern: '*', resourceType, requestStage: 'Request' }));
/** A held request as the rules see it. unread: it has a body that Chrome does not show here. */
export const asked = (q, resourceType) => ({
  method: q.method,
  url: q.url,
  body: q.postData,
  unread: !!q.hasPostData && !q.postData,
  headers: q.headers,
  document: resourceType === 'Document',
  script: ['XHR', 'Fetch'].includes(resourceType),
});
export class Hatch {
  constructor(session) {
    this.s = session;
  }
  static async page(ctx, page) {
    return new Hatch(await ctx.newCDPSession(page));
  }
  static async browser(browser) {
    return new Hatch(await browser.newBrowserCDPSession());
  }
  send(method, params = {}) {
    if (!ALLOWED.includes(method)) throw new Error(`CDP command not allowed: ${method}`);
    return this.s.send(method, params);
  }

  // ----- write guard. Playwright's own page.route() turns the browser cache off; this does not. -----
  /** decide({method, url, body, headers}) resolves to true (send) or false (block). Reads go straight on, unless they open a new page or the address reads like an action. */
  /** leaks(r): looks at every request before that, and says whether it carries a saved login somewhere else. */
  async guard(decide, onDocument, leaks = () => false) {
    let main;
    this.s.on('Fetch.requestPaused', async ({ requestId, request, resourceType, frameId, redirectedRequestId }) => {
      let ok = true;
      const acting =
          request.method !== 'GET'
            ? ''
            : ['Document', 'XHR', 'Fetch'].includes(resourceType)
              ? actingUrl(request.url, resourceType !== 'Document')
              : actingAsset(request.url),
        opens = resourceType === 'Document' && frameId === main;
      const r = {
        ...asked(request, resourceType),
        acting,
        main: opens,
        redirected: !!redirectedRequestId,
        beacon: resourceType === 'Ping',
      };
      try {
        if (await leaks(r, { frameId, request, resourceType })) ok = false;
        else if (acting || opens || !['GET', 'HEAD', 'OPTIONS'].includes(request.method)) ok = await decide(r);
      } catch {
        ok = false;
      }
      await (
        ok
          ? this.send('Fetch.continueRequest', { requestId })
          : this.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' })
      ).catch(() => {}); // the page may have gone
    });
    this.s.on('Page.frameNavigated', ({ frame }) => {
      if (!frame.parentId) onDocument(frame.loaderId);
    });
    await this.send('Page.enable');
    main = (await this.send('Page.getFrameTree')).frameTree?.frame.id;
    await this.send('Fetch.enable', { patterns: patterns(false) });
  }
  /** From now on also styles, fonts and everything else: their addresses can carry a value too. */
  wide() {
    return this.send('Fetch.enable', { patterns: patterns(true) });
  }

  // ----- closed shadow roots: Playwright's selectors and snapshot cannot see inside them -----
  async closed() {
    const { root } = await this.send('DOM.getDocument', { depth: -1, pierce: true });
    const out = [],
      seen = new Map();
    const at = (n) => {
      const a = {};
      for (let i = 0; i < (n.attributes || []).length; i += 2) a[n.attributes[i]] = n.attributes[i + 1];
      return a;
    };
    const text = (n) =>
      (n.nodeType === 3 ? n.nodeValue : ['SCRIPT', 'STYLE'].includes(n.nodeName) ? '' : (n.children || []).map(text).join(' '))
        .replace(/\s+/g, ' ')
        .trim();
    const labels = (n, m = new Map()) => {
      if (n.nodeName === 'LABEL' && at(n).for) m.set(at(n).for, text(n));
      (n.children || []).forEach((c) => labels(c, m));
      return m;
    };
    const walk = (n, inside, lab) => {
      if (inside && n.nodeType === 1) {
        const a = at(n),
          tag = n.nodeName,
          type = (a.type || 'text').toLowerCase();
        const role =
          a.role ||
          {
            BUTTON: 'button',
            A: a.href !== undefined ? 'link' : '',
            TEXTAREA: 'textbox',
            INPUT: ['button', 'submit', 'reset'].includes(type)
              ? 'button'
              : ['checkbox', 'radio'].includes(type)
                ? type
                : type === 'hidden'
                  ? ''
                  : 'textbox',
          }[tag];
        if (role && a.hidden === undefined) {
          const name = (
              a['aria-label'] ||
              lab.get(a.id) ||
              (role === 'button' && a.value) ||
              text(n) ||
              a.placeholder ||
              a.name ||
              ''
            ).trim(),
            key = role + '\0' + name,
            nth = seen.get(key) || 0;
          seen.set(key, nth + 1);
          out.push({
            ref: 'c' + n.backendNodeId,
            node: n.backendNodeId,
            role,
            name,
            own: name,
            nth,
            closed: true,
            secret: type === 'password' || /password|one-time-code/.test(a.autocomplete || ''),
            disabled: a.disabled !== undefined,
          });
          if (role !== 'textbox') return;
        }
      } else if (inside && n.nodeType === 3 && n.nodeValue.trim()) out.push({ text: n.nodeValue.replace(/\s+/g, ' ').trim() });
      if (['SCRIPT', 'STYLE'].includes(n.nodeName)) return;
      for (const r of n.shadowRoots || [])
        if (r.shadowRootType !== 'user-agent') walk(r, inside || r.shadowRootType === 'closed', labels(r));
      (n.children || []).forEach((c) => walk(c, inside, lab));
      if (n.contentDocument) walk(n.contentDocument, false, labels(n.contentDocument));
    };
    walk(root, false, new Map());
    return out;
  }
  /** Middle of the element, after checking that a click there really lands on it. */
  async point(node) {
    await this.send('DOM.scrollIntoViewIfNeeded', { backendNodeId: node });
    const { quads } = await this.send('DOM.getContentQuads', { backendNodeId: node });
    const q = quads[0];
    if (!q) throw new Error('the element is not visible');
    const x = (q[0] + q[2] + q[4] + q[6]) / 4,
      y = (q[1] + q[3] + q[5] + q[7]) / 4,
      hit = await this.send('DOM.getNodeForLocation', { x: Math.round(x), y: Math.round(y), includeUserAgentShadowDOM: false });
    if (hit.backendNodeId !== node && !(await this.#on(node, 'function (h) { return this.contains(h); }', hit.backendNodeId)))
      throw new Error('something covers the element');
    return { x, y };
  }
  async #on(node, fn, arg) {
    const { object } = await this.send('DOM.resolveNode', { backendNodeId: node }),
      a = arg === undefined ? [] : [{ objectId: (await this.send('DOM.resolveNode', { backendNodeId: arg })).object.objectId }];
    try {
      return (
        await this.send('Runtime.callFunctionOn', { objectId: object.objectId, functionDeclaration: fn, arguments: a, returnByValue: true })
      ).result.value;
    } finally {
      for (const o of [object, ...a]) await this.send('Runtime.releaseObject', { objectId: o.objectId }).catch(() => {});
    }
  }
  async type(node, value) {
    await this.send('DOM.focus', { backendNodeId: node });
    await this.#on(node, 'function () { this.select?.(); }');
    await this.send('Input.insertText', { text: value });
  }

  // ----- windows: Playwright has no window control on an attached browser -----
  /** Overlapping, all the same full size: a narrow window makes sites drop controls, and saved tasks then miss them. */
  async place(i) {
    const { windowId } = await this.send('Browser.getWindowForTarget');
    await this.send('Browser.setWindowBounds', { windowId, bounds: { left: (i % 8) * 40, top: (i % 8) * 30, width: 1366, height: 900 } });
  }
}
