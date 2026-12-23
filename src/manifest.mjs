// SPDX-License-Identifier: Apache-2.0
// Site manifest: what Hands may do on one site, declared before anything runs. The user installs it. It can only tighten
// the built-in rules: every write still asks, and nothing in a manifest can switch that off.
import fs from 'node:fs';
import path from 'node:path';
import { originOf } from './util.mjs';
import { actingUrl } from './rules.mjs';
const OTHER = ['read', 'ask'],
  RISK = ['read', 'write'],
  STEP = ['goto', 'click', 'fill', 'select', 'press', 'wait'],
  TYPES = ['string', 'number', 'integer', 'boolean'];
const obj = (x) => x && typeof x === 'object' && !Array.isArray(x),
  only = (o, keys, at, errs) => {
    for (const k of Object.keys(o)) if (!keys.includes(k)) errs.push(`${at}: unknown field "${k}"`);
  };
const SEND = /^(\*|[A-Z]+) (https?:\/\/[^/\s]+)?\/\S*$/;
/** Returns a list of problems; empty means valid. Unknown fields are errors, so a typo cannot silently weaken a rule. */
export function validate(m) {
  const errs = [];
  if (!obj(m)) return ['not a JSON object'];
  only(m, ['manifest', 'site', 'name', 'other', 'pages', 'reads', 'never', 'actions'], 'manifest', errs);
  if (m.manifest !== 1) errs.push('manifest: must be 1');
  if (typeof m.site !== 'string' || originOf(m.site) !== m.site || !/^https?:/.test(m.site))
    errs.push('site: must be an origin such as https://shop.example');
  else if (m.site.startsWith('http:') && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|$)/.test(m.site))
    errs.push('site: plain http is only allowed for this computer');
  if (m.other !== undefined && !OTHER.includes(m.other)) errs.push(`other: one of ${OTHER.join(', ')}`);
  const list = (k, ok, what) => {
    if (m[k] !== undefined && (!Array.isArray(m[k]) || !m[k].every((x) => typeof x === 'string' && ok(x))))
      errs.push(`${k}: a list of ${what}`);
  };
  list('pages', (x) => x.startsWith('/'), 'paths starting with /');
  list('reads', (x) => SEND.test(x), 'requests such as "POST /api/search"');
  list('never', (x) => x.trim().length > 1, 'words or requests');
  if (!obj(m.actions || {})) errs.push('actions: must be an object');
  for (const [n, a] of Object.entries(obj(m.actions) ? m.actions : {})) {
    const at = `actions.${n}`;
    if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(n)) errs.push(`${at}: name uses lowercase letters, digits, dashes`);
    if (!obj(a)) {
      errs.push(`${at}: must be an object`);
      continue;
    }
    only(a, ['title', 'risk', 'inputs', 'steps', 'request', 'sends', 'check'], at, errs);
    if (typeof a.title !== 'string' || !a.title) errs.push(`${at}.title: needed, it is what the user is asked`);
    if (!RISK.includes(a.risk)) errs.push(`${at}.risk: one of ${RISK.join(', ')}`);
    if (!!a.steps === !!a.request) errs.push(`${at}: needs exactly one of steps or request`);
    if (a.steps && (!Array.isArray(a.steps) || !a.steps.length || !a.steps.every((s) => obj(s) && STEP.includes(s.do))))
      errs.push(`${at}.steps: a list using ${STEP.join(', ')}`);
    else
      for (const [i, s] of (a.steps || []).entries()) only(s, ['do', 'role', 'name', 'value', 'submit', 'gone'], `${at}.steps[${i}]`, errs);
    if (a.request) {
      only(a.request, ['method', 'path', 'body'], `${at}.request`, errs);
      if (
        !/^(GET|POST|PUT|PATCH|DELETE)$/.test(a.request.method) ||
        !String(a.request.path).startsWith('/') ||
        String(a.request.path).startsWith('//')
      )
        errs.push(`${at}.request: needs method and a path on this site`);
      else if (a.risk === 'read' && a.request.method !== 'GET')
        errs.push(`${at}: a ${a.request.method} request cannot be declared as read here; list it under reads`);
      else if (a.risk === 'read' && actingUrl('https://x' + String(a.request.path).replace(/\{\{\w+\}\}/g, '0')))
        errs.push(`${at}: this address reads like an action, so its risk must be write`);
    }
    if (a.sends !== undefined && (!Array.isArray(a.sends) || !a.sends.every((x) => SEND.test(x))))
      errs.push(`${at}.sends: requests such as "PUT /api/price"`);
    if (a.risk === 'write' && a.steps && !a.sends?.length) errs.push(`${at}.sends: a write done by clicking must list what it sends`);
    if (a.risk === 'read' && a.sends?.length) errs.push(`${at}.sends: a read sends nothing`);
    if (a.risk === 'write' && !a.check) errs.push(`${at}.check: a write must say how to confirm the result`);
    if (a.check) {
      only(a.check, ['goto', 'find'], `${at}.check`, errs);
      if (typeof a.check.find !== 'string' || !a.check.find) errs.push(`${at}.check.find: text to look for`);
      if (a.check.goto !== undefined && !/^\/(?!\/)/.test(a.check.goto)) errs.push(`${at}.check.goto: a path on this site`);
    }
    if (a.inputs !== undefined && !obj(a.inputs)) errs.push(`${at}.inputs: must be an object`);
    for (const [k, i] of Object.entries(obj(a.inputs) ? a.inputs : {})) {
      if (!obj(i)) {
        errs.push(`${at}.inputs.${k}: must be an object`);
        continue;
      }
      only(i, ['type', 'min', 'max', 'maxLength', 'oneOf', 'about'], `${at}.inputs.${k}`, errs);
      if (!TYPES.includes(i.type)) errs.push(`${at}.inputs.${k}.type: one of ${TYPES.join(', ')}`);
    }
    for (const k of new Set([...JSON.stringify([a.steps, a.request, a.check, a.sends]).matchAll(/\{\{(\w+)\}\}/g)].map((x) => x[1])))
      if (!a.inputs?.[k]) errs.push(`${at}: uses {{${k}}} but does not declare it`);
  }
  return errs;
}
const glob = (g, s) =>
  new RegExp(
    '^' +
      g
        .split('*')
        .map((x) => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
        .join('.*') +
      '$',
  ).test(s);
/** Does "PUT /api/price/*" cover this request? "WS /live" covers messages on that socket. Rules without a host mean the manifest's own site. */
export function covers(rule, site, method, url) {
  const [m, p] = rule.split(' '),
    u = new URL(url.replace(/^ws(s?):/, 'http$1:')),
    abs = /^https?:/.test(p);
  if (m !== '*' && m !== method) return false;
  return abs ? glob(p, u.origin + u.pathname) : u.origin === site && glob(p, u.pathname);
}
export class Manifest {
  constructor(m) {
    const e = validate(m);
    if (e.length) throw new Error('manifest: ' + e.join('; '));
    Object.assign(this, { other: 'read', pages: null, reads: [], never: [], actions: {}, ...m });
  }
  pageOk(url) {
    const u = new URL(url);
    return u.origin === this.site && (!this.pages || this.pages.some((p) => glob(p, u.pathname)));
  }
  isRead(method, url) {
    return this.reads.some((r) => covers(r, this.site, method, url));
  }
  /** Refused even with approval. Words match whole words in the element's name; "DELETE /x" matches requests. */
  isNever(label, method, url) {
    return this.never.find((n) =>
      SEND.test(n)
        ? !!method && covers(n, this.site, method, url)
        : !!label && new RegExp(`(^|\\W)${n.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(\\W|$)`, 'i').test(label),
    );
  }
  summary() {
    return (
      Object.entries(this.actions)
        .map(([n, a]) => `${n}(${Object.keys(a.inputs || {}).join(', ')})${a.risk === 'read' ? ' [read]' : ''}`)
        .join(', ') || 'none'
    );
  }
  /** Checks the inputs against the declaration and fills the templates. */
  fill(name, given = {}) {
    const a = Object.hasOwn(this.actions, name) ? this.actions[name] : null;
    if (!a) throw new Error(`"${name}" is not declared for ${this.site}. Declared: ${this.summary()}`);
    const v = {};
    for (const k of Object.keys(given)) if (!Object.hasOwn(a.inputs || {}, k)) throw new Error(`${name}: unknown input "${k}"`);
    for (const [k, i] of Object.entries(a.inputs || {})) {
      if (given[k] === undefined || given[k] === '') throw new Error(`${name}: input "${k}" is missing`);
      let x = given[k];
      const bad = (why) => {
        throw new Error(`${name}: input "${k}" ${why}`);
      };
      if (i.type === 'number' || i.type === 'integer') {
        x = typeof x === 'number' ? x : /^-?\d+(\.\d+)?$/.test(String(x).trim()) ? Number(x) : NaN;
        if (!Number.isFinite(x) || (i.type === 'integer' && !Number.isInteger(x)))
          bad(`must be ${i.type === 'integer' ? 'a whole number' : 'a number'}`);
        if (i.min !== undefined && x < i.min) bad(`must be at least ${i.min}`);
        if (i.max !== undefined && x > i.max) bad(`must be at most ${i.max}`);
      } else if (i.type === 'boolean') {
        if (![true, false, 'true', 'false'].includes(x)) bad('must be true or false');
        x = String(x) === 'true';
      } else {
        x = String(x);
        if (x.length > (i.maxLength ?? 2000)) bad(`is longer than ${i.maxLength ?? 2000} characters`);
      }
      if (i.oneOf && !i.oneOf.includes(x)) bad(`must be one of ${i.oneOf.join(', ')}`);
      v[k] = x;
    }
    // In addresses a value is encoded, so it cannot change the path. A lone "{{x}}" in a request body keeps its type.
    const seg = (k) => {
      if (/^\.+$/.test(v[k])) throw new Error(`${name}: input "${k}" cannot be used in an address`);
      return encodeURIComponent(v[k]).replace(/\*/g, '%2A');
    };
    const fill = (o, enc) =>
      typeof o === 'string'
        ? !enc && /^\{\{(\w+)\}\}$/.test(o)
          ? v[o.slice(2, -2)]
          : o.replace(/\{\{(\w+)\}\}/g, (_, k) => (enc ? seg(k) : v[k]))
        : Array.isArray(o)
          ? o.map((x) => fill(x, enc))
          : obj(o)
            ? Object.fromEntries(Object.entries(o).map(([k, x]) => [k, fill(x, enc)]))
            : o;
    const str = (o) => {
      const x = fill(o);
      return x === undefined ? x : String(x);
    };
    return {
      name,
      title: a.title,
      risk: a.risk,
      inputs: v,
      sends: [
        ...(a.sends || []).map((x) => fill(x, true)),
        ...(a.request && (a.request.method !== 'GET' || a.risk === 'write')
          ? [`${a.request.method} ${fill(a.request.path, true).split('?')[0]}`]
          : []),
      ],
      steps: a.steps?.map((s) => ({
        ...s,
        ...(s.name !== undefined && { name: str(s.name) }),
        ...(s.value !== undefined && { value: s.do === 'goto' ? this.site + fill(s.value.replace(this.site, ''), true) : str(s.value) }),
      })),
      request: a.request && {
        method: a.request.method,
        path: fill(a.request.path, true),
        body: a.request.body === undefined ? undefined : fill(a.request.body),
      },
      check: a.check && { goto: a.check.goto && fill(a.check.goto, true), find: str(a.check.find) },
    };
  }
}
export function loadManifests(home) {
  const d = path.join(home, 'sites');
  if (!fs.existsSync(d)) return [];
  const seen = new Map();
  return fs
    .readdirSync(d)
    .filter((f) => f.endsWith('.json'))
    .sort()
    .map((f) => {
      let m;
      try {
        m = new Manifest(JSON.parse(fs.readFileSync(path.join(d, f), 'utf8')));
      } catch (e) {
        throw new Error(`${f}: ${e.message}`);
      } // a broken manifest stops Hands: skipping it would loosen the rules
      if (seen.has(m.site)) throw new Error(`${f} and ${seen.get(m.site)} are both for ${m.site}`);
      seen.set(m.site, f);
      return m;
    });
}
export function installManifest(home, m) {
  const x = new Manifest(m),
    d = path.join(home, 'sites');
  fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  const f = path.join(d, x.site.replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_') + '.json');
  fs.writeFileSync(f, JSON.stringify(m, null, 2), { mode: 0o600 });
  return f;
}
