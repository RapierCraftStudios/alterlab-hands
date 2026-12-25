// SPDX-License-Identifier: Apache-2.0
// Removes known secret values from everything that leaves a session, in the usual spellings: other case or spacing, HTML, address and
// base64 forms. It must run before anything searches, counts, compares or cuts the text: a part of a value is not recognised any more.
export const REDACTED = '[REDACTED]';
const html = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
  lit = (s) => s.replace(/[^\p{L}\p{N}]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`),
  GAP = '[\\s\\u00ad\\u200b-\\u200d\\u2060\\ufeff]';
/** The part of the base64 of a longer text that depends on v alone, for each of the three ways v can start in it. */
const inBase64 = (b) =>
  [0, 1, 2].map((o) =>
    Buffer.concat([Buffer.alloc(o), b])
      .toString('base64')
      .slice(Math.ceil((o * 4) / 3), Math.floor(((o + b.length) * 4) / 3)),
  );
export class Redactor {
  #needles = new Map();
  get empty() {
    return !this.#needles.size;
  }
  #add(source) {
    if (this.#needles.has(source)) return;
    let r;
    try {
      r = new RegExp(source, 'giu');
    } catch {
      throw new Error('a secret could not be masked'); // the reason would spell it out
    }
    this.#needles.set(source, r);
  }
  /** known: certainly a secret, so a value under 4 characters counts too, as a word of its own. Otherwise it is left out: it would shred
   *  ordinary text. word: never inside a longer word (user names). */
  add(v, { known = false, word = false } = {}) {
    const raw = String(v ?? '');
    v = raw.trim();
    if (!v || (v.length < 4 && !known)) return;
    const digits = v.replace(/\D/g, ''),
      own = word || v.length < 4,
      edge = (s, set = '\\p{L}\\p{N}_') => `(?<![${set}])${s}(?![${set}])`,
      loose = [...v.replace(/\s+/g, ' ')]
        .map((c) => (c === ' ' ? `${GAP}${v.length < 6 ? '+' : '*'}` : lit(c)))
        .join(v.length < 6 ? '' : `${GAP}*`),
      wrap = (s) => (own ? edge(s) : s);
    // The value just as it is, always. What follows only adds other ways to write it.
    this.#add(wrap(lit(v)));
    if (/^[\d .-]+$/.test(v) && digits.length >= 4) {
      const s = [...digits].join(`[\\s.-]{0,3}`);
      this.#add(digits.length < 8 ? edge(s, '\\d') : s);
    } else this.#add(wrap(loose));
    const uri = encodeURIComponent(v.toWellFormed());
    for (const f of [
      JSON.stringify(v).slice(1, -1),
      uri,
      encodeURI(v.toWellFormed()),
      uri.replace(/%20/g, '+'),
      new URLSearchParams({ v }).toString().slice(2),
      html(v),
      html(v).replace(/'/g, '&#39;'),
    ])
      if (f !== v) this.#add(wrap(lit(f)));
    const b = Buffer.from(v),
      both = (f) => new Set([f, f.replace(/\+/g, '-').replace(/\//g, '_')]);
    for (const f of [...inBase64(b), b.toString('hex')]) if (f.length >= 8) for (const x of both(f)) this.#add(lit(x));
    // The whole base64 form, however short: the parts above leave out its ends. Also of the value with the spaces around it.
    for (const w of new Set([v, raw]))
      for (const x of both(Buffer.from(w).toString('base64').replace(/=+$/, ''))) this.#add(edge(lit(x), 'A-Za-z0-9+/_-'));
  }
  /** Every match is looked for in the text as it came, so that one value cannot hide the rest of another. */
  text(s) {
    if (typeof s !== 'string' || !this.#needles.size) return s;
    const hits = [];
    for (const r of this.#needles.values()) {
      r.lastIndex = 0;
      for (let m; (m = r.exec(s)); r.lastIndex = m.index + 1) hits.push([m.index, m.index + m[0].length]);
    }
    if (!hits.length) return s;
    hits.sort((a, b) => a[0] - b[0]);
    let out = '',
      at = 0,
      [from, to] = hits[0];
    for (const [a, b] of [...hits.slice(1), [Infinity, 0]])
      if (a <= to) to = Math.max(to, b);
      else {
        out += s.slice(at, from) + REDACTED;
        at = to;
        [from, to] = [a, b];
      }
    return out + s.slice(at);
  }
  /** Is one of the values in this text? */
  has(s) {
    return this.text(s) !== s;
  }
  /** Every text in an object. Its keys are Hands' own words, not text from a page, and stay: a saved task must keep its shape. */
  any(o) {
    if (typeof o === 'string') return this.text(o);
    if (Array.isArray(o)) return o.map((x) => this.any(x));
    if (o && typeof o === 'object') return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, this.any(v)]));
    return o;
  }
}
