// SPDX-License-Identifier: Apache-2.0
// Removes known secret values from everything that leaves a session. Also catches base64 and HTML spellings.
import { sq } from './util.mjs';
export const REDACTED = '[REDACTED]';
const html = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
export class Redactor {
  #needles = new Set();
  #sorted = null;
  /** Values under 4 characters are left out: they would shred ordinary text. The fields themselves are masked instead (session.mjs, snapshot). */
  add(v) {
    v = String(v ?? '');
    if (v.trim().length < 4) return;
    const b = Buffer.from(v),
      digits = v.replace(/\D/g, ''),
      forms = [
        v,
        sq(v),
        JSON.stringify(v).slice(1, -1),
        encodeURIComponent(v),
        encodeURI(v),
        encodeURIComponent(v).replace(/%20/g, '+'),
        html(v),
        html(v).replace(/'/g, '&#39;'),
        b.toString('base64').replace(/=+$/, ''),
        b.toString('base64url'),
      ];
    if (/^[\d .-]+$/.test(v) && digits.length >= 12)
      for (const sep of ['', ' ', '-', '.', '\u00a0']) forms.push(digits.match(/.{1,4}/g).join(sep));
    for (const f of forms) if (f.length >= 4) this.#needles.add(f);
    this.#sorted = null;
  }
  text(s) {
    if (typeof s !== 'string' || !this.#needles.size) return s;
    this.#sorted ??= [...this.#needles].sort((a, b) => b.length - a.length);
    for (const n of this.#sorted) if (s.includes(n)) s = s.split(n).join(REDACTED);
    return s;
  }
  any(o) {
    if (typeof o === 'string') return this.text(o);
    if (Array.isArray(o)) return o.map((x) => this.any(x));
    if (o && typeof o === 'object') return Object.fromEntries(Object.entries(o).map(([k, v]) => [this.text(k), this.any(v)]));
    return o;
  }
}
