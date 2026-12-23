// SPDX-License-Identifier: Apache-2.0
// Payment limits the user sets. Hands holds no card number: it uses a card the shop already has on file. Inside the limits a payment
// needs no question; anything outside, unclear or repeated asks. Every attempt is written down before the click, so it counts even if the answer is lost.
import fs from 'node:fs';
import path from 'node:path';
import { checkOrigin } from './credentials.mjs';
const SIGN = { $: 'USD', US$: 'USD', '€': 'EUR', '£': 'GBP', '₹': 'INR' },
  CODE = 'USD|EUR|GBP|INR|CAD|AUD|SGD|CHF|SEK|NOK|DKK';
/** Amounts in a text, in cents. A number that can be read two ways ("$1.234") gives cents: null. */
export function money(text) {
  const out = [],
    re = new RegExp(
      `(?:(US\\$|(?<![A-Z])[$€£₹])|\\b(${CODE})\\b)\\s?(\\d[\\d.,]*\\d|\\d)|(\\d[\\d.,]*\\d|\\d)\\s?(?:(€)|\\b(${CODE})\\b)`,
      'g',
    );
  for (const m of String(text).matchAll(re)) {
    const n = m[3] ?? m[4],
      currency = m[2] || m[6] || SIGN[m[1] || m[5]];
    out.push({ cents: cents(n), currency });
  }
  return out;
}
export function cents(n) {
  n = String(n);
  if (/^\d+$/.test(n)) return Number(n) * 100;
  let m = n.match(/^(\d{1,3}(?:([.,])\d{3})*|\d+)([.,])(\d{2})$/);
  if (m && m[2] !== m[3]) return Number(m[1].replace(/[.,]/g, '')) * 100 + Number(m[4]);
  if (/^\d{1,3}(,\d{2})+,\d{3}(\.\d{2})?$/.test(n) || /^\d{1,3}(,\d{3}){2,}$/.test(n)) {
    m = n.split('.');
    return Number(m[0].replace(/,/g, '')) * 100 + Number(m[1] || 0);
  }
  return null;
}
export const show = (c, cur) => `${(c / 100).toFixed(2)} ${cur}`;
export class Payments {
  constructor(home, { now = Date.now } = {}) {
    this.home = home;
    this.now = now;
    this.file = path.join(home, 'cards.json');
    this.log = path.join(home, 'payments.jsonl');
  }
  list() {
    return fs.existsSync(this.file) ? JSON.parse(fs.readFileSync(this.file, 'utf8')) : [];
  }
  add({ name, last4, currency, per_payment, per_day, merchants }) {
    if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(name || '')) throw new Error('card name: lowercase letters, digits, dashes');
    if (!/^\d{4}$/.test(last4 || '')) throw new Error('last 4 digits only: Hands does not keep card numbers');
    if (!new RegExp(`^(${CODE})$`).test(currency || '')) throw new Error('unknown currency');
    if (!(per_payment > 0) || !(per_day >= per_payment))
      throw new Error('limits: a limit per payment, and a daily limit that is not below it');
    if (!merchants?.length) throw new Error('name at least one shop');
    merchants.forEach(checkOrigin);
    const l = this.list();
    if (l.some((c) => c.name === name)) throw new Error(`card ${name} exists`);
    fs.mkdirSync(this.home, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      this.file,
      JSON.stringify(
        [...l, { name, last4, currency, per_payment: Math.round(per_payment * 100), per_day: Math.round(per_day * 100), merchants }],
        null,
        1,
      ),
      { mode: 0o600 },
    );
  }
  attempts() {
    return fs.existsSync(this.log)
      ? fs
          .readFileSync(this.log, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map((l) => JSON.parse(l))
      : [];
  }
  /** One at a time across processes, so two payments cannot both fit under the same daily limit. */
  #locked(fn) {
    const l = this.log + '.lock';
    fs.mkdirSync(this.home, { recursive: true, mode: 0o700 });
    let fd;
    try {
      fd = fs.openSync(l, 'wx');
    } catch {
      try {
        if (this.now() - fs.statSync(l).mtimeMs > 5000) {
          fs.unlinkSync(l);
          fd = fs.openSync(l, 'wx');
        }
      } catch {}
      if (fd === undefined) throw new Error('another payment is being checked: try again');
    }
    try {
      return fn();
    } finally {
      fs.closeSync(fd);
      fs.rmSync(l, { force: true });
    }
  }
  /** Why this payment needs the user, or ''. Counts every earlier attempt of the last 24 hours, finished or not. */
  why({ card, merchant, cents: c, currency, label, page }) {
    const p = this.list().find((x) => x.name === card);
    if (!p) return 'no limits are set for this card';
    if (!p.merchants.includes(merchant)) return `${merchant} is not on the list for card ${card}`;
    const seen = money(label);
    if (!Number.isInteger(c) || c <= 0) return 'the amount is not clear';
    if (seen.length !== 1 || seen[0].cents !== c || seen[0].currency !== currency)
      return `the button does not show exactly ${show(c, currency)}`;
    if (currency !== p.currency) return `the limits are in ${p.currency}`;
    const ends = [...String(page).matchAll(/(?:ending(?: in)?|\*{2,}|[•·]{2,}|x{4})\s*(\d{4})\b/gi)].map((m) => m[1]);
    if (!ends.length || ends.some((e) => e !== p.last4)) return `the page does not clearly show the card ending ${p.last4}`;
    if (c > p.per_payment) return `it is over the limit of ${show(p.per_payment, currency)} per payment`;
    const day = this.attempts().filter((a) => a.card === card && Date.parse(a.at) > this.now() - 864e5),
      sum = day.reduce((s, a) => s + a.cents, 0);
    if (day.some((a) => a.merchant === merchant && a.cents === c && Date.parse(a.at) > this.now() - 6e5))
      return 'the same amount was paid there in the last 10 minutes';
    if (sum + c > p.per_day) return `it would pass the limit of ${show(p.per_day, currency)} per day (${show(sum, currency)} already used)`;
    return '';
  }
  /** Checks and books in one go. Returns why it must be asked, or '' when it is booked. */
  reserve(q) {
    return this.#locked(() => {
      const w = this.why(q);
      if (!w) this.#book(q, 'inside the limits');
      return w;
    });
  }
  book(q, by) {
    this.#locked(() => this.#book(q, by));
  }
  #book({ card, merchant, cents: c, currency }, by) {
    fs.appendFileSync(this.log, JSON.stringify({ at: new Date(this.now()).toISOString(), card, merchant, cents: c, currency, by }) + '\n', {
      mode: 0o600,
    });
  }
}
