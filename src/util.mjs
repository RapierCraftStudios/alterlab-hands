// SPDX-License-Identifier: Apache-2.0
import crypto from 'node:crypto';
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const clip = (s, n) => (s.length > n ? s.slice(0, n) + '…' : s);
export const sq = (s) =>
  String(s ?? '')
    .replace(/\s+/g, ' ')
    .trim();
// Page text shown to a person: one line, no control characters (a page must not be able to draw in a terminal).
export const plain = (s, n = 80) =>
  clip(sq(String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')), n);
export const hash = (s) => crypto.createHash('sha256').update(s).digest('hex');
export const runId = () => new Date().toISOString().replace(/[:.]/g, '-') + '-' + crypto.randomBytes(2).toString('hex');
/** A person has to take over; never retried and never worked around. */
export class Stop extends Error {}
/** Address without query string or fragment. */
export const place = (u) => {
  try {
    const x = new URL(u);
    return x.origin + x.pathname;
  } catch {
    return '';
  }
};
export const originOf = (u) => {
  try {
    return new URL(u).origin;
  } catch {
    return '';
  }
};
export const oneLine = (e) => String(e?.message ?? e).split('\n')[0];
