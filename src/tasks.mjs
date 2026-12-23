// SPDX-License-Identifier: Apache-2.0
// Saved tasks: recorded once, rerun without a model, and handed back with a list of what was already done.
import fs from 'node:fs';
import path from 'node:path';
import { Stop, oneLine, sleep, sq } from './util.mjs';
export const taskFile = (home, n) => {
  if (!/^[a-z0-9][a-z0-9-]{0,60}$/.test(n)) throw new Error('task name: lowercase letters, digits, dashes');
  return path.join(home, 'tasks', n + '.json');
};
export const swap = (o, pairs) =>
  JSON.parse(pairs.reduce((s, [a, b]) => s.split(JSON.stringify(a).slice(1, -1)).join(JSON.stringify(b).slice(1, -1)), JSON.stringify(o)));
export function applyRules(answer, txt) {
  return answer.map((a) => {
    let s = txt;
    if (a.within) {
      const m = s.match(new RegExp(a.within, 's'));
      if (!m) return null;
      s = m[0];
    }
    if (a.count) return String([...s.matchAll(new RegExp(a.find, 'gm'))].length);
    const m = s.match(new RegExp(a.find, 'm'));
    return m ? sq(m[1] ?? m[0]) : null;
  });
}
async function extract(session, answer, ms) {
  const end = Date.now() + ms;
  let last = ''; // the same full answer twice, 400 ms apart, on a settled page
  for (;;) {
    await session.settle(6000);
    const v = applyRules(answer, await session.pageText());
    if (!v.includes(null) && JSON.stringify(v) === last) return v;
    last = JSON.stringify(v);
    if (Date.now() > end) {
      if (!v.includes(null)) return v;
      throw new Error(
        'answer not found on the page: ' +
          answer
            .filter((_, i) => v[i] === null)
            .map((a) => a.label)
            .join(', '),
      );
    }
    await sleep(400);
  }
}
export async function save(session, home, a) {
  const f = taskFile(home, a.task),
    steps = a.steps.map((n) => {
      const s = session.log[n - 1];
      if (!s) throw new Error(`no step #${n}`);
      if (s.target && (!s.target.name || !s.target.of))
        throw new Error(`step #${n}: its element has no lasting name, so it cannot be replayed`);
      return { ...s, main: (a.chosen || []).includes(n) ? s.main : undefined };
    });
  if (!['goto', 'use'].includes(steps[0]?.do)) throw new Error('the first saved step must be a goto');
  const v = await extract(session, a.answer, 3000),
    pairs = Object.entries(a.inputs || {})
      .map(([k, x]) => [String(x), `{{${k}}}`])
      .sort((x, y) => y[0].length - x[0].length);
  if (pairs.some(([x]) => !x)) throw new Error('an input cannot be empty');
  fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
  fs.writeFileSync(
    f,
    JSON.stringify(
      session.redact.any({ v: 1, task: a.task, inputs: a.inputs || {}, ...swap({ steps, answer: a.answer }, pairs) }),
      null,
      1,
    ),
    { mode: 0o600 },
  );
  return session.redact.text(
    `saved ${a.task}, ${steps.length} steps. The answer rules read from this page:\n` +
      a.answer.map((x, i) => `${x.label}: ${v[i]}`).join('\n') +
      '\nIf a value is wrong, save again with a corrected rule.',
  );
}
export function load(home, name, given = {}) {
  const t = JSON.parse(fs.readFileSync(taskFile(home, name), 'utf8')),
    inputs = { ...given };
  for (const k in t.inputs)
    if (!(k in inputs)) {
      if (t.steps.some((s) => s.risky)) throw new Error(`missing input ${k}`);
      inputs[k] = t.inputs[k];
    } // never repeat a write with last time's value
  return swap(
    { steps: t.steps, answer: t.answer },
    Object.entries(inputs).map(([k, v]) => [`{{${k}}}`, String(v)]),
  );
}
/** What the model must be told when a replay stops half way, so it does not do the same thing twice. */
export function handover(r) {
  if (r.ok) return '';
  let s = `A saved run stopped at step ${r.at} of ${r.of}: ${r.reason}${/[.]$/.test(r.reason) ? '' : '.'}`;
  if (r.done.length) s += ` Already done, do NOT repeat: ${r.done.join('; ')}.`;
  if (r.maybe) s += ` May have taken effect: ${r.maybe}. Look on the site before doing it again.`;
  return s + (r.done.length || r.maybe ? '' : ' Nothing was changed on the site.');
}
export const replay = async (session, home, name, given) => session.redact.any(await rerun(session, home, name, given));
async function rerun(session, home, name, given) {
  const { steps, answer } = load(home, name, given);
  let i = 0;
  const done = [];
  try {
    for (const s of steps) {
      i++;
      session.lastAct = null;
      if (s.main && s.main !== (await session.mainHash())) throw new Error('the page this choice was based on has changed');
      const { do: k, value, submit, gone, inputs, to, credential, field, card, amount, currency } = s;
      const r = await session.run(
        {
          do: k,
          value,
          submit,
          gone,
          to,
          credential,
          field,
          card,
          amount,
          currency,
          ...(k === 'use' ? { name: s.name, inputs } : s.target || {}),
        },
        { replay: true },
      );
      if (r.risky) {
        done.push(r.label);
        session.lastAct = null;
      }
      if (!['wait', 'goto'].includes(k) && s.changed && !r.changed) throw new Error('the step had no visible effect');
      if (r.path !== s.path) throw new Error(`landed on ${r.path === 'null/' ? 'a browser error page' : r.path}, expected ${s.path}`);
    }
    i = 'answer';
    session.lastAct = null;
    await session.stopAtChallenge();
    const v = await extract(session, answer, 15000);
    return { ok: true, answer: Object.fromEntries(answer.map((a, k) => [a.label, v[k]])), done };
  } catch (e) {
    const l = session.lastAct;
    return {
      ok: false,
      fallback: !(e instanceof Stop),
      at: i,
      of: steps.length,
      reason: oneLine(e),
      done,
      maybe: l && (l.w.sent.length || (l.w.wrote && !l.w.held.length)) ? l.label : undefined,
    };
  }
}
