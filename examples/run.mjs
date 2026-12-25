#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// node examples/run.mjs [id or category]: plays the scenarios on the made-up site, once with an owner who says yes and once with
// one who says no. The steps are fixed: this shows what Hands can do and where it asks, not how well a model plans.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Session, Approver, Receipts, Credentials, Payments, addProfile, launch } from '../src/index.mjs';
import { runId, sleep } from '../src/util.mjs';
import { acme, FAKE } from './site.mjs';
import { scenarios } from './scenarios.mjs';
const abs = (steps, url) => steps.map((s) => (s.do === 'goto' ? { ...s, value: url + s.value } : s));
export async function stage() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-ex-')),
    site = await acme(),
    sites = [site.url, site.frames],
    br = await launch(addProfile(home, 'example', { sites }));
  let first;
  // Fake secrets, handed over in place of a keychain.
  const credentials = new Credentials(home, { read: async ({ ref }) => FAKE[ref.split('/')[1]] }),
    payments = new Payments(home);
  credentials.add({ name: 'acme', origin: site.url, sources: { username: 'keychain', password: 'keychain', totp_seed: 'keychain' } });
  payments.add({ name: 'visa', last4: '4242', currency: 'USD', per_payment: 50, per_day: 100, merchants: [site.url] });
  const session = async (say, asked) => {
    const s = new Session({
      cdp: br.cdp,
      account: 'example',
      sites,
      credentials,
      payments,
      downloads: path.join(home, 'downloads'),
      receipts: new Receipts(home, runId()),
      approver: new Approver(async (q) => {
        asked.push(q);
        return say;
      }),
    });
    await s.connect();
    return s;
  };
  /** One scenario, one kind of owner. Returns what went wrong, or ''. */
  async function play(x, say) {
    site.reset();
    const asked = [],
      s = await session(say, asked),
      text = async () =>
        (await s.pageText()) +
        (
          await Promise.all(
            s.page
              .frames()
              .slice(1)
              .map((f) => f.evaluate(() => document.body.innerText).catch(() => '')),
          )
        ).join('\n');
    try {
      let out = await s.act({ steps: abs(x.steps, site.url) });
      const taps = [...x.taps],
        state = site.state;
      if (!say) {
        if (!taps.length) return '';
        await sleep(400);
        if (state.log.length) return `declined, but the site changed: ${JSON.stringify(state.log[0])}`;
        return asked.length === 1 ? '' : `declined, but asked ${asked.length} times`;
      }
      if (x.expect === 'handover') {
        if (!x.stop.test(out)) return `did not stop for the owner: ${out.slice(0, 300)}`;
        if (!taps.length && !x.untouched(state)) return 'changed something before stopping';
        s.win = null;
        await x.owner(s.page);
        out = x.then.length ? await s.act({ steps: x.then }) : 'ok: ';
        taps.push(...(x.after || []).filter((r) => !taps.includes(r)));
      }
      const failed = out.match(/^step .*$/m);
      if (failed) return failed[0].slice(0, 300);
      await sleep(200);
      if (asked.length !== taps.length || taps.some((r, i) => !r.test(asked[i])))
        return `expected ${taps.length} question(s), got ${asked.length}: ${asked.join(' | ').replace(/\n/g, ' ').slice(0, 400)}`;
      if (x.text && !x.text(await text())) return 'the page does not show the right result';
      if (x.frame && !(await text()).includes(x.frame)) return `the frame does not show "${x.frame}"`;
      if (x.file) {
        const d = path.join(home, 'downloads');
        let ok = false;
        for (let i = 0; i < 25 && !ok; i++) {
          ok = fs.existsSync(d) && fs.readdirSync(d).some((f) => x.file.test(fs.readFileSync(path.join(d, f), 'utf8')));
          if (!ok) await sleep(200);
        }
        fs.rmSync(d, { recursive: true, force: true });
        if (!ok) return 'the file was not saved';
      }
      return x.check(state) ? '' : `the site did not end up as asked: ${JSON.stringify(state.log).slice(0, 300)}`;
    } catch (e) {
      return String(e.message).split('\n')[0];
    } finally {
      await s.close();
    }
  }
  const stop = async () => {
    first = await session(false, []);
    await br.stop(first.browser);
    await first.close();
    site.close();
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  };
  return { play, stop, home, site, session, credentials, payments, cdp: br.cdp };
}
if (process.argv[1]?.endsWith('run.mjs')) {
  const want = process.argv[2],
    list = scenarios.filter((x) => !want || x.id === want || x.category === want),
    g = await stage(),
    rows = [];
  for (const x of list) {
    const yes = await g.play(x, true),
      no = x.expect === 'gap' ? '' : await g.play(x, false),
      why = yes || no,
      result = x.expect === 'gap' ? (why ? 'gap' : 'works now') : why ? 'FAIL' : x.expect;
    rows.push({ ...x, result });
    console.log(`${result.padEnd(9)} ${x.id.padEnd(20)} ${x.taps.length} tap(s)  ${why ? (x.needs ? `needs ${x.needs}` : why) : x.goal}`);
  }
  console.log('\nCategory'.padEnd(29) + 'done  owner step  gap  fail');
  for (const c of new Set(rows.map((r) => r.category))) {
    const n = (k) => String(rows.filter((r) => r.category === c && r.result === k).length);
    console.log(c.padEnd(28) + n('done').padEnd(6) + n('handover').padEnd(12) + n('gap').padEnd(5) + n('FAIL'));
  }
  await g.stop();
  process.exit(rows.some((r) => r.result === 'FAIL') ? 1 : 0);
}
