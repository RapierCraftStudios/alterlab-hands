#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { Approver } from '../src/approver.mjs';
import { Receipts } from '../src/receipts.mjs';
import { Session } from '../src/session.mjs';
import { installManifest, loadManifests, validate, Manifest } from '../src/manifest.mjs';
import { addProfile, batch, checkAccount, getProfile, launch, listProfiles, lockProfile, openForUser } from '../src/profiles.mjs';
import { Credentials, HOURS, bitwardenFields, bitwardenItem, dropSession, keepSession, storeCommand } from '../src/credentials.mjs';
import { Payments } from '../src/payments.mjs';
import { spawnSync } from 'node:child_process';
import { handover, replay } from '../src/tasks.mjs';
import { serve } from '../src/server.mjs';
import { oneLine, runId } from '../src/util.mjs';
const argv = process.argv.slice(2),
  opts = {},
  pos = [];
for (let i = 0; i < argv.length; i++) {
  if (argv[i].startsWith('--')) {
    const k = argv[i].slice(2),
      v = argv[++i];
    if (v === undefined) die(`--${k} needs a value`);
    (opts[k] ??= []).push(v);
  } else pos.push(argv[i]);
}
const opt = (k, d) => opts[k]?.at(-1) ?? d,
  home = opt('home', path.join(os.homedir(), '.hands')),
  [cmd, a1, a2] = pos;
function die(m, code = 2) {
  console.error(m);
  process.exit(code);
}
const HELP = `hands mcp --profile NAME | --cdp URL        MCP server for your AI tool: observe, act, save, run
hands run TASK --profile NAME | --cdp URL [--input k=v]   rerun a saved task, no model
hands batch FILE.json [--parallel 3]        [{"profile","task","inputs"}, ...]
hands profile add NAME --site https://shop.example [--whoami URL --shows TEXT] [--links ask]
hands profile open NAME | profile list      open it once and sign in yourself
hands site check FILE | add FILE | list     what Hands may do on a site
hands login unlock | lock                   open Bitwarden for Hands for 8 hours, or close it
hands login add NAME --site https://shop.example [--item ITEM] [--ask never] [--uses N] [--until DATE]
                                            ITEM: name or id in Bitwarden (default: NAME)
    without Bitwarden: --username FROM --password FROM --code FROM, where FROM is keychain, op=op://vault/item/field or pass=PATH
hands login list | pause NAME | resume NAME | remove NAME
hands card add NAME --last4 4242 --currency USD --per-payment 50 --per-day 100 --shop https://shop.example
hands card list                             limits for cards your shops already hold
hands receipt share FILE [--run RUN]        a signed copy that others can check
hands receipt check FILE                    is this copy unchanged, and which key signed it
hands receipt [RUN]                         what was done, as markdown
Writes ask you first, except payments inside limits you set. With nobody to ask, they do not run.`;
// Questions in the terminal. No terminal means nobody can answer.
const ask =
  process.stdin.isTTY && cmd !== 'mcp'
    ? async (q) => {
        const r = readline.createInterface({ input: process.stdin, output: process.stderr });
        try {
          return /^y(es)?$/i.test((await r.question(`\n${q} [y/N] `)).trim());
        } finally {
          r.close();
        }
      }
    : null;
const pairs = () =>
  Object.fromEntries(
    (opts.input || []).map((x) => {
      const i = x.indexOf('=');
      if (i < 1) die('--input needs key=value');
      return [x.slice(0, i), x.slice(i + 1)];
    }),
  );
async function target() {
  const manifests = loadManifests(home),
    receipts = new Receipts(home, runId()),
    approver = new Approver(ask),
    base = { approver, receipts, manifests },
    safe = { credentials: new Credentials(home), payments: new Payments(home) };
  if (!opt('profile'))
    return {
      base,
      session: opt('cdp') ? new Session({ ...base, ...safe, cdp: opt('cdp'), replaying: cmd === 'run' }) : null,
      stop: async () => {},
    };
  const p = getProfile(home, opt('profile')),
    unlock = lockProfile(p);
  process.on('exit', unlock);
  const b = await launch(p),
    session = new Session({ ...base, ...safe, cdp: b.cdp, account: p.name, sites: p.sites, links: p.links, replaying: cmd === 'run' });
  await session.connect();
  const stop = async () => {
    await b.stop(session.browser);
    await session.close();
    unlock();
  };
  try {
    await checkAccount(session, p);
  } catch (e) {
    await stop();
    throw e;
  }
  return { base, session, stop };
}
try {
  if (cmd === 'mcp') {
    const t = await target();
    serve({ session: t.session, home, ...t.base, onClose: () => t.stop().finally(() => process.exit(0)) });
  } else if (cmd === 'run' && a1) {
    const t = await target();
    if (!t.session) die('needs --profile or --cdp');
    const t0 = Date.now();
    await t.session.connect();
    let r;
    try {
      r = await replay(t.session, home, a1, pairs());
    } finally {
      await t.stop();
    }
    console.log(JSON.stringify({ ...r, handover: handover(r) || undefined, ms: Date.now() - t0, run: t.base.receipts.run }));
    process.exit(r.ok ? 0 : r.fallback ? 3 : 4);
  } else if (cmd === 'batch' && a1) {
    const jobs = JSON.parse(fs.readFileSync(a1, 'utf8')),
      receipts = new Receipts(home, runId()),
      r = await batch({
        home,
        jobs,
        parallel: Number(opt('parallel', 3)) || 3,
        approver: new Approver(ask),
        receipts,
        manifests: loadManifests(home),
      });
    for (const x of r) console.log(JSON.stringify({ ...x, handover: handover(x) || undefined }));
    process.exit(r.every((x) => x.ok) ? 0 : 3);
  } else if (cmd === 'profile' && a1 === 'add' && a2) {
    addProfile(home, a2, {
      sites: opts.site,
      whoami: opt('whoami') ? { url: opt('whoami'), text: opt('shows') } : undefined,
      links: opt('links'),
    });
    console.log(`Added. Now run: hands profile open ${a2}, sign in, and close the window.`);
  } else if (cmd === 'profile' && a1 === 'open' && a2) {
    openForUser(getProfile(home, a2));
    console.log('Sign in in the window that opened, then close it.');
  } else if (cmd === 'profile' && a1 === 'list') for (const p of listProfiles(home)) console.log(`${p.name}\t${p.sites.join(' ')}`);
  else if (cmd === 'site' && ['check', 'add'].includes(a1) && a2) {
    const m = JSON.parse(fs.readFileSync(a2, 'utf8')),
      e = validate(m);
    if (e.length) die('Not valid:\n- ' + e.join('\n- '), 1);
    console.log(`${m.site}: ${new Manifest(m).summary()}`);
    if (a1 === 'add') console.log('Saved to ' + installManifest(home, m));
  } else if (cmd === 'site' && a1 === 'list') for (const m of loadManifests(home)) console.log(`${m.site}\t${m.summary()}`);
  else if (cmd === 'login' && a1 === 'list')
    for (const c of new Credentials(home).list())
      console.log(
        `${c.name}\t${c.origin}\t${Object.keys(c.sources).join(', ')}\t${c.paused ? 'paused' : c.ask_each_time ? 'asks each time' : 'does not ask'}\tused ${c.use_count}${c.use_limit ? ` of ${c.use_limit}` : ''}`,
      );
  else if (cmd === 'card' && a1 === 'list')
    for (const c of new Payments(home).list())
      console.log(
        `${c.name}\tending ${c.last4}\t${c.per_payment / 100} per payment, ${c.per_day / 100} per day ${c.currency}\t${c.merchants.join(' ')}`,
      );
  else if (cmd === 'login' && a1 === 'pause' && a2) {
    new Credentials(home).set(a2, { paused: true });
    console.log('Paused.');
  } else if (cmd === 'login' && a1 === 'lock') {
    dropSession(home);
    spawnSync('bw', ['lock'], { stdio: 'ignore' });
    console.log('Bitwarden is locked.');
  } else if (cmd === 'login' && a1 === 'unlock') {
    if (!process.stdin.isTTY) die('Only a person can do this, in a terminal.');
    const r = spawnSync('bw', ['unlock', '--raw'], { stdio: ['inherit', 'pipe', 'inherit'], encoding: 'utf8' });
    if (r.error) die('The Bitwarden program (bw) is not installed: https://bitwarden.com/help/cli/', 1);
    if (r.status !== 0) die('Not unlocked. If you are not signed in to Bitwarden here yet, run: bw login', 1);
    keepSession(home, r.stdout.trim());
    console.log(`Unlocked for Hands for ${HOURS} hours. To close it sooner: hands login lock`);
  } else if (['login', 'card'].includes(cmd) && a2) {
    if (!process.stdin.isTTY) die('Only a person can change this, in a terminal.');
    const cr = new Credentials(home);
    if (cmd === 'card' && a1 === 'add') {
      new Payments(home).add({
        name: a2,
        last4: opt('last4'),
        currency: opt('currency'),
        per_payment: Number(opt('per-payment')),
        per_day: Number(opt('per-day')),
        merchants: opts.shop,
      });
      console.log('Added. Payments inside these limits will not ask. Set a limit at your bank too.');
    } else if (cmd === 'login' && a1 === 'add') {
      const from = { username: opt('username'), password: opt('password'), totp_seed: opt('code') },
        sources = Object.fromEntries(Object.entries(from).filter(([, v]) => v));
      if (!Object.keys(sources).length) {
        let it;
        try {
          it = await bitwardenItem(opt('item', a2), { home });
        } catch (e) {
          die(`${oneLine(e)}\nWithout Bitwarden, use your system keychain: add --username keychain --password keychain`, 1);
        }
        for (const k of Object.keys(bitwardenFields(it, opt('site', '')))) sources[k] = `bitwarden=${it.id}`;
      }
      cr.add({
        name: a2,
        origin: opt('site', ''),
        sources,
        ask_each_time: opt('ask') !== 'never',
        use_limit: opt('uses') ? Number(opt('uses')) : undefined,
        valid_until: opt('until'),
      });
      for (const [kind, v] of Object.entries(sources))
        if (v === 'keychain') {
          const c = storeCommand(a2, kind);
          console.log(`Enter the ${kind === 'totp_seed' ? 'one-time code seed' : kind}. Your system keychain asks for it, not Hands.`);
          if (!c || spawnSync(c[0], c[1], { stdio: 'inherit' }).status !== 0) {
            cr.remove(a2);
            die('It could not be saved in the system keychain. Nothing was added.', 1);
          }
        }
      console.log(`Added for ${opt('site')} only.`);
    } else if (cmd === 'login' && a1 === 'resume') {
      cr.set(a2, { paused: false });
      console.log('Resumed.');
    } else if (cmd === 'login' && a1 === 'remove') {
      cr.remove(a2);
      console.log('Removed from Hands. The secret itself is still in your keychain or password manager.');
    } else die(HELP);
  } else if (cmd === 'receipt' && a1 === 'share' && a2) {
    fs.writeFileSync(a2, JSON.stringify(new Receipts(home, 'share').share(opt('run', 'last')), null, 1), { flag: 'wx', mode: 0o600 });
    console.log(`Written to ${a2}. It names the accounts, pages and actions of that run.`);
  } else if (cmd === 'receipt' && a1 === 'check' && a2) {
    let f = null;
    try {
      f = JSON.parse(fs.readFileSync(a2, 'utf8'));
    } catch {}
    const r = Receipts.check(f);
    if (!r.ok) die(`NOT valid: ${r.why}`, 1);
    console.log(`Unchanged. ${r.entries} entries, run ${r.run}.\nSigned with key ${r.fingerprint}: ask the sender if that is theirs.`);
  } else if (cmd === 'receipt') console.log(Receipts.markdown(home, a1 || 'last'));
  else die(HELP, cmd ? 2 : 0);
} catch (e) {
  die(oneLine(e), 1);
}
