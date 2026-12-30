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
import { HOURS, bitwardenFields, bitwardenItem, dropSession, keepSession, storeCommand } from '../src/credentials.mjs';
import { savedLogins, storeKit } from '../src/logins.mjs';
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
const kit = await storeKit().catch((e) => die(oneLine(e), 1)), // the local login store: not released, so not in the help either
  store = kit && new kit.LoginStore(home),
  logins = () => savedLogins(home, store);
/** What was done to the login store goes into the record, also when it failed. Never a value. */
function noted(target, done = true) {
  new Receipts(home, runId()).add({ do: 'login store', target, changed: done, done, approval: 'by the user, at the command line' });
}
async function noting(target, f) {
  let r;
  try {
    r = await f();
  } catch (e) {
    noted(target, false);
    throw e;
  }
  noted(target);
  return r;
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
/** A line that is not shown while it is typed. What was pasted beyond the line waits for the next question. */
let ahead = '';
const hidden = (q) =>
  new Promise((ok, no) => {
    const i = process.stdin;
    let v = '';
    process.stderr.write(q);
    i.setRawMode(true);
    i.setEncoding('utf8');
    i.resume();
    const done = (f, x) => {
      i.off('data', on);
      i.setRawMode(false);
      i.pause();
      process.stderr.write('\n');
      f(x);
    };
    const on = (s) => {
      const l = [...s];
      for (const [n, c] of l.entries()) {
        if (c === '\r' || c === '\n') {
          ahead = l.slice(n + 1).join('');
          return done(ok, v);
        }
        if (c === '\u0003' || c === '\u0004') return done(no, new Error('stopped'));
        if (c === '\u007f' || c === '\b') v = [...v].slice(0, -1).join('');
        else if (c >= ' ') v += c;
      }
    };
    i.on('data', on);
    if (ahead) {
      const s = ahead;
      ahead = '';
      on(s);
    }
  });
/** Something only the person may see: on the terminal itself, never on an output that may go to a file or a program. */
function onTerminal(text) {
  let fd;
  try {
    fd = fs.openSync('/dev/tty', 'w');
  } catch {
    die('A passphrase can be made only where it can be shown to you: in a terminal. Nothing was made.', 1);
  }
  try {
    fs.writeSync(fd, text);
  } finally {
    fs.closeSync(fd);
  }
}
const line = async (q) => {
  const r = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await r.question(q)).trim();
  } finally {
    r.close();
  }
};
const needStore = () => store || die('The local login store is not released yet. Logins stay in Bitwarden or your keychain.');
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
    safe = { credentials: await logins(), payments: new Payments(home) };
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
    if (!['yes', 'no'].includes(opt('trust-client', 'no'))) die('--trust-client: yes or no');
    serve({
      session: t.session,
      home,
      ...t.base,
      trustClient: opt('trust-client') === 'yes',
      onClose: () => t.stop().finally(() => process.exit(0)),
    });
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
    for (const c of (await logins()).list())
      console.log(
        `${c.name}\t${c.origin}\t${Object.keys(c.sources).join(', ')}\t${c.confirmed === false ? `not confirmed: look at it with hands login confirm ${c.name}` : c.paused ? 'paused' : c.ask_each_time ? 'asks each time' : 'does not ask'}\tused ${c.use_count}${c.use_limit ? ` of ${c.use_limit}` : ''}`,
      );
  else if (cmd === 'card' && a1 === 'list')
    for (const c of new Payments(home).list())
      console.log(
        `${c.name}\tending ${c.last4}\t${c.per_payment / 100} per payment, ${c.per_day / 100} per day ${c.currency}\t${c.merchants.join(' ')}`,
      );
  else if (cmd === 'login' && a1 === 'pause' && a2) {
    const cr = await logins(),
      kept = cr.get(a2).store,
      r = await cr.pause(a2);
    if (kept) noted(`pause ${a2}${r.final ? '' : ', not final'}`, r.final);
    if (!r.final)
      die(`Paused for now, but this is not final: ${r.why}. Until then it stands only in a small file that a program could delete.`, 1);
    console.log('Paused.');
  } else if (cmd === 'login' && a1 === 'lock') {
    // Each on its own: a damaged store must not leave Bitwarden open, and a bw that does not answer must not leave the store open.
    const said = [];
    let bad = 0;
    try {
      if (store) {
        const clear = await store.lock();
        if (clear === null) {
          bad = 1;
          said.push('the login store is NOT locked: it opens with your system keychain. Lock that, or sign out of this computer');
        } else if (store.exists()) {
          said.push('the login store is locked');
          noted('lock');
        }
        if (clear === false) {
          bad = 1;
          said.push('a remainder of its key may stay in memory until you restart. It opens nothing without the part that was deleted');
        }
      }
    } catch (e) {
      bad = 1;
      said.push(`the login store may NOT be locked: ${oneLine(e)}`);
      try {
        noted('lock', false);
      } catch {}
    }
    dropSession(home);
    const r = spawnSync('bw', ['lock'], { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 15000 });
    if (!r.error && (r.status === 0 || /not logged in/i.test(r.stderr))) said.unshift('Bitwarden is locked');
    else if (r.error?.code === 'ENOENT') said.unshift('Hands has forgotten its Bitwarden session');
    else {
      bad = 1;
      said.unshift('Hands has forgotten its Bitwarden session, but bw did not confirm that it is locked: run bw lock');
    }
    console.log(said.join('; ') + '.');
    process.exitCode = bad;
  } else if (cmd === 'login' && a1 === 'unlock' && a2 === 'local') {
    if (!process.stdin.isTTY) die('Only a person can do this, in a terminal.');
    if (!needStore().exists()) die('There is no login store yet. Make one with: hands login store keychain', 1);
    if (!store.needsPassphrase()) die('Your system keychain opens this login store. There is nothing to unlock.', 0);
    const phrase = await hidden('Passphrase of the login store: ');
    await noting('unlock', () => store.unlock(phrase));
    console.log(`Unlocked for Hands for ${kit.UNLOCK_HOURS} hours. To close it sooner: hands login lock`);
  } else if (cmd === 'login' && a1 === 'unlock') {
    if (!process.stdin.isTTY) die('Only a person can do this, in a terminal.');
    const r = spawnSync('bw', ['unlock', '--raw'], { stdio: ['inherit', 'pipe', 'inherit'], encoding: 'utf8' });
    if (r.error) die('The Bitwarden program (bw) is not installed: https://bitwarden.com/help/cli/', 1);
    if (r.status !== 0) die('Not unlocked. If you are not signed in to Bitwarden here yet, run: bw login', 1);
    keepSession(home, r.stdout.trim());
    console.log(`Unlocked for Hands for ${HOURS} hours. To close it sooner: hands login lock`);
  } else if (['login', 'card'].includes(cmd) && a2) {
    if (!process.stdin.isTTY) die('Only a person can change this, in a terminal.');
    const cr = await logins();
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
    } else if (cmd === 'login' && a1 === 'store') {
      let phrase;
      if (needStore().exists()) die('There is a login store already.', 1);
      if (['passphrase', 'both'].includes(a2)) {
        phrase = await hidden('Choose a passphrase of 16 characters or more, or press Enter for a random one: ');
        if (!phrase) {
          phrase = kit.newPassphrase();
          onTerminal(`\nYour passphrase, shown only now: ${phrase}\nWrite it down before you go on.\n`);
          if ((await hidden('Its last 5 characters, to be sure you have it (not shown): ')).trim() !== phrase.slice(-5))
            die('Not the same. Nothing was made.', 1);
        } else {
          phrase = kit.checkPassphrase(phrase);
          if ((await hidden('Once more: ')).normalize('NFKC') !== phrase) die('Not the same. Nothing was made.', 1);
        }
      }
      await noting(`made, opened with: ${a2}`, () => store.create(a2, phrase));
      console.log(
        `Made. ${a2 === 'keychain' ? 'Your system keychain holds its key.' : 'Open it with: hands login unlock local'}\nIf ${a2 === 'passphrase' ? 'the passphrase' : a2 === 'both' ? 'the passphrase or the keychain entry' : 'the keychain entry'} is lost, the logins cannot be recovered: keep them in your password manager too.`,
      );
    } else if (cmd === 'login' && a1 === 'move' && ['local', 'previous'].includes(opt('to'))) {
      needStore();
      const e = cr.get(a2);
      if (opt('to') === 'previous') {
        await noting(`move ${a2} back`, () => cr.moveBack(a2));
        console.log('Moved back. Hands reads it from its first place again.');
      } else {
        if (e.confirmed === false) die(`First look at it with: hands login confirm ${a2}`, 1);
        const holds = Object.keys(e.sources);
        console.log(`${a2}, for ${e.origin} only. It holds: ${holds.map((k) => k.replace('totp_seed', 'one-time code seed')).join(', ')}`);
        if (!(await ask('Copy it into the login store on this computer?'))) die('Nothing was moved.', 1);
        const seed =
          holds.includes('totp_seed') &&
          (await ask(
            'Copy the seed of the one-time codes too? Then one break of this file gives both. If not, you type the codes yourself.',
          ));
        const got = await noting(`move ${a2} in`, () => cr.moveToStore(a2, { seed, key: e.key }));
        console.log(
          `Moved: ${got.map((k) => k.replace('totp_seed', 'one-time code seed')).join(', ')}. The original was not changed.\nAfter a password change: hands login refresh ${a2}`,
        );
      }
    } else if (cmd === 'login' && a1 === 'refresh') {
      needStore();
      await noting(`refresh ${a2}`, () => cr.refresh(a2));
      console.log('Read again and saved.');
    } else if (cmd === 'login' && a1 === 'add' && opt('to') === 'local') {
      needStore();
      if (cr.list().some((x) => x.name === a2)) die(`login ${a2} exists`, 1);
      const v = {
        username: await line('Username (Enter for none): '),
        password: await hidden('Password (not shown): '),
        totp_seed: await hidden('Seed of the one-time codes (not shown, Enter for none): '),
      };
      await noting(`add ${a2}`, () =>
        store.put(
          {
            name: a2,
            origin: opt('site', ''),
            ask_each_time: opt('ask') !== 'never',
            use_limit: opt('uses') ? Number(opt('uses')) : undefined,
            valid_until: opt('until'),
          },
          Object.fromEntries(Object.entries(v).filter(([, x]) => x)),
        ),
      );
      console.log(`Added for ${opt('site')} only.`);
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
      const add = (x) => (store ? noting(`add ${a2}, read from elsewhere`, () => cr.add(x)) : cr.add(x));
      await add({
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
            await cr.remove(a2);
            die('It could not be saved in the system keychain. Nothing was added.', 1);
          }
        }
      console.log(`Added for ${opt('site')} only.`);
    } else if (cmd === 'login' && a1 === 'confirm') {
      needStore();
      const e = cr.get(a2);
      if (e.confirmed !== false) die('It is confirmed already.', 0);
      console.log(cr.described(a2).join('\n'));
      if (!(await ask('Did you set it up like this, and is it right?'))) die('Not confirmed. It will not be used.', 1);
      await noting(`confirm ${a2}`, () => cr.confirm(a2, e));
      console.log('Confirmed.');
    } else if (cmd === 'login' && a1 === 'resume') {
      if (cr.get(a2).store) await noting(`resume ${a2}`, () => cr.resume(a2));
      else await cr.resume(a2);
      console.log('Resumed.');
    } else if (cmd === 'login' && a1 === 'remove') {
      const { local, store: kept } = cr.get(a2);
      if (kept) await noting(`remove ${a2}`, () => cr.remove(a2));
      else await cr.remove(a2);
      console.log(
        local ? 'Deleted from the login store.' : 'Removed from Hands. The secret itself is still in your keychain or password manager.',
      );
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
