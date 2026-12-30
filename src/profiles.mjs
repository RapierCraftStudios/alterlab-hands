// SPDX-License-Identifier: Apache-2.0
// Named accounts. Each has its own Chrome profile folder; the user opens it once and signs in themselves.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Stop, oneLine, originOf, sleep, sq } from './util.mjs';
import { Hatch } from './cdp.mjs';
import { Session } from './session.mjs';
import { savedLogins } from './logins.mjs';
import { Payments } from './payments.mjs';
import { replay } from './tasks.mjs';
const dir = (home, n) => {
  if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(n)) throw new Error('profile name: lowercase letters, digits, dashes');
  return path.join(home, 'profiles', n);
};
const chrome = (d) => path.join(d, 'chrome');
export function addProfile(home, name, { sites, whoami, links }) {
  if (links !== undefined && links !== 'ask') throw new Error('links: only "ask"');
  if (!sites?.length) throw new Error('a profile needs at least one --site: it is only ever used there');
  for (const s of sites) if (!/^https?:/.test(s) || originOf(s) !== s) throw new Error(`not an origin: ${s}`);
  if (whoami && (!sites.includes(originOf(whoami.url)) || !whoami.text))
    throw new Error('whoami: needs a page on one of the sites and the text that shows which account it is');
  const d = dir(home, name);
  if (fs.existsSync(path.join(d, 'profile.json'))) throw new Error(`profile ${name} exists`);
  fs.mkdirSync(chrome(d), { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(d, 'profile.json'), JSON.stringify({ name, sites, whoami, links }, null, 1), { mode: 0o600 });
  return getProfile(home, name);
}
export function getProfile(home, name) {
  const d = dir(home, name),
    f = path.join(d, 'profile.json');
  if (!fs.existsSync(f)) throw new Error(`no profile named ${name}`);
  return { ...JSON.parse(fs.readFileSync(f, 'utf8')), dir: d };
}
export const listProfiles = (home) => {
  const d = path.join(home, 'profiles');
  return fs.existsSync(d)
    ? fs
        .readdirSync(d)
        .filter((n) => fs.existsSync(path.join(d, n, 'profile.json')))
        .map((n) => getProfile(home, n))
    : [];
};

export function findChrome() {
  if (process.env.HANDS_CHROME) return process.env.HANDS_CHROME;
  const c =
    process.platform === 'darwin'
      ? ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']
      : process.platform === 'win32'
        ? ['PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA'].map((k) =>
            path.join(process.env[k] || '', 'Google/Chrome/Application/chrome.exe'),
          )
        : (process.env.PATH || '')
            .split(':')
            .flatMap((p) => ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser'].map((n) => path.join(p, n)));
  const f = c.find((x) => fs.existsSync(x));
  if (!f) throw new Error('Chrome not found: set HANDS_CHROME to its path');
  return f;
}
/** Chrome's own setting "Preload pages" is off in Hands' profiles. A page can ask Chrome to connect to an address early, and Chrome gives no
 *  way to hold that until a new tab is guarded. It is read when Chrome starts. */
const early = (p) => {
  const d = chrome(p.dir),
    all = (fs.existsSync(d) ? fs.readdirSync(d) : []).map((x) => path.join(d, x, 'Preferences')).filter((f) => fs.existsSync(f)),
    first = path.join(d, 'Default', 'Preferences');
  return all.includes(first) ? all : [first, ...all];
};
const OFF = 2;
function noEarly(p) {
  for (const f of early(p)) {
    let s = {};
    if (fs.existsSync(f))
      try {
        s = JSON.parse(fs.readFileSync(f, 'utf8'));
      } catch {
        throw new Error(`the Chrome settings of account ${p.name} could not be read: ${f}`);
      }
    if (s.net?.network_prediction_options === OFF) continue;
    s.net = { ...s.net, network_prediction_options: OFF };
    fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
    fs.writeFileSync(f + '.hands', JSON.stringify(s), { mode: 0o600 });
    fs.renameSync(f + '.hands', f);
  }
}
const isOff = (p) =>
  early(p).every((f) => {
    try {
      return JSON.parse(fs.readFileSync(f, 'utf8')).net?.network_prediction_options === OFF;
    } catch {
      return false;
    }
  });
// Plain Chrome: no flags that hide or change anything.
const args = (p, extra) => [
  `--user-data-dir=${chrome(p.dir)}`,
  '--no-first-run',
  '--no-default-browser-check',
  '--window-size=1366,900',
  ...extra,
];
/** For the user to sign in: an ordinary window that Hands is not connected to. */
export function openForUser(p) {
  noEarly(p);
  const c = spawn(findChrome(), args(p, p.sites), { stdio: 'ignore', detached: true });
  c.unref();
  return c.pid;
}

/** One task at a time per account, across processes. */
export function lockProfile(p) {
  const f = path.join(p.dir, 'in-use');
  for (let i = 0; i < 2; i++) {
    try {
      fs.writeFileSync(f, String(process.pid), { flag: 'wx' });
      return () => {
        try {
          if (fs.readFileSync(f, 'utf8') === String(process.pid)) fs.unlinkSync(f);
        } catch {}
      };
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
    const pid = Number(fs.readFileSync(f, 'utf8'));
    let alive = pid === process.pid;
    if (pid && !alive)
      try {
        process.kill(pid, 0);
        alive = true;
      } catch (e) {
        alive = e.code === 'EPERM';
      }
    if (alive) break;
    fs.unlinkSync(f);
  }
  throw new Error(`account ${p.name} is already in use by another task`);
}
/** The running Chrome of this very profile, or null. The id in the file must match, so a reused port cannot lead into another account. */
async function running(p) {
  try {
    const [port, ws] = fs
      .readFileSync(path.join(chrome(p.dir), 'DevToolsActivePort'), 'utf8')
      .trim()
      .split('\n');
    const r = await (await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(2000) })).json();
    return new URL(r.webSocketDebuggerUrl).pathname === ws ? `ws://127.0.0.1:${port}${ws}` : null;
  } catch {
    return null;
  }
}
export async function launch(p, { timeout = 30000 } = {}) {
  const up = await running(p);
  if (up) {
    if (!isOff(p)) throw new Error(`"Preload pages" is on in Chrome for account ${p.name}. Close its window, and Hands turns it off.`);
    return { cdp: up, stop: async () => {} }; // the user's own window: leave it open
  }
  noEarly(p);
  fs.rmSync(path.join(chrome(p.dir), 'DevToolsActivePort'), { force: true });
  const c = spawn(findChrome(), args(p, ['--remote-debugging-port=0', 'about:blank']), { stdio: 'ignore' });
  let gone = false,
    fail = '';
  c.on('exit', () => {
    gone = true;
  });
  c.on('error', (e) => {
    gone = true;
    fail = oneLine(e);
  });
  const stop = async (b) => {
    if (b)
      await Hatch.browser(b)
        .then((h) => h.send('Browser.close'))
        .catch(() => {});
    for (let i = 0; i < 50 && !gone; i++) await sleep(100);
    if (!gone) c.kill();
  };
  for (const end = Date.now() + timeout; Date.now() < end; await sleep(100)) {
    const u = await running(p);
    if (u) return { cdp: u, pid: c.pid, stop };
    if (gone) break;
  }
  if (!gone) c.kill();
  throw new Error(fail || `Chrome for account ${p.name} did not start. If its window is open, close it first.`);
}
/** Is the expected account signed in? Checked before every task, so a write cannot land in the wrong account. */
export async function checkAccount(session, p) {
  if (!p.whoami) return;
  await session.connect();
  await session.page.goto(p.whoami.url, { waitUntil: 'domcontentloaded', timeout: 60000 });
  await session.settle(8000);
  await session.stopAtChallenge();
  if (!sq(await session.pageText()).includes(p.whoami.text))
    throw new Stop(
      `stopped: "${p.whoami.text}" is not shown on ${p.whoami.url}. Account ${p.name} is signed out, or another account is signed in. Run: hands profile open ${p.name}`,
    );
}
/** One saved task in one account, start to finish. */
export async function runInProfile({ home, profile, task, inputs, approver, receipts, manifests, place, vouched = true }) {
  const t0 = Date.now();
  let unlock, br, s;
  const out = (r) => ({ profile, task, ...r, ms: Date.now() - t0 });
  try {
    const p = getProfile(home, profile);
    unlock = lockProfile(p);
    br = await launch(p);
    s = new Session({
      cdp: br.cdp,
      approver,
      receipts,
      manifests,
      account: p.name,
      sites: p.sites,
      links: p.links,
      credentials: await savedLogins(home),
      vouched,
      payments: new Payments(home),
      replaying: true,
    });
    await s.connect();
    if (place !== undefined && br.pid) await s.page.__hatch.place(place).catch(() => {});
    await checkAccount(s, p);
    return out(await replay(s, home, task, inputs));
  } catch (e) {
    return out({ ok: false, fallback: !(e instanceof Stop), at: 0, of: 0, reason: oneLine(e), done: [] });
  } finally {
    await br?.stop(s?.browser);
    await s?.close();
    unlock?.();
  }
}
/** At most n at once, results in the order given. */
export async function pool(items, n, fn) {
  const out = Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.max(1, Math.min(n, items.length)) }, async () => {
      while (i < items.length) {
        const k = i++;
        out[k] = await fn(items[k], k);
      }
    }),
  );
  return out;
}
/** Several accounts at once. Two accounts on the same site in one batch are refused: this is not for looking like several people. */
export function checkBatch(home, jobs) {
  if (!Array.isArray(jobs) || !jobs.length) throw new Error('jobs: a list of {profile, task, inputs}');
  const owner = new Map();
  for (const j of jobs)
    for (const s of getProfile(home, j.profile).sites) {
      const o = owner.get(s);
      if (o && o !== j.profile)
        throw new Error(`accounts ${o} and ${j.profile} are both for ${s}: Hands does not run several accounts on one site in one batch`);
      owner.set(s, j.profile);
    }
}
export async function batch({ home, jobs, parallel = 3, run = runInProfile, ...rest }) {
  checkBatch(home, jobs);
  const queues = [...jobs.reduce((m, j, i) => m.set(j.profile, [...(m.get(j.profile) || []), { ...j, i }]), new Map()).values()],
    out = [];
  await pool(queues, parallel, async (q, k) => {
    for (const { i, ...j } of q) out[i] = await run({ home, ...j, ...rest, place: k });
  });
  return out; // one queue per account: never two tasks in one account
}
