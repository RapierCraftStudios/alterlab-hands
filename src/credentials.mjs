// SPDX-License-Identifier: Apache-2.0
// Saved logins, by reference. This file stores no secret: only where a secret lives and where it may be used. The secret stays in
// Bitwarden (the default), the system keychain or another password manager. It is read at the moment of typing, and goes to the page only.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { Stop, hash, originOf } from './util.mjs';
export const KINDS = ['username', 'password', 'totp_seed'];
export const NAME = /^[a-z0-9][a-z0-9-]{0,40}$/;
const local = (o) => /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(o),
  fileOf = (home) => path.join(home, 'credentials.json');

// ----- where a secret comes from. No shell, and nothing the program prints is ever repeated in an error. -----
const PROGRAMS = {
  op: (ref) => ['op', ['read', '--no-newline', ref]],
  pass: (ref) => ['pass', ['show', ref]],
  keychain: (ref) => {
    const [name, kind] = ref.split('/');
    if (process.platform === 'darwin') return ['security', ['find-generic-password', '-s', `hands:${name}`, '-a', kind, '-w']];
    if (process.platform === 'linux') return ['secret-tool', ['lookup', 'service', 'hands', 'name', name, 'kind', kind]];
    throw new Error('the system keychain is not supported here: use a password manager');
  },
};
const REF = {
  op: /^op:\/\/[^\n]{3,300}$/,
  pass: /^[\w@.][\w@. /-]{0,200}$/,
  bitwarden: /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i,
  keychain: /^[a-z0-9-]+\/(username|password|totp_seed)$/,
};
export function checkSource(s) {
  const i = String(s).indexOf('='),
    via = s.slice(0, i),
    ref = s.slice(i + 1);
  if (!Object.hasOwn(REF, via) || !REF[via].test(ref))
    throw new Error('not a known place for a secret: use Bitwarden (--item), keychain, op=op://vault/item/field or pass=PATH');
  return { via, ref };
}
// ----- Bitwarden, through its own command line program. Hands never sees the master password: "hands login unlock" lets bw ask for it. -----
/** The unlocked session, kept for 8 hours in memory-backed storage where the system has it, readable by this user only. */
const sessionFile = (home) =>
  path.join(
    process.env.XDG_RUNTIME_DIR && fs.existsSync(process.env.XDG_RUNTIME_DIR) ? process.env.XDG_RUNTIME_DIR : home,
    'hands-bitwarden-session',
  );
export const HOURS = 8;
export function keepSession(home, key) {
  if (!/^[A-Za-z0-9+/=]{20,}$/.test(key)) throw new Error('Bitwarden did not give a session');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const f = sessionFile(home);
  fs.rmSync(f, { force: true });
  fs.writeFileSync(f, key, { mode: 0o600, flag: 'wx' });
}
export const dropSession = (home) => fs.rmSync(sessionFile(home), { force: true });
function session(home) {
  if (process.env.BW_SESSION) return process.env.BW_SESSION;
  const f = sessionFile(home);
  try {
    if (Date.now() - fs.statSync(f).mtimeMs < HOURS * 36e5) return fs.readFileSync(f, 'utf8');
    dropSession(home);
  } catch {}
  throw new Error('Bitwarden is locked. The user can unlock it with: hands login unlock');
}
/** One item, by id or by its exact name. The session goes in the environment, not on the command line, where other users could see it. */
export async function bitwardenItem(ref, { home = os.homedir(), run = execFile } = {}) {
  if (/^-/.test(ref) || !ref) throw new Error('not a Bitwarden item');
  const env = { ...process.env, BW_SESSION: session(home) };
  const call = (args) =>
    new Promise((ok, no) =>
      run(
        'bw',
        [...args, '--nointeraction'],
        { env, timeout: 60000, maxBuffer: 5e7, encoding: 'utf8', windowsHide: true, shell: false },
        (e, out, err) => {
          if (e)
            return no(
              new Error(
                e.code === 'ENOENT'
                  ? 'the Bitwarden program (bw) is not installed'
                  : /locked|not logged in|decrypt/i.test(String(err))
                    ? 'Bitwarden is locked. The user can unlock it with: hands login unlock'
                    : /not found/i.test(String(err))
                      ? 'Bitwarden has no such item'
                      : 'Bitwarden did not answer',
              ),
            );
          try {
            ok(JSON.parse(out));
          } catch {
            no(new Error('Bitwarden gave an unreadable answer'));
          }
        },
      ),
    );
  if (REF.bitwarden.test(ref)) return call(['get', 'item', ref]);
  const hits = (await call(['list', 'items', '--search', ref])).filter((i) => i.type === 1 && i.name === ref);
  if (hits.length !== 1)
    throw new Error(
      hits.length ? `Bitwarden has ${hits.length} logins with that name: use the item id` : 'Bitwarden has no login with that exact name',
    );
  return hits[0];
}
/** The item must itself be for this site: one of its addresses has the same scheme, host and port. */
export function bitwardenFields(item, origin) {
  const l = item?.login;
  if (!l) throw new Error('that Bitwarden item is not a login');
  if (item.reprompt === 1) throw new Error('Bitwarden asks for the master password before this item is used, so the user has to enter it');
  if (!(l.uris || []).some((u) => u.uri && originOf(/^[a-z][\w+.-]*:\/\//i.test(u.uri) ? u.uri : 'https://' + u.uri) === origin))
    throw new Error(`that Bitwarden item is not for ${origin}: add this address to the item first`);
  return Object.fromEntries(
    [
      ['username', l.username],
      ['password', l.password],
      ['totp_seed', l.totp],
    ].filter(([, v]) => v),
  );
}
export async function readSecret({ via, ref }, { run = execFile, kind, origin, home } = {}) {
  if (via === 'bitwarden') {
    const v = bitwardenFields(await bitwardenItem(ref, { home, run }), origin)[kind];
    if (!v) throw new Error('the Bitwarden item no longer holds that');
    if (kind === 'totp_seed' && /^steam:/i.test(v)) throw new Error('Steam codes are not supported');
    return v;
  }
  const [cmd, args] = PROGRAMS[via](ref);
  return new Promise((ok, no) =>
    run(cmd, args, { timeout: 60000, maxBuffer: 65536, encoding: 'utf8', windowsHide: true }, (e, out) => {
      const v = String(out ?? '').split(/\r?\n/)[0];
      if (e || !v)
        return no(new Error(e?.code === 'ENOENT' ? `${cmd} is not installed` : `${cmd} did not give the secret: is it unlocked?`));
      ok(v);
    }),
  );
}
/** The command that saves a secret. The keychain program asks for it itself, so it never passes through Hands. */
export const storeCommand = (name, kind) =>
  process.platform === 'darwin'
    ? ['security', ['add-generic-password', '-U', '-s', `hands:${name}`, '-a', kind, '-w']]
    : process.platform === 'linux'
      ? ['secret-tool', ['store', '--label', `Hands ${name} ${kind}`, 'service', 'hands', 'name', name, 'kind', kind]]
      : null;

// ----- one-time codes (RFC 6238) -----
export function seedBytes(seed) {
  const s = String(seed).replace(/[\s-]/g, '').toUpperCase().replace(/=+$/, '');
  if (!/^[A-Z2-7]+$/.test(s)) throw new Error('the one-time code seed is not valid');
  let bits = 0,
    n = 0;
  const out = [];
  for (const c of s) {
    n = (n << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((n >> bits) & 255);
      n &= (1 << bits) - 1;
    }
  }
  if (out.length < 10) throw new Error('the one-time code seed is too short');
  return Buffer.from(out);
}
export function totp(seed, at = Date.now(), { digits = 6, period = 30, algo = 'sha1' } = {}) {
  if (/^otpauth:/i.test(seed)) {
    const u = new URL(seed);
    if (u.hostname !== 'totp') throw new Error('only time-based codes are supported');
    const q = u.searchParams;
    digits = Number(q.get('digits') || digits);
    period = Number(q.get('period') || period);
    algo = (q.get('algorithm') || algo).toLowerCase();
    seed = q.get('secret') || '';
    if (![6, 7, 8].includes(digits) || !(period >= 15 && period <= 120) || !['sha1', 'sha256', 'sha512'].includes(algo))
      throw new Error('the one-time code seed is not valid');
  }
  const c = Buffer.alloc(8);
  c.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / period)));
  const h = crypto.createHmac(algo, seedBytes(seed)).update(c).digest(),
    o = h.at(-1) & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
}

// ----- the list -----
/** Exact origin: scheme, full host name and port. No subdomains, no "contains", and http only on this computer. */
export function checkOrigin(o) {
  if (originOf(o) !== o) throw new Error(`not an origin: ${o}. Write it like https://shop.example`);
  if (!o.startsWith('https:') && !local(o)) throw new Error('a saved login needs an https address');
  return o;
}
/** Outside the folder of the logins, so that somebody who can change that folder cannot take it back: there has been a login store here. */
const markOf = (home) =>
  path.join(
    os.homedir(),
    '.local',
    'state',
    'alterlab-hands',
    'stores',
    hash(fs.existsSync(home) ? fs.realpathSync(home) : path.resolve(home)),
  );
const there = (f) => {
  try {
    return !!fs.lstatSync(f, { throwIfNoEntry: false });
  } catch {
    return true; // not certain, so the old list does not count
  }
};
export function enroll(home) {
  const f = markOf(home);
  fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
  const fd = fs.openSync(f, 'a', 0o600);
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
export const enrolled = (home) => there(path.join(home, 'logins.json')) || there(markOf(home));
const keyOf = ({ use_count, paused, ...e }) => hash(JSON.stringify(e));
export class Credentials {
  /** store: the local login store (see store.mjs), only when it is switched on. */
  constructor(home, { read = (s, o) => readSecret(s, { ...o, home }), now = Date.now, store = null } = {}) {
    this.home = home;
    this.file = fileOf(home);
    this.read = read;
    this.now = now;
    this.store = store;
    this.storeProblem = '';
  }
  /** Every login. Once there is, or has been, a local store, its proven file is the only list that counts: an entry in the old list, which anyone who can
   *  write to this folder can change, is shown to the user as not confirmed and is never used. */
  list() {
    let mine = [];
    this.storeProblem = '';
    try {
      mine = this.store?.list() || [];
    } catch (e) {
      this.storeProblem = e.message;
    }
    const strict = !!this.store || enrolled(this.home);
    return [
      ...mine,
      ...this.#others()
        .filter((x) => !mine.some((y) => y.name === x.name))
        .map((x) => (strict ? { ...x, confirmed: false } : x)),
    ];
  }
  #others() {
    return fs.existsSync(this.file) ? JSON.parse(fs.readFileSync(this.file, 'utf8')) : [];
  }
  /** One change of the old list at a time, also between programs: read, change and write with nothing in between. */
  #locked(fn) {
    fs.mkdirSync(this.home, { recursive: true, mode: 0o700 });
    const l = this.file + '.lock',
      end = Date.now() + 5000;
    for (;;) {
      try {
        fs.writeFileSync(l, String(process.pid), { flag: 'wx', mode: 0o600 });
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        // Never taken over by force: two programs doing that at once could both go on.
        if (Date.now() > end) throw new Error(`the list of saved logins is locked by another program. If none is running, delete ${l}`);
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      }
    }
    try {
      return fn();
    } finally {
      fs.rmSync(l, { force: true });
    }
  }
  #write(l) {
    fs.mkdirSync(this.home, { recursive: true, mode: 0o700 });
    const t = `${this.file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}`; // a new file, never one that is there already
    try {
      fs.writeFileSync(t, JSON.stringify(l, null, 1), { mode: 0o600, flag: 'wx' });
      fs.renameSync(t, this.file);
    } catch (e) {
      fs.rmSync(t, { force: true });
      throw e;
    }
  }
  #forget(name) {
    if (!this.#others().some((x) => x.name === name)) return;
    this.#locked(() => this.#write(this.#others().filter((x) => x.name !== name)));
  }
  get(name) {
    const e = this.list().find((x) => x.name === name);
    if (!e && this.storeProblem) throw new Stop(`stopped: ${this.storeProblem}.`);
    if (!e) throw new Stop(`stopped: no saved login named "${String(name).slice(0, 40)}". The user can add one with: hands login add`);
    return e;
  }
  /** With a local store this is asynchronous, as is everything that changes a login there. */
  add({ name, origin, sources, ask_each_time = true, use_limit, valid_until }) {
    if (!NAME.test(name || '')) throw new Error('login name: lowercase letters, digits, dashes');
    checkOrigin(origin);
    const taken = () => {
      if (this.list().some((x) => x.name === name)) throw new Error(`login ${name} exists`);
    };
    taken();
    if (!Object.keys(sources || {}).length || Object.keys(sources).some((k) => !KINDS.includes(k)))
      throw new Error(`a login holds: ${KINDS.join(', ')}`);
    const src = Object.fromEntries(
      Object.entries(sources).map(([k, s]) => [k, checkSource(s === 'keychain' ? `keychain=${name}/${k}` : s)]),
    );
    if (use_limit !== undefined && !(Number.isInteger(use_limit) && use_limit > 0)) throw new Error('use limit: a whole number above 0');
    if (valid_until !== undefined && !(Date.parse(valid_until) > 0)) throw new Error('valid until: a date');
    // id: a login that is removed and added again is another one, even if all the rest is the same.
    const e = {
      id: crypto.randomUUID(),
      name,
      origin,
      sources: src,
      ask_each_time: ask_each_time !== false,
      use_limit,
      valid_until,
      use_count: 0,
      paused: false,
    };
    if (this.store) return this.store.refer(e, src).then(() => e);
    this.#locked(() => {
      taken();
      this.#write([...this.#others(), e]);
    });
    return e;
  }
  set(name, change) {
    if (this.get(name).store) throw new Error(`login ${name} is in the login store`);
    const more = change.paused ? { rev: crypto.randomUUID() } : {}; // a pause ends an approval for good, also when it is lifted again
    this.#locked(() => {
      this.get(name);
      this.#write(this.#others().map((x) => (x.name === name ? { ...x, ...change, ...more } : x)));
    });
  }
  /** Resolves to {final}: see store.mjs. */
  async pause(name) {
    if (this.get(name).store) return this.store.pause(name);
    this.set(name, { paused: true });
    return { final: true };
  }
  async resume(name) {
    if (this.get(name).store) await this.store.resume(name);
    else this.set(name, { paused: false });
  }
  remove(name) {
    if (this.get(name).store) return this.store.remove(name).then(() => this.#forget(name));
    this.#forget(name);
  }
  /** An entry of the old list, for the user to look at: everything it says, whole and exact. A sign that cannot be seen, or that looks like
   *  another, is written as its number. */
  described(name) {
    const e = this.get(name),
      exact = (x) => JSON.stringify(x).replace(/[^\x20-\x7e]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
    if (!NAME.test(e.name)) throw new Error('that is not the name of a login');
    checkOrigin(e.origin);
    const kinds = Object.entries(e.sources || {});
    if (!kinds.length || kinds.some(([k]) => !KINDS.includes(k))) throw new Error(`a login holds: ${KINDS.join(', ')}`);
    for (const [, s] of kinds) checkSource(`${s?.via}=${s?.ref}`);
    if (e.use_limit != null && !(Number.isInteger(e.use_limit) && e.use_limit > 0)) throw new Error('its use limit is not a number');
    if (e.valid_until != null && !(Date.parse(e.valid_until) > 0)) throw new Error('its end is not a date');
    return [
      `login: ${e.name}`,
      `only for: ${exact(e.origin)}`,
      e.ask_each_time === false ? 'used WITHOUT asking you' : 'asks you each time',
      `uses: ${Number(e.use_count) || 0}${e.use_limit ? ` of ${e.use_limit}` : ', no limit'}`,
      `until: ${e.valid_until ? new Date(Date.parse(e.valid_until)).toISOString() : 'no end'}`,
      ...(e.paused ? ['paused'] : []),
      ...kinds.map(([k, s]) => `${k} is read from: ${s.via} ${exact(s.ref)}`),
    ];
  }
  /** An entry of the old list that the user has looked at (shown) goes into the proven file. */
  async confirm(name, shown) {
    if (!this.store) throw new Error('the local login store is switched off');
    const e = this.get(name);
    if (e.confirmed !== false) throw new Error(`login ${name} is confirmed already`);
    if (JSON.stringify(e) !== JSON.stringify(shown)) throw new Error(`login ${name} was changed meanwhile. Look at it and try again`);
    await this.store.refer(e, Object.fromEntries(Object.entries(e.sources).map(([k, s]) => [k, checkSource(`${s.via}=${s.ref}`)])));
    this.#forget(name);
  }

  // ----- moving a login into the local store and back: one change of one file. Nothing is changed or deleted where the values came from. -----
  async #values(sources, kinds, origin) {
    const v = {};
    for (const k of kinds) v[k] = await this.read(sources[k], { kind: k, origin });
    return v;
  }
  /** seed: also move the seed of the one-time codes. Without it the user types the code. key: the login as the user was shown it. */
  async moveToStore(name, { seed = false, key } = {}) {
    if (!this.store) throw new Error('the local login store is switched off');
    this.#confirmed(this.get(name));
    const e = await this.store.proven(name);
    if (key !== undefined && key !== e.key) throw new Error(`login ${name} was changed meanwhile. Look at it and try again`);
    if (e.local) throw new Error(`login ${name} is in the login store already`);
    const kinds = Object.keys(e.sources).filter((k) => k !== 'totp_seed' || seed);
    if (!kinds.length) throw new Error(`login ${name} holds only a one-time code, and that was not chosen`);
    await this.store.fill(e, await this.#values(e.sources, kinds, e.origin));
    return kinds;
  }
  async moveBack(name) {
    if (!this.get(name).local) throw new Error(`login ${name} is not in the login store`);
    await this.store.empty(await this.store.proven(name));
  }
  /** Reads the values again from where they came from, after a password change there. */
  async refresh(name) {
    if (!this.get(name).local) throw new Error(`login ${name} is not in the login store: it is read fresh each time`);
    const e = await this.store.proven(name);
    if (!e.previous) throw new Error(`login ${name} was typed in here. Remove it and add it again`);
    await this.store.fill(e, await this.#values(e.previous, Object.keys(e.sources), e.origin));
  }
  /** What a model may know: never a value, nor where the value is kept. */
  view() {
    return this.list()
      .filter((x) => x.confirmed !== false)
      .map(({ name, origin, sources, paused }) => ({
        name,
        origin,
        holds: Object.keys(sources).map((k) => (k === 'totp_seed' ? 'one-time code' : k)),
        paused,
      }));
  }
  #confirmed(e) {
    if (e.confirmed === false)
      throw new Stop(
        `stopped: the saved login "${e.name}" has not been confirmed. The user can look at it with: hands login confirm ${e.name}`,
      );
    return e;
  }
  /** May this login be used here, now? Throws a Stop with the reason. counted: this sign-in is already in the count. */
  usable(name, origin, o) {
    return this.#fit(this.get(name), origin, o);
  }
  #fit(e, origin, { counted = false } = {}) {
    const no = (why) => {
      throw new Stop(`stopped: the saved login "${e.name}" ${why}.`);
    };
    this.#confirmed(e);
    if (e.origin !== origin) no(`is only for ${e.origin}, and this page is ${origin || 'not an ordinary page'}`);
    if (e.paused) no('is paused');
    if (e.valid_until && Date.parse(e.valid_until) < this.now()) no('has expired');
    if (!counted && e.use_limit && e.use_count >= e.use_limit) no('has reached its use limit');
    return e;
  }
  /** The same, with a key that stays the same only as long as this is the same login with the same site, values, rules and sources. An
   *  approval is for one key. A use does not change it, a pause does. A login of the store is proven first, which takes a moment: then this
   *  resolves later. */
  prove(name, origin, o) {
    const e = this.usable(name, origin, o);
    if (e.store) return this.store.proven(name).then((x) => this.#fit(x, origin, o));
    return { ...e, key: keyOf(e) };
  }
  /** The same as `prove` with no wait, for the last look before a value is typed or sent. A login of the store must have been proven just
   *  before. */
  again(name, origin, o) {
    const e = this.usable(name, origin, o);
    return e.store ? this.#fit(this.store.again(name), origin, o) : { ...e, key: keyOf(e) };
  }
  /** Counts one use. key: only if it is still the login that was approved. */
  used(name, key) {
    if (this.get(name).store) return this.store.used(name, key);
    this.#locked(() => this.#count(name, key));
  }
  #count(name, key) {
    const e = this.get(name);
    if (key !== undefined && keyOf(e) !== key) throw new Stop(`stopped: the saved login "${name}" was changed meanwhile. Ask the user.`);
    if (e.use_limit && e.use_count >= e.use_limit) throw new Stop(`stopped: the saved login "${name}" has reached its use limit.`);
    this.#write(this.#others().map((x) => (x.name === name ? { ...x, use_count: (x.use_count || 0) + 1 } : x)));
  }
  /** Throws if the login has no such value. */
  holds(e, field) {
    const kind = field === 'code' ? 'totp_seed' : field;
    if (!Object.hasOwn(e.sources, kind))
      throw new Stop(
        `stopped: the saved login "${e.name}" holds no ${field === 'code' ? 'one-time code' : field}. Ask the user to enter it.`,
      );
    return kind;
  }
  async value(e, field) {
    const kind = this.holds(this.#confirmed(e), field);
    if (e.store && !e.local && (await this.store.proven(e.name)).key !== e.key) throw new Error('that login was changed meanwhile');
    const v = e.local ? await this.store.open(e, kind) : await this.read(e.sources[kind], { kind, origin: e.origin });
    return { secret: v, typed: kind === 'totp_seed' ? totp(v, this.now()) : v };
  }
}
