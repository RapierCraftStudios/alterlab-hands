// SPDX-License-Identifier: Apache-2.0
// The local login store: one file, every value sealed for its exact site and rules. NOT RELEASED: off unless HANDS_LOCAL_STORE=1,
// until it has had an outside review. The format is described in docs/LOGIN-STORE.md; change both together.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { KINDS, NAME, checkOrigin, checkSource, enroll, totp } from './credentials.mjs';
import { UnlockedKey, systemKeychain } from './device-key.mjs';
import { PLAIN, locked, lockedWhile, me, ownFile, ownFolder, readOwn } from './store-lock.mjs';
export const FORMAT = 'hands-logins-v1',
  MODES = ['keychain', 'passphrase', 'both'];
/** How the file is written. A reader takes these bytes only. */
const spell = (d) => JSON.stringify(d, null, 1);
const FILE = 'logins.json',
  LEFT = /^logins\.(json|open)\.\d+\.[0-9a-f]{8}\.new$/,
  PAUSES = 'logins.paused',
  OPEN = 'logins.open',
  ITEM = 'alterlab-glove-item-v1',
  STEP = 128,
  SEAL = 28, // nonce and tag
  MAX_VALUE = 4096,
  MAX_FILE = 8e6,
  MAX_SIDE = 1e6,
  PROOF_MS = 30000,
  MAX_SEALS = 2 ** 20,
  UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  B64 = /^[A-Za-z0-9_-]+$/,
  SCRYPT = { N: 2 ** 17, r: 8, p: 1 },
  LOCKED = 'the login store is locked. The user can unlock it with: hands login unlock local',
  CHANGED = 'the login store was changed outside Hands, or is damaged. Nothing was used',
  MEANWHILE = 'that login was changed meanwhile';
const b64 = (b) => Buffer.from(b).toString('base64url'),
  un64 = (s) => {
    const b = typeof s === 'string' && B64.test(s) ? Buffer.from(s, 'base64url') : null;
    if (!b || b64(b) !== s) throw new Error(CHANGED); // one spelling only
    return b;
  };
const wipe = (...l) => l.forEach((b) => b?.fill?.(0)),
  xor = (a, b) => Buffer.from(a.map((x, i) => x ^ b[i])),
  own = (e) => (/other users/.test(e?.message) ? e : new Error(CHANGED, { cause: e }));

// ----- the format -----
/** Same bytes as Glove's vault blob: nonce, ciphertext, tag. The nonce is random every time, so a copied or restored file cannot repeat one. */
export function encrypt(key, plain, aad, nonce = crypto.randomBytes(12)) {
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 }).setAAD(Buffer.from(aad));
  return b64(Buffer.concat([nonce, c.update(plain), c.final(), c.getAuthTag()]));
}
export function decrypt(key, text, aad) {
  const b = un64(text);
  if (b.length < 28) throw new Error(CHANGED);
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', key, b.subarray(0, 12), { authTagLength: 16 }).setAAD(Buffer.from(aad));
    d.setAuthTag(b.subarray(-16));
    return Buffer.concat([d.update(b.subarray(12, -16)), d.final()]);
  } catch {
    throw new Error(CHANGED);
  }
}
export const derive = (key, purpose) => Buffer.from(crypto.hkdfSync('sha256', key, Buffer.alloc(0), `alterlab-hands-${purpose}-v1`, 32));
/** JSON with sorted keys and no spaces, so that every language makes the same bytes. */
export const canonical = (v) =>
  Array.isArray(v)
    ? `[${v.map(canonical).join(',')}]`
    : v && typeof v === 'object'
      ? `{${Object.keys(v)
          .sort()
          .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`)
          .join(',')}}`
      : JSON.stringify(v);
const rulesOf = (e) => ({ ask_each_time: e.ask_each_time, use_limit: e.use_limit ?? null, valid_until: e.valid_until ?? null }),
  dekAad = (id) => `dek|${id}`;
/** What a value is tied to. No part may hold the separator, so two different logins can never give the same bytes. */
export function itemAad(storeId, e, kind) {
  const parts = [
    ITEM,
    storeId,
    e.id,
    kind,
    e.origin,
    crypto
      .createHash('sha256')
      .update(canonical(rulesOf(e)))
      .digest('hex'),
  ];
  if (parts.some((p) => typeof p !== 'string' || !p || /[|\u0000-\u001f]/.test(p))) throw new Error(CHANGED);
  return parts.join('|');
}
/** {"v": value, "p": padding}: the length of the file shows a value's size only in steps of 128 bytes. */
export function pad(value) {
  const n = Buffer.byteLength(JSON.stringify({ v: value, p: '' }));
  return Buffer.from(JSON.stringify({ v: value, p: '0'.repeat((STEP - (n % STEP)) % STEP) }));
}
const macOf = (key, { mac, ...doc }) => crypto.createHmac('sha256', key).update(canonical(doc)).digest();
let busy = Promise.resolve();
/** One at a time: each takes 128 MB. */
function fromPassphrase(text, k) {
  // Only what Hands writes: an edited file must not weaken the function, nor ask for all the memory there is.
  only(k, ['name', 'N', 'r', 'p', 'salt']);
  const salt = un64(k.salt);
  if (k.name !== 'scrypt' || k.N !== SCRYPT.N || k.r !== SCRYPT.r || k.p !== SCRYPT.p || salt.length !== 16) throw new Error(CHANGED);
  const run = () =>
    new Promise((yes, no) =>
      crypto.scrypt(text.normalize('NFKC'), salt, 32, { ...SCRYPT, maxmem: 128 * SCRYPT.N * 8 + 2 ** 20 }, (e, key) =>
        e ? no(new Error('not enough memory to unlock the login store')) : yes(key),
      ),
    );
  const r = busy.then(run);
  busy = r.catch(() => {});
  return r;
}
/** Refuses what can be guessed. Hands offers a random one, and this is the floor for a chosen one. It is judged, and given back, as it is used:
 *  different ways to write one letter are one letter. */
export function checkPassphrase(s) {
  const l = typeof s === 'string' ? [...s.normalize('NFKC')] : [];
  if (l.length < 16 || new Set(l).size < 8) throw new Error('a passphrase needs at least 16 characters, not all alike');
  return l.join('');
}
/** 25 letters and digits without look-alikes: 125 bits. */
export const newPassphrase = () =>
  Array.from(crypto.randomBytes(25), (b) => 'abcdefghjkmnpqrstuvwxyz234567890'[b & 31])
    .join('')
    .match(/.{5}/g)
    .join('-');

const proves = (key, d) => {
  const had = un64(d.mac);
  return had.length === 32 && crypto.timingSafeEqual(macOf(key, d), had);
};
/** An object with these members and no others. */
function only(o, need, may = []) {
  const k = o && typeof o === 'object' && Object.getPrototypeOf(o) === Object.prototype ? Object.keys(o) : null;
  if (!k || need.some((x) => !k.includes(x)) || k.some((x) => !need.includes(x) && !may.includes(x))) throw new Error(CHANGED);
  return o;
}
/** One moment, the same on every computer: 2027-01-31T00:00:00.000Z. */
const moment = (s) => new Date(Date.parse(s)).toISOString();
/** The form of the file. Everything that Hands does not write itself is refused, also under a right seal: another reader could take it
 *  differently. */
function check(d) {
  const sure = (x) => {
      if (!x) throw new Error(CHANGED);
    },
    int = (n, min = 0) => sure(Number.isSafeInteger(n) && n >= min),
    text = (s, re) => sure(typeof s === 'string' && re.test(s)),
    bytes = (s, n) => sure(un64(s).length === n),
    names = new Set(),
    ids = new Set();
  const refs = (o) => {
    sure(Object.keys(only(o, [], KINDS)).length);
    for (const x of Object.values(o)) {
      only(x, ['via', 'ref']);
      sure(typeof x.via === 'string' && typeof x.ref === 'string');
      checkSource(`${x.via}=${x.ref}`);
    }
  };
  only(d, ['format', 'store_id', 'revision', 'seals', 'unlock', 'logins', 'mac']);
  sure(d.format === FORMAT && Array.isArray(d.logins));
  text(d.store_id, UUID);
  int(d.revision, 1);
  int(d.seals);
  bytes(d.mac, 32);
  const { mode } = d.unlock ?? {};
  sure(MODES.includes(mode));
  only(d.unlock, [
    'mode',
    'wrapped_key',
    ...(mode === 'keychain' ? [] : ['kdf']),
    ...(mode === 'passphrase' ? ['wrapped_device_key'] : []),
  ]);
  bytes(d.unlock.wrapped_key, SEAL + 32);
  if (mode === 'passphrase') bytes(d.unlock.wrapped_device_key, SEAL + 32);
  for (const e of d.logins) {
    only(
      e,
      ['id', 'name', 'origin', 'ask_each_time', 'use_limit', 'valid_until', 'use_count', 'paused'],
      ['version', 'sealed', 'refs', 'previous'],
    );
    text(e.id, UUID);
    text(e.name, NAME);
    sure(!names.has(e.name) && !ids.has(e.id));
    names.add(e.name);
    ids.add(e.id);
    sure(typeof e.origin === 'string' && typeof e.ask_each_time === 'boolean' && typeof e.paused === 'boolean');
    checkOrigin(e.origin);
    int(e.use_count);
    if (e.use_limit !== null) int(e.use_limit, 1);
    if (e.valid_until !== null) sure(typeof e.valid_until === 'string' && moment(e.valid_until) === e.valid_until);
    if (Object.hasOwn(e, 'version')) text(e.version, UUID);
    sure(Object.hasOwn(e, 'sealed') !== Object.hasOwn(e, 'refs'));
    if (Object.hasOwn(e, 'previous')) refs(e.previous);
    if (Object.hasOwn(e, 'refs')) refs(e.refs);
    else {
      sure(Object.keys(only(e.sealed, [], KINDS)).length);
      for (const v of Object.values(e.sealed)) {
        text(v, /^v1\./);
        const n = un64(v.slice(3)).length - SEAL;
        sure(n > 0 && n % STEP === 0);
      }
    }
  }
  return d;
}

export class LoginStore {
  #proof = null;
  constructor(home, { keys = systemKeychain, unlocked = new UnlockedKey(), maxSeals = MAX_SEALS, maxFile = MAX_FILE } = {}) {
    this.home = home;
    this.file = path.join(home, FILE);
    this.keys = keys;
    this.unlocked = unlocked;
    this.maxSeals = maxSeals;
    this.maxFile = maxFile;
  }
  exists() {
    return !!fs.lstatSync(this.file, { throwIfNoEntry: false });
  }
  /** One of our files as text, or null if there is none. */
  #text(name, max = MAX_SIDE) {
    try {
      if (fs.existsSync(this.home)) ownFolder(this.home);
      const b = readOwn(path.join(this.home, name), max);
      return b && new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);
    } catch (e) {
      throw own(e);
    }
  }
  /** The file as it stands. Only its form is checked here: names and sites are readable while locked, and nothing is trusted yet. */
  #read() {
    const text = this.#text(FILE, this.maxFile);
    if (text === null) throw new Error('there is no login store yet. The user can make one with: hands login store keychain');
    try {
      const d = JSON.parse(text);
      // Its only spelling: a name that is there twice, or a number in another form, could mean something else to another reader.
      if (spell(d) !== text) throw new Error('spelling');
      return check(d);
    } catch (e) {
      throw new Error(CHANGED, { cause: e });
    }
  }
  /** more: something is being added. That stops a little earlier, so that counting and pausing still fit. */
  #write(d, more = false) {
    const text = spell(d);
    if (Buffer.byteLength(text) > this.maxFile * (more ? 0.95 : 1))
      throw new Error('the login store is full. Nothing was changed. Remove a login that is not needed any more');
    this.#put(FILE, text);
  }
  /** published: the new file is in place, but may not survive a power cut. */
  #put(name, text) {
    const file = path.join(this.home, name),
      t = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.new`;
    try {
      const fd = fs.openSync(t, 'wx', 0o600);
      try {
        fs.writeFileSync(fd, text);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(t, file);
    } catch (e) {
      fs.rmSync(t, { force: true });
      throw e;
    }
    try {
      this.#sync();
    } catch (e) {
      throw Object.assign(new Error('it was saved, but this computer did not confirm that it is safe on the disk', { cause: e }), {
        published: true,
      });
    }
  }
  #sync() {
    const dir = fs.openSync(this.home, 'r');
    try {
      fs.fsyncSync(dir);
    } finally {
      fs.closeSync(dir);
    }
  }
  /** One writer at a time. What a crash has left is cleared up. */
  #locked(fn) {
    ownFolder(this.home);
    return locked(this.file + '.lock', () => {
      for (const f of fs.readdirSync(this.home)) if (LEFT.test(f)) fs.rmSync(path.join(this.home, f), { force: true });
      return fn();
    });
  }
  /** The key that opens the data key. */
  async #wrapKey(d) {
    if (d.unlock.mode !== 'keychain') {
      const o = this.#opened();
      if (!o.share || o.id !== d.store_id) throw new Error(LOCKED);
      const k = await this.unlocked.get(d.store_id, un64(o.tag));
      if (k?.length !== 40) throw new Error(LOCKED);
      try {
        return xor(k.subarray(8), un64(o.share));
      } finally {
        wipe(k);
      }
    }
    const device = await this.keys.get(d.store_id);
    if (!device)
      throw new Error('the key of this login store is not in the system keychain. Without it the logins cannot be opened: add them again');
    try {
      if (device.length !== 32) throw new Error(CHANGED);
      return derive(device, 'device-wrap');
    } finally {
      wipe(device);
    }
  }
  /** Opens the data key and proves the whole file. */
  #open(d, wrap) {
    const dek = decrypt(wrap, d.unlock.wrapped_key, dekAad(d.store_id)),
      keys = { wrap, dek, items: derive(dek, 'store-items'), file: derive(dek, 'store-file') };
    if (dek.length === 32 && proves(keys.file, d)) return keys;
    wipe(...Object.values(keys));
    throw new Error(CHANGED);
  }
  /** Remembers for a moment that this file was proven, with the one key that can prove it again: it opens no value. */
  #remember(d, file) {
    this.#forget();
    const t = setTimeout(() => this.#forget(), PROOF_MS);
    t.unref();
    this.#proof = { id: d.store_id, wrapped: d.unlock.wrapped_key, file: Buffer.from(file), open: this.#openText(), t };
  }
  #forget() {
    clearTimeout(this.#proof?.t);
    wipe(this.#proof?.file);
    this.#proof = null;
  }
  /** Reads and proves the file, lets fn change it, and writes it. The key is fetched first: a keychain question must not hold the lock. */
  async #change(fn, more = false) {
    const first = this.#read(),
      wrap = await this.#wrapKey(first);
    try {
      return this.#locked(() => {
        const d = this.#read();
        if (d.store_id !== first.store_id) throw new Error('the login store was replaced meanwhile. Try again');
        let keys = this.#open(d, wrap);
        try {
          this.#takePauses(d);
          if (d.seals + KINDS.length > this.maxSeals) keys = this.#newDataKey(d, keys);
          const r = fn(d, keys);
          d.revision += 1;
          d.mac = b64(macOf(keys.file, d));
          this.#write(check(d), more);
          this.#remember(d, keys.file);
          fs.rmSync(path.join(this.home, PAUSES), { force: true });
          return r;
        } finally {
          wipe(keys.dek, keys.items, keys.file);
        }
      });
    } finally {
      wipe(wrap);
    }
  }
  /** Random nonces are safe for 2^32 uses of a key; this stays far below. */
  #newDataKey(d, old) {
    const dek = crypto.randomBytes(32),
      keys = { wrap: old.wrap, dek, items: derive(dek, 'store-items'), file: derive(dek, 'store-file') };
    d.seals = 0;
    for (const e of d.logins)
      for (const [k, v] of Object.entries(e.sealed ?? {})) {
        const p = decrypt(old.items, v.slice(3), itemAad(d.store_id, e, k));
        try {
          e.sealed[k] = 'v1.' + encrypt(keys.items, p, itemAad(d.store_id, e, k));
        } finally {
          wipe(p);
        }
        d.seals += 1;
      }
    d.unlock.wrapped_key = encrypt(keys.wrap, dek, dekAad(d.store_id));
    wipe(old.dek, old.items, old.file);
    return keys;
  }
  /** Makes the store. Never over an existing one: that would lose its logins. */
  async create(mode = 'keychain', passphrase) {
    if (!MODES.includes(mode)) throw new Error(`unlock with: ${MODES.join(', ')}`);
    if (!['linux', 'darwin'].includes(process.platform)) throw new Error('the local login store is for macOS and Linux only for now');
    if (mode !== 'keychain' && process.platform !== 'linux') throw new Error('a passphrase is supported only on Linux for now');
    if (this.exists()) throw new Error('there is a login store already');
    const phrase = mode === 'keychain' ? '' : checkPassphrase(passphrase);
    fs.mkdirSync(this.home, { recursive: true, mode: 0o700 });
    ownFolder(this.home);
    const id = crypto.randomUUID(),
      device = crypto.randomBytes(32),
      dek = crypto.randomBytes(32),
      unlock = { mode },
      more = [];
    let wrap,
      slow,
      published = false;
    try {
      if (mode !== 'keychain') {
        unlock.kdf = { name: 'scrypt', ...SCRYPT, salt: b64(crypto.randomBytes(16)) };
        slow = await fromPassphrase(phrase, unlock.kdf);
      }
      if (mode === 'passphrase') {
        more.push(derive(slow, 'passphrase-wrap'));
        unlock.wrapped_device_key = encrypt(more[0], device, `device|${id}`);
      } else {
        await this.keys.set(id, device);
        const back = await this.keys.get(id),
          kept = back?.equals(device);
        wipe(back);
        if (!kept) throw new Error('the system keychain did not keep the key. Nothing was made');
      }
      wrap = this.#combine(mode, device, slow);
      unlock.wrapped_key = encrypt(wrap, dek, dekAad(id));
      const d = { format: FORMAT, store_id: id, revision: 1, seals: 0, unlock, logins: [] },
        file = derive(dek, 'store-file');
      more.push(file);
      d.mac = b64(macOf(file, d));
      check(d);
      this.#locked(() => {
        if (this.exists()) throw new Error('there is a login store already');
        for (const f of [PAUSES, OPEN]) fs.rmSync(path.join(this.home, f), { force: true });
        enroll(this.home); // first: from here on the old list does not count any more
        try {
          this.#write(d);
          published = true;
        } catch (e) {
          published = !!e.published;
          throw e;
        }
      });
    } catch (e) {
      // Once the file is in place, this is its only key. Another program may have seen the file already.
      if (published) throw new Error(`the login store was made, but ${e.message}. Look at it with: hands login list`, { cause: e });
      if (mode !== 'passphrase') await this.keys.delete(id).catch(() => {});
      throw e;
    } finally {
      wipe(device, dek, wrap, slow, ...more);
    }
    return id;
  }
  #combine(mode, device, slow) {
    const both = mode === 'both' ? Buffer.concat([device, slow]) : device,
      k = derive(both, mode === 'both' ? 'device-and-passphrase-wrap' : 'device-wrap');
    if (mode === 'both') wipe(both);
    return k;
  }
  needsPassphrase() {
    return this.#read().unlock.mode !== 'keychain';
  }
  // ----- open for 8 hours. The key is kept in memory, mixed with random bytes that stand in a small file. Locking replaces that file, so
  // the store closes even when the memory cannot be cleared, is another session's, or was never found. -----
  #openText() {
    return this.#text(OPEN) ?? '';
  }
  #opened() {
    try {
      return only(JSON.parse(this.#openText()), [], ['id', 'where', 'tag', 'share', 'closed', 'left']);
    } catch {
      return {};
    }
  }
  /** Every place where a part of a key may still be. Memory is empty after a restart. */
  #places(o) {
    const l = (Array.isArray(o.left) ? o.left : []).filter((p) => UUID.test(p?.id) && typeof p.at === 'string' && p.boot === me().boot);
    return l.filter((p, i) => l.findIndex((x) => x.id === p.id && x.at === p.at) === i).slice(-20);
  }
  /** Opens the store for 8 hours with the passphrase. */
  async unlock(passphrase) {
    const d = this.#read(),
      { mode } = d.unlock;
    if (mode === 'keychain') throw new Error('this login store opens with your system keychain and needs no passphrase');
    // There is always a text to compare: a lock from here on changes it or takes it away.
    if (!this.#openText()) this.#locked(() => this.#openText() || this.#put(OPEN, JSON.stringify({ closed: crypto.randomUUID() })));
    const before = this.#openText(),
      slow = await fromPassphrase(passphrase, d.unlock.kdf),
      more = [];
    let device, wrap;
    try {
      if (mode === 'both') {
        device = await this.keys.get(d.store_id);
        if (!device)
          throw new Error(
            'the key of this login store is not in the system keychain. Without it the logins cannot be opened: add them again',
          );
        if (device.length !== 32) throw new Error(CHANGED);
      }
      try {
        if (!device) {
          more.push(derive(slow, 'passphrase-wrap'));
          device = decrypt(more[0], d.unlock.wrapped_device_key, `device|${d.store_id}`);
        }
        wrap = this.#combine(mode, device, slow);
        const keys = this.#open(d, wrap);
        wipe(keys.dek, keys.items, keys.file);
      } catch {
        throw new Error('not unlocked: the passphrase is wrong, or the file was changed');
      }
      const where = await this.#alone(async () => {
        const mark = { closed: crypto.randomUUID(), left: this.#left(d.store_id) },
          turn = (from, to) =>
            this.#locked(() => {
              if (this.#openText() !== from) throw new Error('not unlocked: the login store was locked or unlocked meanwhile. Try again');
              this.#put(OPEN, JSON.stringify(to));
            }),
          tag = crypto.randomBytes(8),
          share = crypto.randomBytes(32),
          half = xor(wrap, share),
          kept = Buffer.concat([tag, half]);
        more.push(share, half, kept);
        turn(before, mark);
        try {
          const where = await this.unlocked.keep(d.store_id, kept);
          turn(JSON.stringify(mark), { id: d.store_id, where, tag: b64(tag), share: b64(share), left: mark.left });
          return where;
        } catch (e) {
          await this.unlocked.drop(d.store_id);
          throw e;
        }
      });
      if (this.#pauses().length)
        await this.#change(() => {}).catch(async (e) => {
          await this.lock();
          throw new Error(`not unlocked: a waiting pause could not be saved (${e.message})`, { cause: e });
        });
      return where;
    } finally {
      wipe(slow, device, wrap, ...more);
    }
  }
  /** The memory for the key belongs to one unlock or lock at a time. */
  #alone(fn) {
    ownFolder(this.home);
    return lockedWhile(path.join(this.home, OPEN + '.lock'), fn);
  }
  /** Where the key may be from now on: where it may have been until now, and the places this process would use. */
  #left(id) {
    const { boot } = me();
    return this.#places({
      left: [...this.#places(this.#opened()), ...this.unlocked.places().map((at) => ({ id, at, boot }))],
    });
  }
  /** Closes the store. true: the memory is clear too. false: a remainder may be left there, which opens nothing. null: there is nothing to
   *  close, because this store opens with the system keychain. Throws if it is still open, or if that cannot be told. */
  async lock() {
    this.#forget();
    let d = null,
      why = null;
    try {
      d = this.#read();
    } catch (e) {
      why = this.exists() ? e : null;
    }
    const keychain = d?.unlock.mode === 'keychain';
    let text;
    try {
      text = this.#openText();
    } catch {
      text = '?'; // not ours: it goes
    }
    if (!text && !why && (keychain || !this.exists())) return keychain ? null : true;
    const was = this.#safely(() => this.#opened(), {}),
      ids = new Set([was.id, d?.store_id].filter((x) => UUID.test(x))),
      odd = text !== '' && !was.closed && !was.share, // it does not say where the key was put
      left = this.#places({ left: [...this.#places(was), ...(was.share ? [...ids].flatMap((id) => this.#left(id)) : [])] }),
      closed = { closed: crypto.randomUUID(), left };
    try {
      this.#locked(() => this.#put(OPEN, JSON.stringify(closed)));
    } catch {
      // Not with the lock, or not whole. Then it goes, whoever is at work: an unlock that is under way sees that.
      const f = path.join(this.home, OPEN);
      fs.rmSync(f, { force: true });
      this.#sync(); // if this fails, the caller must hear it
    }
    let rest = left;
    const clear = await this.#alone(async () => {
      const now = this.#safely(() => this.#openText(), '?');
      if (now && now !== JSON.stringify(closed)) return false; // unlocked again meanwhile
      const done = [];
      for (const id of new Set([...ids, ...left.map((p) => p.id)])) for (const at of await this.unlocked.drop(id)) done.push(id + at);
      rest = left.filter((p) => !done.includes(p.id + p.at));
      if (now) this.#locked(() => this.#openText() === now && this.#put(OPEN, JSON.stringify({ ...closed, left: rest })));
      return !!now && !odd && !rest.length;
    }).catch(() => false);
    if (why) throw new Error(`what was open is closed, but it cannot be told how this login store opens: ${why.message}`, { cause: why });
    return keychain ? null : clear;
  }
  #safely(f, other) {
    try {
      return f();
    } catch {
      return other;
    }
  }

  // ----- pausing works while locked too: the name waits in a small file until the next change -----
  #pauses() {
    return (this.#text(PAUSES) ?? '').split('\n').filter(Boolean);
  }
  /** A pause makes it another login for an approval, also when it is lifted again. */
  #takePauses(d) {
    const l = this.#pauses();
    for (const e of d.logins)
      if (l.includes(e.name)) {
        e.paused = true;
        e.version = crypto.randomUUID();
      }
  }
  /** final: the pause stands in the proven file. If not, it waits in the small file, which anyone who can write here can delete. */
  async pause(name) {
    this.get(name);
    this.#locked(() => {
      const fd = fs.openSync(
        path.join(this.home, PAUSES),
        fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | PLAIN,
        0o600,
      );
      try {
        ownFile(fd, MAX_SIDE);
        if (!this.#pauses().includes(name)) fs.writeSync(fd, name + '\n');
        fs.fsyncSync(fd);
      } catch (e) {
        throw own(e);
      } finally {
        fs.closeSync(fd);
      }
      this.#sync();
    });
    try {
      await this.#change(() => {});
      return { final: true };
    } catch (e) {
      return { final: false, why: e.message };
    }
  }
  resume(name) {
    return this.#change((d) => {
      this.#in(d, name).paused = false;
    });
  }

  // ----- the logins -----
  #in(d, name) {
    const e = d.logins.find((x) => x.name === name);
    if (!e) throw new Error(`no login named ${name} in the login store`);
    return e;
  }
  /** Entries in the shape the rest of Hands uses. Proven only when a value is opened. */
  list() {
    if (!this.exists()) return [];
    return this.#entries(this.#read());
  }
  /** What an approval is about. A use or a pause does not change it; another value, place, rule or login does. */
  #key(d, e) {
    const { id, name, origin, version = '', refs = null, sealed = {} } = e;
    return crypto
      .createHash('sha256')
      .update(canonical({ store: d.store_id, id, name, origin, version, refs, kinds: Object.keys(sealed), rules: rulesOf(e) }))
      .digest('hex');
  }
  #entries(d) {
    const paused = this.#pauses();
    return d.logins.map(({ sealed, refs, ...e }) => ({
      ...e,
      use_limit: e.use_limit ?? undefined,
      valid_until: e.valid_until ?? undefined,
      paused: e.paused || paused.includes(e.name),
      sources: refs ?? Object.fromEntries(Object.keys(sealed).map((k) => [k, { via: 'local', ref: e.id }])),
      local: !!sealed,
      store: true,
      key: this.#key(d, { ...e, sealed, refs }),
    }));
  }
  get(name) {
    const e = this.list().find((x) => x.name === name);
    if (!e) throw new Error(`no login named ${name} in the login store`);
    return e;
  }
  /** One entry, after proving that the file is the one Hands wrote. */
  async proven(name) {
    const d = this.#read(),
      wrap = await this.#wrapKey(d);
    try {
      const keys = this.#open(d, wrap);
      this.#remember(d, keys.file);
      wipe(...Object.values(keys));
    } finally {
      wipe(wrap);
    }
    this.#in(d, name);
    return this.#entries(d).find((x) => x.name === name);
  }
  /** The same with no wait, right after `proven` or a change: the file as it is at this moment, proven again. For the last look before a
   *  value is typed or sent, so that nothing can happen in between. */
  again(name) {
    const p = this.#proof,
      d = this.#read();
    if (!p || p.id !== d.store_id || p.wrapped !== d.unlock.wrapped_key || p.open !== this.#openText())
      throw new Error('the login store was locked or changed meanwhile. Try again');
    if (!proves(p.file, d)) throw new Error(CHANGED);
    this.#in(d, name);
    return this.#entries(d).find((x) => x.name === name);
  }
  /** The login an earlier look was about, or an error: another one may have taken its name since. */
  #same(d, e) {
    const x = d.logins.find((l) => l.id === e.id);
    if (!x || this.#key(d, x) !== e.key) throw new Error(`login ${e.name} was changed meanwhile. Look at it and try again`);
    return x;
  }
  #seal(d, keys, e, values) {
    e.sealed = {};
    e.version = crypto.randomUUID();
    for (const k of Object.keys(values)) {
      const aad = itemAad(d.store_id, e, k),
        p = pad(values[k]);
      let back;
      try {
        e.sealed[k] = 'v1.' + encrypt(keys.items, p, aad);
        back = decrypt(keys.items, e.sealed[k].slice(3), aad);
        if (!back.equals(p)) throw new Error('the sealed login did not read back. Nothing was saved');
      } finally {
        wipe(p, back);
      }
      d.seals += 1;
    }
  }
  #values(values) {
    const kinds = Object.keys(values || {});
    if (!kinds.length || kinds.some((k) => !KINDS.includes(k))) throw new Error(`a login holds: ${KINDS.join(', ')}`);
    for (const k of kinds)
      if (typeof values[k] !== 'string' || !values[k] || Buffer.byteLength(values[k]) > MAX_VALUE)
        throw new Error(`the ${k} is empty or too long`);
    if (values.totp_seed) {
      if (/^steam:/i.test(values.totp_seed)) throw new Error('Steam codes are not supported');
      totp(values.totp_seed);
    }
  }
  #rules({ name, origin, ask_each_time = true, use_limit, valid_until, use_count = 0, paused = false }) {
    if (!NAME.test(name || '')) throw new Error('login name: lowercase letters, digits, dashes');
    checkOrigin(origin);
    if (use_limit != null && !(Number.isInteger(use_limit) && use_limit > 0)) throw new Error('use limit: a whole number above 0');
    if (valid_until != null && !(Date.parse(valid_until) > 0)) throw new Error('valid until: a date');
    return {
      id: crypto.randomUUID(),
      name,
      origin,
      ask_each_time: ask_each_time !== false,
      use_limit: use_limit ?? null,
      valid_until: valid_until == null ? null : moment(valid_until),
      use_count,
      paused,
    };
  }
  /** A login whose values stay in another place: refs says where. */
  async refer(login, refs) {
    const e = { ...this.#rules(login), version: crypto.randomUUID(), refs };
    return this.#change((d) => {
      if (d.logins.some((x) => x.name === e.name)) throw new Error(`login ${e.name} exists`);
      d.logins.push(e);
    }, true);
  }
  /** Copies the values of a login in, or in again after a password change. Its rules, count and pause stay as they are now. */
  async fill(e, values) {
    this.#values(values);
    return this.#change((d, keys) => {
      const x = this.#same(d, e);
      if (x.refs) x.previous = x.refs;
      delete x.refs;
      this.#seal(d, keys, x, values);
    }, true);
  }
  /** Back to where the values came from. */
  empty(e) {
    return this.#change((d) => {
      const x = this.#same(d, e);
      if (!x.previous) throw new Error(`login ${e.name} was typed in here, so there is nothing to go back to`);
      x.refs = x.previous;
      x.version = crypto.randomUUID();
      delete x.previous;
      delete x.sealed;
    });
  }
  /** A login that is typed in here. Sealed, then opened again and compared, before anything is saved. */
  async put(login, values, { replace = false } = {}) {
    this.#values(values);
    const e = this.#rules(login);
    return this.#change((d, keys) => {
      const at = d.logins.findIndex((x) => x.name === e.name);
      if (at >= 0 && !replace) throw new Error(`login ${e.name} exists`);
      if (at >= 0) {
        e.id = d.logins[at].id;
        e.paused ||= d.logins[at].paused;
      }
      this.#seal(d, keys, e, values);
      if (at >= 0) d.logins[at] = e;
      else d.logins.push(e);
    }, true);
  }
  /** key: the login the approval was about. */
  used(name, key) {
    return this.#change((d) => {
      const e = this.#in(d, name);
      if (key !== undefined && this.#key(d, e) !== key) throw new Error(MEANWHILE);
      if (e.paused) throw new Error('that login is paused');
      if (e.use_limit && e.use_count >= e.use_limit) throw new Error('that login has reached its use limit');
      e.use_count += 1;
    });
  }
  remove(name) {
    return this.#change((d) => {
      d.logins.splice(d.logins.indexOf(this.#in(d, name)), 1);
    });
  }
  /** One value. e is the entry the user's approval was about: its site and rules must be the ones the value was sealed for. */
  async open(e, kind) {
    const d = this.#read(),
      wrap = await this.#wrapKey(d);
    let keys;
    try {
      keys = this.#open(d, wrap);
      const x = d.logins.find((l) => l.id === e.id);
      if (x && (x.paused || this.#pauses().includes(x.name))) throw new Error('that login is paused');
      if (!x || (e.key && this.#key(d, x) !== e.key)) throw new Error(MEANWHILE);
      if (!Object.hasOwn(x.sealed ?? {}, kind)) throw new Error('the login store no longer holds that');
      const p = decrypt(keys.items, x.sealed[kind].slice(3), itemAad(d.store_id, e, kind));
      try {
        const { v } = JSON.parse(p.toString('utf8'));
        if (typeof v !== 'string') throw new Error(CHANGED);
        return v;
      } finally {
        wipe(p);
      }
    } finally {
      wipe(wrap, ...Object.values(keys ?? {}));
    }
  }
}
