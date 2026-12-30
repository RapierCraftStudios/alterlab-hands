// SPDX-License-Identifier: Apache-2.0
// The local login store: one file, every value sealed for its exact site and rules. NOT RELEASED: off unless HANDS_LOCAL_STORE=1,
// until it has had an outside review. The format is described in docs/LOGIN-STORE.md; change both together.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { Credentials, KINDS, NAME, checkOrigin, checkSource, totp } from './credentials.mjs';
import { UnlockedKey, systemKeychain } from './device-key.mjs';
export const FORMAT = 'hands-logins-v1',
  MODES = ['keychain', 'passphrase', 'both'],
  storeOn = () => process.env.HANDS_LOCAL_STORE === '1';
const FILE = 'logins.json',
  PAUSES = 'logins.paused',
  OPEN = 'logins.open',
  ITEM = 'alterlab-glove-item-v1',
  STEP = 128,
  MAX_VALUE = 4096,
  MAX_FILE = 8e6,
  MAX_SEALS = 2 ** 20,
  UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  B64 = /^[A-Za-z0-9_-]+$/,
  SCRYPT = { N: 2 ** 17, r: 8, p: 1 },
  LOCKED = 'the login store is locked. The user can unlock it with: hands login unlock local',
  CHANGED = 'the login store was changed outside Hands, or is damaged. Nothing was used',
  nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const b64 = (b) => Buffer.from(b).toString('base64url'),
  un64 = (s) => {
    if (typeof s !== 'string' || !B64.test(s)) throw new Error(CHANGED);
    return Buffer.from(s, 'base64url');
  };
const wipe = (...l) => l.forEach((b) => b?.fill?.(0)),
  xor = (a, b) => Buffer.from(a.map((x, i) => x ^ b[i])),
  NOFOLLOW = fs.constants.O_NOFOLLOW || 0;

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
async function fromPassphrase(text, k) {
  // Bounds first: an edited file must not weaken the function, nor ask for all the memory there is.
  const ok = k?.name === 'scrypt' && k.r === 8 && k.p === 1 && [17, 18, 19, 20].includes(Math.log2(k.N)) && un64(k.salt).length >= 16;
  if (!ok) throw new Error(CHANGED);
  return new Promise((yes, no) =>
    crypto.scrypt(text.normalize('NFKC'), un64(k.salt), 32, { N: k.N, r: 8, p: 1, maxmem: 128 * k.N * 8 + 2 ** 20 }, (e, key) =>
      e ? no(new Error('not enough memory to unlock the login store')) : yes(key),
    ),
  );
}
/** Refuses what can be guessed. Hands offers a random one, and this is the floor for a chosen one. */
export function checkPassphrase(s) {
  if (typeof s !== 'string' || s.length < 16 || new Set(s).size < 8)
    throw new Error('a passphrase needs at least 16 characters, not all alike');
  return s;
}
/** 25 letters and digits without look-alikes: 125 bits. */
export const newPassphrase = () =>
  Array.from(crypto.randomBytes(25), (b) => 'abcdefghjkmnpqrstuvwxyz234567890'[b & 31])
    .join('')
    .match(/.{5}/g)
    .join('-');

function check(d) {
  const int = (n, min = 0) => Number.isSafeInteger(n) && n >= min,
    kinds = (o) => typeof o === 'object' && Object.keys(o).length > 0 && Object.keys(o).every((k) => KINDS.includes(k)),
    names = new Set(),
    ids = new Set();
  const sound =
    d?.format === FORMAT &&
    UUID.test(d.store_id) &&
    int(d.revision, 1) &&
    int(d.seals) &&
    MODES.includes(d.unlock?.mode) &&
    typeof d.mac === 'string' &&
    Array.isArray(d.logins) &&
    d.logins.every((e) => {
      const fresh = !names.has(e?.name) && !ids.has(e?.id);
      names.add(e?.name);
      ids.add(e?.id);
      return (
        fresh &&
        UUID.test(e.id) &&
        NAME.test(e.name) &&
        typeof e.ask_each_time === 'boolean' &&
        typeof e.paused === 'boolean' &&
        int(e.use_count) &&
        (e.use_limit === null || int(e.use_limit, 1)) &&
        (e.valid_until === null || Date.parse(e.valid_until) > 0) &&
        checkOrigin(e.origin) &&
        (e.version === undefined || UUID.test(e.version)) &&
        !!e.sealed !== !!e.refs &&
        kinds(e.sealed ?? e.refs) &&
        (!e.sealed || Object.values(e.sealed).every((v) => /^v1\.[A-Za-z0-9_-]+$/.test(v))) &&
        [e.refs, e.previous].every((r) => !r || (kinds(r) && Object.values(r).every((x) => checkSource(`${x.via}=${x.ref}`))))
      );
    });
  if (!sound) throw new Error(CHANGED);
  return d;
}

export class LoginStore {
  constructor(home, { keys = systemKeychain, unlocked = new UnlockedKey(), maxSeals = MAX_SEALS } = {}) {
    this.home = home;
    this.file = path.join(home, FILE);
    this.keys = keys;
    this.unlocked = unlocked;
    this.maxSeals = maxSeals;
  }
  exists() {
    return !!fs.lstatSync(this.file, { throwIfNoEntry: false });
  }
  /** The file as it stands. Only its shape is checked here: names and sites are readable while locked, and nothing is trusted yet. */
  #read() {
    let fd, text;
    try {
      fd = fs.openSync(this.file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
      const s = fs.fstatSync(fd);
      if (!s.isFile() || s.size > MAX_FILE) throw new Error('shape');
      if (process.getuid && (s.uid !== process.getuid() || s.mode & 0o077))
        throw new Error('the login store can be read or changed by other users of this computer. Set its access to 600 first');
      text = fs.readFileSync(fd, 'utf8');
    } catch (e) {
      if (e.code === 'ENOENT')
        throw new Error('there is no login store yet. The user can make one with: hands login store keychain', { cause: e });
      throw /other users/.test(e.message) ? e : new Error(CHANGED, { cause: e });
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
    try {
      return check(JSON.parse(text));
    } catch {
      throw new Error(CHANGED);
    }
  }
  #write(d) {
    this.#put(FILE, JSON.stringify(d, null, 1));
  }
  #put(name, text) {
    const file = path.join(this.home, name),
      t = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.new`,
      fd = fs.openSync(t, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, text);
      fs.fsyncSync(fd);
    } catch (e) {
      fs.closeSync(fd);
      fs.rmSync(t, { force: true });
      throw e;
    }
    fs.closeSync(fd);
    fs.renameSync(t, file);
    this.#sync();
  }
  #sync() {
    const dir = fs.openSync(this.home, 'r');
    try {
      fs.fsyncSync(dir);
    } finally {
      fs.closeSync(dir);
    }
  }
  /** Is the process that holds this lock still there? A lock that is gone counts as alive: just try again. */
  #alive(l) {
    try {
      process.kill(Number(fs.readFileSync(l, 'utf8')) || process.pid, 0);
      return true;
    } catch (e) {
      return e.code !== 'ESRCH';
    }
  }
  /** One writer at a time. The lock names its process, so one left behind by a crash is taken over, and a slow writer never is. */
  #locked(fn) {
    const l = this.file + '.lock',
      end = Date.now() + 5000,
      me = `${process.pid}.${crypto.randomBytes(6).toString('hex')}`,
      own = `${l}.${me}`;
    fs.writeFileSync(own, String(process.pid), { mode: 0o600, flag: 'wx' });
    try {
      for (;;) {
        try {
          fs.linkSync(own, l); // the name and its content appear together
          break;
        } catch (e) {
          if (e.code !== 'EEXIST') throw e;
        }
        if (!this.#alive(l)) {
          // Only the holder of the second lock may remove a dead first one, and it looks again: a new lock is never removed.
          let fd;
          try {
            fd = fs.openSync(l + '.take', 'wx', 0o600);
          } catch (e) {
            if (e.code !== 'EEXIST') throw e;
          }
          if (fd !== undefined) {
            if (!this.#alive(l)) fs.rmSync(l, { force: true });
            fs.closeSync(fd);
            fs.rmSync(l + '.take', { force: true });
          }
        }
        if (Date.now() > end)
          throw new Error(`another Hands is changing the login store. Try again. If none is running, delete ${l} and ${l}.take`);
        nap(5);
      }
      try {
        for (const f of fs.readdirSync(this.home))
          if ([FILE, OPEN].some((n) => f.startsWith(`${n}.`)) && f.endsWith('.new')) fs.rmSync(path.join(this.home, f), { force: true });
        return fn();
      } finally {
        fs.rmSync(l, { force: true });
      }
    } finally {
      fs.rmSync(own, { force: true });
    }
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
      keys = { wrap, dek, items: derive(dek, 'store-items'), file: derive(dek, 'store-file') },
      mac = macOf(keys.file, d),
      had = Buffer.from(String(d.mac), 'base64url');
    if (had.length !== 32 || !crypto.timingSafeEqual(mac, had)) {
      wipe(...Object.values(keys));
      throw new Error(CHANGED);
    }
    return keys;
  }
  /** Reads and proves the file, lets fn change it, and writes it. The key is fetched first: a keychain question must not hold the lock. */
  async #change(fn) {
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
          this.#write(check(d));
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
        e.sealed[k] = 'v1.' + encrypt(keys.items, p, itemAad(d.store_id, e, k));
        d.seals += 1;
        wipe(p);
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
    if (mode !== 'keychain') checkPassphrase(passphrase);
    fs.mkdirSync(this.home, { recursive: true, mode: 0o700 });
    const id = crypto.randomUUID(),
      device = crypto.randomBytes(32),
      dek = crypto.randomBytes(32),
      unlock = { mode };
    let wrap, slow;
    try {
      if (mode !== 'keychain') {
        unlock.kdf = { name: 'scrypt', ...SCRYPT, salt: b64(crypto.randomBytes(16)) };
        slow = await fromPassphrase(passphrase, unlock.kdf);
      }
      if (mode === 'passphrase') unlock.wrapped_device_key = encrypt(derive(slow, 'passphrase-wrap'), device, `device|${id}`);
      else {
        await this.keys.set(id, device);
        const back = await this.keys.get(id);
        if (!back?.equals(device)) throw new Error('the system keychain did not keep the key. Nothing was made');
        wipe(back);
      }
      wrap = this.#combine(mode, device, slow);
      unlock.wrapped_key = encrypt(wrap, dek, dekAad(id));
      const d = { format: FORMAT, store_id: id, revision: 1, seals: 0, unlock, logins: [] };
      d.mac = b64(macOf(derive(dek, 'store-file'), d));
      this.#locked(() => {
        if (this.exists()) throw new Error('there is a login store already');
        for (const f of [PAUSES, OPEN]) fs.rmSync(path.join(this.home, f), { force: true });
        this.#write(d);
      });
    } catch (e) {
      if (mode !== 'passphrase') await this.keys.delete(id).catch(() => {});
      throw e;
    } finally {
      wipe(device, dek, wrap, slow);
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
    try {
      return fs.readFileSync(path.join(this.home, OPEN), { encoding: 'utf8', flag: fs.constants.O_RDONLY | NOFOLLOW });
    } catch (e) {
      if (e.code === 'ENOENT') return '';
      throw new Error(CHANGED, { cause: e });
    }
  }
  #opened() {
    try {
      return JSON.parse(this.#openText()) || {};
    } catch {
      return {};
    }
  }
  /** Opens the store for 8 hours with the passphrase. */
  async unlock(passphrase) {
    const d = this.#read(),
      before = this.#openText(),
      { mode } = d.unlock;
    if (mode === 'keychain') throw new Error('this login store opens with your system keychain and needs no passphrase');
    const slow = await fromPassphrase(passphrase, d.unlock.kdf);
    let device, wrap;
    try {
      if (mode === 'both') {
        device = await this.keys.get(d.store_id);
        if (!device)
          throw new Error(
            'the key of this login store is not in the system keychain. Without it the logins cannot be opened: add them again',
          );
      }
      let keys;
      try {
        device ??= decrypt(derive(slow, 'passphrase-wrap'), d.unlock.wrapped_device_key, `device|${d.store_id}`);
        wrap = this.#combine(mode, device, slow);
        keys = this.#open(d, wrap);
      } catch {
        throw new Error('not unlocked: the passphrase is wrong, or the file was changed');
      }
      wipe(keys.dek, keys.items, keys.file);
      const tag = crypto.randomBytes(8),
        share = crypto.randomBytes(32),
        half = xor(wrap, share);
      let where;
      try {
        where = await this.unlocked.keep(d.store_id, Buffer.concat([tag, half]));
        this.#locked(() => {
          if (this.#openText() !== before) throw new Error('not unlocked: the login store was locked or unlocked meanwhile. Try again');
          this.#put(OPEN, JSON.stringify({ id: d.store_id, where, tag: b64(tag), share: b64(share) }));
        });
      } catch (e) {
        await this.unlocked.drop(d.store_id, where);
        throw e;
      }
      if (this.#pauses().length)
        await this.#change(() => {}).catch(async (e) => {
          await this.lock();
          throw new Error(`not unlocked: a waiting pause could not be saved (${e.message})`, { cause: e });
        });
      return where;
    } finally {
      wipe(slow, device, wrap);
    }
  }
  /** Closes the store. true: the memory is clear too. false: a remainder may be left there, which opens nothing. Throws if it is still open. */
  async lock() {
    let d = null;
    try {
      d = this.#read();
    } catch {}
    const was = this.#opened(),
      any = !!this.#openText();
    if (!any && (d?.unlock.mode === 'keychain' || !this.exists())) return true;
    try {
      this.#locked(() => this.#put(OPEN, JSON.stringify({ closed: crypto.randomUUID() })));
    } catch {
      fs.rmSync(path.join(this.home, OPEN), { force: true }); // if this fails too, the caller must hear it
    }
    let clear = true;
    for (const id of new Set([was.id, d?.store_id])) if (UUID.test(id)) clear = (await this.unlocked.drop(id, was.where)) && clear;
    return clear;
  }

  // ----- pausing works while locked too: the name waits in a small file until the next change -----
  #pauses() {
    try {
      return fs
        .readFileSync(path.join(this.home, PAUSES), { encoding: 'utf8', flag: fs.constants.O_RDONLY | NOFOLLOW })
        .split('\n')
        .filter(Boolean);
    } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw new Error(CHANGED, { cause: e });
    }
  }
  #takePauses(d) {
    const l = this.#pauses();
    for (const e of d.logins) if (l.includes(e.name)) e.paused = true;
  }
  /** final: the pause stands in the proven file. If not, it waits in the small file, which anyone who can write here can delete. */
  async pause(name) {
    this.get(name);
    this.#locked(() => {
      const fd = fs.openSync(
        path.join(this.home, PAUSES),
        fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | NOFOLLOW,
        0o600,
      );
      try {
        fs.writeSync(fd, name + '\n');
        fs.fsyncSync(fd);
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
      wipe(...Object.values(this.#open(d, wrap)));
    } finally {
      wipe(wrap);
    }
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
      e.sealed[k] = 'v1.' + encrypt(keys.items, p, aad);
      const back = decrypt(keys.items, e.sealed[k].slice(3), aad);
      if (!back.equals(p)) throw new Error('the sealed login did not read back. Nothing was saved');
      wipe(p, back);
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
      valid_until: valid_until ?? null,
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
    });
  }
  /** Copies the values of a login in, or in again after a password change. Its rules, count and pause stay as they are now. */
  async fill(e, values) {
    this.#values(values);
    return this.#change((d, keys) => {
      const x = this.#same(d, e);
      if (x.refs) x.previous = x.refs;
      delete x.refs;
      this.#seal(d, keys, x, values);
    });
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
    });
  }
  /** key: the login the approval was about. */
  used(name, key) {
    return this.#change((d) => {
      const e = this.#in(d, name);
      if (key !== undefined && this.#key(d, e) !== key) throw new Error('that login was changed meanwhile');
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
      keys = this.#open(d, await this.#wrapKey(d));
    try {
      const x = d.logins.find((l) => l.id === e.id);
      if (!x || !Object.hasOwn(x.sealed ?? {}, kind)) throw new Error('the login store no longer holds that');
      if (e.key && this.#key(d, x) !== e.key) throw new Error('that login was changed meanwhile');
      if (x.paused || this.#pauses().includes(x.name)) throw new Error('that login is paused');
      const p = decrypt(keys.items, x.sealed[kind].slice(3), itemAad(d.store_id, e, kind));
      try {
        return JSON.parse(p.toString('utf8')).v;
      } finally {
        wipe(p);
      }
    } finally {
      wipe(...Object.values(keys));
    }
  }
}
/** The saved logins of this folder, as every way into Hands must open them. */
export const savedLogins = (home, store = storeOn() ? new LoginStore(home) : null) => new Credentials(home, { store });
