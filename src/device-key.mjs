// SPDX-License-Identifier: Apache-2.0
// Where the key of the local login store lives: the system keychain, or for 8 hours in memory after a passphrase.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { readOwn } from './store-lock.mjs';
import { hash } from './util.mjs';
export const SERVICE = 'alterlab-hands';
export const EXIT = { failed: 1, none: 3, locked: 4, missing: 5, library: 6 };
export const UNLOCK_HOURS = 8;
/** What the keychain program may see of the environment: where the user's keychain is, and no more. */
const NEEDS = [
    'HOME',
    'USER',
    'LOGNAME',
    'LANG',
    'LC_ALL',
    'TMPDIR',
    'DISPLAY',
    'WAYLAND_DISPLAY',
    'XAUTHORITY',
    'XDG_RUNTIME_DIR',
    'DBUS_SESSION_BUS_ADDRESS',
    'SystemRoot',
  ],
  LONGEST = 1024; // the longest key is 48 bytes
const HELPER = fileURLToPath(new URL('./keychain-helper.mjs', import.meta.url)),
  TMPFS = [0x01021994, 0x858458f6]; // tmpfs, ramfs
const WHY = {
  [EXIT.locked]: 'the system keychain is locked, or access to it was refused',
  [EXIT.missing]: 'there is no system keychain here',
  [EXIT.library]: 'the keychain library is not installed for this system',
};
export class KeychainError extends Error {
  constructor(code) {
    super(WHY[code] || 'the system keychain did not answer');
    this.code = code;
  }
}
/** Resolves to a Buffer, null when there is no such entry, or true after a write. Throws a KeychainError. */
export function keychain(op, account, { store = 'default', secret, timeout = 60000, helper = HELPER } = {}) {
  return new Promise((ok, no) => {
    const p = spawn(process.execPath, [helper, op, store, account], {
        stdio: ['pipe', 'pipe', 'ignore'],
        windowsHide: true,
        env: Object.fromEntries(NEEDS.filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]])),
      }),
      out = [];
    let late = false,
      size = 0;
    const t = setTimeout(() => {
      late = true;
      p.kill('SIGKILL');
    }, timeout);
    p.stdin.on('error', () => {});
    p.stdout.on('data', (b) => {
      if ((size += b.length) <= LONGEST) return out.push(b);
      b.fill(0);
      late = true;
      p.kill('SIGKILL');
    });
    p.on('error', () => {
      clearTimeout(t);
      no(new KeychainError(EXIT.failed));
    });
    p.on('close', (code) => {
      clearTimeout(t);
      const v = Buffer.concat(out);
      out.forEach((b) => b.fill(0));
      if (code === 0 && !late) return ok(op === 'get' ? v : true);
      v.fill(0);
      if (code === EXIT.none && !late) return ok(null);
      no(new KeychainError(late ? EXIT.failed : code));
    });
    p.stdin.end(secret);
  });
}
/** The system keychain, holding the device key of one store. */
export const systemKeychain = {
  get: (id) => keychain('get', id),
  set: (id, secret) => keychain('set', id, { secret }),
  delete: (id) => keychain('delete', id),
};

// ----- after a passphrase: kept in memory only, with its end time -----
/** The per-user folder in memory, or '' when there is none. A folder on a disk is refused. */
export function memoryFolder(dir = process.env.XDG_RUNTIME_DIR) {
  try {
    const s = fs.statSync(dir);
    return s.isDirectory() && s.uid === process.getuid() && !(s.mode & 0o077) && TMPFS.includes(fs.statfsSync(dir).type) ? dir : '';
  } catch {
    return '';
  }
}
const place = (d) => 'folder-' + hash(d).slice(0, 32);
export class UnlockedKey {
  constructor({ now = Date.now, call = keychain, folder = memoryFolder } = {}) {
    this.now = now;
    this.call = call;
    this.folder = folder;
  }
  #file(id) {
    const d = this.folder();
    return d && path.join(d, `hands-logins-${id}`);
  }
  #kernel = (op, id, secret) => this.call(op, `unlocked-${id}`, { store: 'keyutils', secret, timeout: 10000 });
  /** The places this process would use: the kernel, and its own folder in memory by a name that does not say which. */
  places() {
    const d = this.folder();
    return ['kernel', ...(d ? [place(d)] : [])];
  }
  /** Resolves to where it is kept. */
  async keep(id, key) {
    if (process.platform !== 'linux') throw new Error('a passphrase is supported only on Linux for now');
    await this.drop(id);
    const end = Buffer.alloc(8);
    end.writeBigUInt64BE(BigInt(this.now() + UNLOCK_HOURS * 36e5));
    const v = Buffer.concat([end, key]);
    try {
      try {
        await this.#kernel('set', id, v);
        const back = await this.#kernel('get', id);
        if (back?.equals(v)) return back.fill(0) && 'kernel';
      } catch {}
      await this.#kernel('delete', id).catch(() => {});
      const f = this.#file(id);
      if (!f)
        throw new Error(
          'this computer has no memory-only place for the unlocked key (kernel keyring or XDG_RUNTIME_DIR), so it stays locked',
        );
      fs.writeFileSync(f, v, { mode: 0o600, flag: 'wx' });
      return 'folder';
    } finally {
      v.fill(0);
    }
  }
  /** tag: what the key must start with. An older key in one place must not hide the right one in the other. */
  async get(id, tag) {
    if (process.platform !== 'linux') return null;
    const f = this.#file(id);
    for (const from of [() => f && readOwn(f, LONGEST), () => this.#kernel('get', id)]) {
      let v = null;
      try {
        v = await from();
      } catch {}
      if (!v) continue;
      const end = v.length > 8 ? Number(v.readBigUInt64BE()) : 0;
      if (end > this.now() && end <= this.now() + UNLOCK_HOURS * 36e5) {
        if (!tag || v.subarray(8, 8 + tag.length).equals(tag)) return v.subarray(8);
        v.fill(0);
        continue;
      }
      v.fill(0);
      await this.drop(id);
      return null;
    }
    return null;
  }
  /** Clears it. Resolves to the places (see `places`) where it was looked for afterwards, and is gone. */
  async drop(id) {
    const done = [],
      d = this.folder();
    if (d)
      try {
        fs.rmSync(this.#file(id), { force: true });
        done.push(place(d));
      } catch {}
    if (process.platform !== 'linux') return [...done, 'kernel'];
    await this.#kernel('delete', id).catch(() => {});
    try {
      const left = await this.#kernel('get', id);
      if (!left) done.push('kernel');
      left?.fill?.(0);
    } catch (e) {
      if ([EXIT.missing, EXIT.library].includes(e.code)) done.push('kernel'); // there is no such place here
    }
    return done;
  }
}
