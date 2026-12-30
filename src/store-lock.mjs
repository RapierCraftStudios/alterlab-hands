// SPDX-License-Identifier: Apache-2.0
// One writer at a time for the login store, and which files and folders it trusts. A lock says which process holds it, well enough to tell
// later whether that process is gone. Only then is it taken over. Every file here has a name of its own maker, so a crash at any step
// leaves nothing that the next process cannot clear up.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
const text = (f) => {
    try {
      return fs.readFileSync(f, 'utf8').trim();
    } catch {
      return '';
    }
  },
  link = (f) => {
    try {
      return fs.readlinkSync(f);
    } catch {
      return '';
    }
  },
  HEX = '[0-9a-f]{12}';
/** When a process began: a number that is used again belongs to another one. '' if this cannot be known. */
const began = (pid) => {
  if (process.platform === 'linux') {
    const s = text(`/proc/${pid}/stat`);
    return s ? s.slice(s.lastIndexOf(')') + 2).split(' ')[19] || '' : '';
  }
  return String(spawnSync('/bin/ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', env: { LC_ALL: 'C' } }).stdout || '').trim();
};
let self;
/** This process: its number, when it began, and the system in which the number means something. */
export const me = () =>
  (self ??= {
    pid: process.pid,
    start: began(process.pid),
    boot: text('/proc/sys/kernel/random/boot_id'),
    ns: link('/proc/self/ns/pid'),
    host: text('/etc/machine-id') || os.hostname(),
  });
/** 'alive', 'dead', 'unknown' (from here it cannot be told), or 'none' (no such file). */
function holder(file) {
  let o;
  try {
    o = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return e.code === 'ENOENT' ? 'none' : 'unknown';
  }
  const m = me();
  if (!Number.isSafeInteger(o?.pid) || o.pid < 1 || o.host !== m.host) return 'unknown';
  if (o.boot !== m.boot) return o.boot && m.boot ? 'dead' : 'unknown';
  if (o.ns !== m.ns) return 'unknown';
  try {
    process.kill(o.pid, 0);
  } catch (e) {
    if (e.code === 'ESRCH') return 'dead';
  }
  const now = began(o.pid);
  return now && o.start && now !== o.start ? 'dead' : 'alive';
}
const gone = (f) => fs.rmSync(f, { force: true });
/** Removes a lock whose process is gone. Two at once must not: the second could remove a new lock. So each puts up a flag first and then looks
 *  for other flags. At least one of the two sees the other, and steps back. */
function clear(file, own) {
  if (holder(file) !== 'dead') return;
  const dir = path.dirname(file),
    base = path.basename(file),
    flag = `${file}.take.${path.basename(own).slice(base.length + 1)}`,
    isFlag = new RegExp(`^${base.replaceAll('.', '\\.')}\\.take\\.\\d+\\.${HEX}$`);
  fs.linkSync(own, flag); // the name and its content appear together
  try {
    for (const f of fs.readdirSync(dir)) {
      const other = path.join(dir, f);
      if (!isFlag.test(f) || other === flag) continue;
      const h = holder(other);
      if (h === 'dead') gone(other);
      else if (h !== 'none') return;
    }
    if (holder(file) === 'dead') gone(file);
  } finally {
    gone(flag);
  }
}
/** What processes that are gone have left: their own names for this lock, and flags. */
function tidy(file, own) {
  const dir = path.dirname(file),
    mine = new RegExp(`^${path.basename(file).replaceAll('.', '\\.')}\\.(take\\.)?(\\d+)\\.${HEX}$`);
  for (const f of fs.readdirSync(dir)) {
    const m = mine.exec(f),
      p = path.join(dir, f);
    if (!m || p === own) continue;
    let h = holder(p);
    // Cut off before anything was written into it: its name has the number, and it is old enough.
    if (h === 'unknown' && fs.statSync(p, { throwIfNoEntry: false })?.size === 0 && Date.now() - fs.statSync(p).mtimeMs > 60000) h = 'dead';
    if (h === 'dead') gone(p);
  }
}
/** Tries for the lock until `wait` is over. nap: how to wait in between. */
function* taking(file, wait) {
  const own = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}`,
    mine = JSON.stringify({ ...me(), id: crypto.randomUUID() }),
    end = Date.now() + wait;
  try {
    fs.writeFileSync(own, mine, { mode: 0o600, flag: 'wx' });
    for (;;) {
      try {
        fs.linkSync(own, file);
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
      }
      clear(file, own);
      if (Date.now() > end) throw new Error(`another Hands is changing the login store. Try again. If none is running, delete ${file}`);
      yield 2 + Math.random() * 12;
    }
    tidy(file, own);
  } catch (e) {
    gone(own);
    throw e;
  }
  return () => {
    if (text(file) === mine) gone(file); // only our own
    gone(own);
  };
}
const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
export function locked(file, fn, wait = 5000) {
  const t = taking(file, wait);
  let r;
  while (!(r = t.next()).done) nap(r.value);
  try {
    return fn();
  } finally {
    r.value();
  }
}
/** The same for work that takes a while. Not for a lock that `locked` uses too: in one process that would wait for itself. */
export async function lockedWhile(file, fn, wait = 60000) {
  const t = taking(file, wait);
  let r;
  while (!(r = t.next()).done) await new Promise((ok) => setTimeout(ok, r.value));
  try {
    return await fn();
  } finally {
    r.value();
  }
}

// ----- what is trusted -----
const OTHERS = (what) => `${what} can be read or changed by other users of this computer`;
/** The real folder. Refused if another user could put other files in its place: it, or a folder above it. */
export function ownFolder(dir) {
  const real = fs.realpathSync(dir);
  if (!process.getuid) return real;
  const uid = process.getuid();
  for (let d = real; ; d = path.dirname(d)) {
    const s = fs.statSync(d),
      here = d === real;
    if (!s.isDirectory() || !(s.uid === uid || (!here && s.uid === 0)) || (s.mode & 0o022 && (here || !(s.mode & 0o1000))))
      throw new Error(`${OTHERS(`the folder ${d}`)}. Set its access to 700 first`);
    if (d === path.dirname(d)) return real;
  }
}
/** An open file, if it is an ordinary one with one name, of this user only. */
export function ownFile(fd, max) {
  const s = fs.fstatSync(fd);
  if (!s.isFile() || s.nlink > 1 || s.size > max) throw new Error('shape');
  if (process.getuid && (s.uid !== process.getuid() || s.mode & 0o077))
    throw new Error(`${OTHERS('the login store')}. Set its access to 600 first`);
  return s;
}
const { O_RDONLY, O_NOFOLLOW = 0, O_NONBLOCK = 0 } = fs.constants;
/** No link is followed, and a pipe does not make it wait. */
export const PLAIN = O_NOFOLLOW | O_NONBLOCK;
/** The bytes of such a file, or null if there is none. */
export function readOwn(file, max) {
  let fd;
  try {
    fd = fs.openSync(file, O_RDONLY | PLAIN);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
  try {
    ownFile(fd, max);
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
