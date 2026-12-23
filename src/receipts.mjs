// SPDX-License-Identifier: Apache-2.0
// Append-only record. Each entry holds the hash of the one before and is signed with a key made on this computer, so an edit, a
// removed entry or a cut end shows. It does not protect against someone who can use the key itself (the same user on the same computer).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { hash } from './util.mjs';
const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms),
  LOG = 'receipts.jsonl',
  KEYFILE = 'receipts-key.pem',
  HEAD = 'receipts-head.json';
const pub = (k) => crypto.createPublicKey(k).export({ type: 'spki', format: 'der' }).toString('base64'),
  asKey = (b) => crypto.createPublicKey({ key: Buffer.from(b, 'base64'), format: 'der', type: 'spki' });
const sign = (k, s) => crypto.sign(null, Buffer.from(s), k).toString('base64'),
  good = (k, s, sig) => {
    try {
      return crypto.verify(null, Buffer.from(s), k, Buffer.from(sig, 'base64'));
    } catch {
      return false;
    }
  };
/** Short form of a key, to compare by eye. */
export const fingerprint = (b) => hash(b).slice(0, 32).match(/.{4}/g).join('-');
const entry = ({ hash: h, sig, ...e }) => ({ h, sig, body: JSON.stringify(e) });
export class Receipts {
  #key;
  constructor(home, run) {
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    this.home = home;
    this.file = path.join(home, LOG);
    this.run = run;
  }
  #locked(fn) {
    const l = this.file + '.lock',
      end = Date.now() + 5000;
    let fd;
    for (;;) {
      try {
        fd = fs.openSync(l, 'wx');
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        try {
          if (Date.now() - fs.statSync(l).mtimeMs > 4000) {
            fs.unlinkSync(l);
            continue;
          }
        } catch {
          continue;
        }
        if (Date.now() > end) throw new Error('receipts are locked by another process');
        nap(5);
      }
    }
    try {
      return fn();
    } finally {
      fs.closeSync(fd);
      try {
        fs.unlinkSync(l);
      } catch {}
    }
  }
  #last() {
    if (!fs.existsSync(this.file)) return {};
    const fd = fs.openSync(this.file, 'r');
    try {
      const size = fs.fstatSync(fd).size,
        n = Math.min(size, 262144),
        b = Buffer.alloc(n);
      fs.readSync(fd, b, 0, n, size - n);
      const l = b.toString('utf8').trim().split('\n').pop();
      return l ? JSON.parse(l) : {};
    } finally {
      fs.closeSync(fd);
    }
  }
  /** Made once, on first use, inside the lock. */
  #secret() {
    if (this.#key) return this.#key;
    const f = path.join(this.home, KEYFILE);
    if (!fs.existsSync(f))
      fs.writeFileSync(f, crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }), {
        mode: 0o600,
        flag: 'wx',
      });
    return (this.#key = crypto.createPrivateKey(fs.readFileSync(f)));
  }
  add(r) {
    return this.#locked(() => {
      const k = this.#secret(),
        l = this.#last(),
        count = l.n ?? (fs.existsSync(this.file) ? fs.readFileSync(this.file, 'utf8').split('\n').filter(Boolean).length : 0);
      const e = JSON.parse(JSON.stringify({ n: count + 1, run: this.run, at: new Date().toISOString(), ...r, prev: l.hash || '' }));
      e.hash = hash(JSON.stringify(e));
      e.sig = sign(k, e.hash);
      fs.appendFileSync(this.file, JSON.stringify(e) + '\n', { mode: 0o600 });
      const h = path.join(this.home, HEAD),
        body = `${e.n} ${e.hash}`;
      fs.writeFileSync(h + '.new', JSON.stringify({ n: e.n, hash: e.hash, sig: sign(k, body) }), { mode: 0o600 });
      fs.renameSync(h + '.new', h);
      return e;
    });
  }
  /** problems: what is wrong with the record, in words. Entries written before signing existed are counted, not trusted. */
  static read(home) {
    const f = path.join(home, LOG),
      kf = path.join(home, KEYFILE),
      problems = [],
      all = [];
    const key = fs.existsSync(kf) ? pub(fs.readFileSync(kf)) : '',
      k = key && asKey(key);
    let p = '',
      unsigned = 0,
      began = false;
    for (const l of fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\n').filter(Boolean) : []) {
      let x;
      try {
        x = JSON.parse(l);
      } catch {
        problems.push(`entry ${all.length + 1} cannot be read`);
        continue;
      }
      all.push(x);
      const { h, sig, body } = entry(x),
        n = all.length;
      if (hash(body) !== h) problems.push(`entry ${n} was changed`);
      else if (x.prev !== p) problems.push(`something is missing or moved before entry ${n}`);
      p = h;
      if (sig) began = true;
      if (sig ? !k || !good(k, h, sig) : began) problems.push(`entry ${n} is not signed by this computer's key`);
      else if (!sig) unsigned++;
    }
    let head = null;
    try {
      head = JSON.parse(fs.readFileSync(path.join(home, HEAD), 'utf8'));
    } catch {}
    if (key && all.length + problems.length && !head) problems.push('the end mark is missing');
    if (head && (!k || !good(k, `${head.n} ${head.hash}`, head.sig) || all[head.n - 1]?.hash !== head.hash))
      problems.push('the end of the record was cut off or changed');
    if (key && !began && all.length) problems.push('the signatures were removed');
    return { all, problems, intact: !problems.length, unsigned, signed: began, key };
  }
  /** One run as a file that others can check. It is signed as a whole too, so entries cannot be left out. */
  share(run = 'last') {
    const { all, problems } = Receipts.read(this.home);
    if (problems.length) throw new Error(`the record has problems, so it cannot be shared: ${problems[0]}`);
    const id = run === 'last' ? all.at(-1)?.run : run,
      entries = all.filter((e) => e.run === id);
    if (!entries.length) throw new Error(`no receipt for run ${run}`);
    if (entries.some((e) => !e.sig)) throw new Error('that run is from before receipts were signed');
    return this.#locked(() => {
      const k = this.#secret(),
        o = { hands_receipt: 1, run: id, made: new Date().toISOString(), entries };
      return { ...o, key: pub(k), sig: sign(k, JSON.stringify(o)) };
    });
  }
  /** Checks a shared file. ok means: unchanged since the holder of this key made it. Whose key it is, the reader has to know: compare the fingerprint. */
  static check(file) {
    const no = (why) => ({ ok: false, why });
    try {
      const { key, sig, ...o } = file,
        k = asKey(key);
      if (o.hands_receipt !== 1 || !Array.isArray(o.entries) || !o.entries.length) return no('not a Hands receipt');
      if (!good(k, JSON.stringify(o), sig)) return no('the file was changed, or signed with another key');
      for (const e of o.entries) {
        const { h, sig: s, body } = entry(e);
        if (hash(body) !== h || !good(k, h, s) || e.run !== o.run) return no(`entry ${e.n} was changed`);
      }
      return { ok: true, fingerprint: fingerprint(key), run: o.run, entries: o.entries.length };
    } catch {
      return no('not a Hands receipt');
    }
  }
  static markdown(home, run = 'last') {
    const { all, problems, signed, unsigned, key } = Receipts.read(home);
    if (!all.length) return 'No receipts yet.';
    const id = run === 'last' ? all.at(-1).run : run,
      rs = all.filter((e) => e.run === id),
      c = (s) => String(s ?? '').replace(/\|/g, '\\|');
    const result = (e) =>
      [
        e.passed
          ? 'let through, not checked'
          : e.done
            ? e.verified === true
              ? 'done, confirmed on the site'
              : e.verified === false
                ? 'done, NOT confirmed'
                : e.changed
                  ? 'page changed'
                  : 'no visible change'
            : 'not done',
        ...(e.sent || []).map((s) => 'sent ' + s),
        ...(e.held || []).map((s) => 'blocked ' + s),
        ...(e.dropped || []).map((s) => 'usage counter not sent ' + s),
      ].join('; ');
    const state = problems.length
      ? `ALTERED: ${problems.slice(0, 3).join('; ')}`
      : signed
        ? `intact and signed (key ${fingerprint(key)})${unsigned ? `; the first ${unsigned} entries are from before signing` : ''}`
        : 'intact (hash chain, not signed)';
    return (
      `# Hands receipt\n\nRun ${id}. Record ${state}. Typed text and query strings are left out.\n\n| Time | Account | Action | On | Approval | Result |\n|---|---|---|---|---|---|\n` +
      rs
        .map(
          (e) =>
            `| ${e.at.slice(11, 19)} | ${c(e.account || '-')} | ${c(e.do)} ${c(e.target)}${e.payment ? ` (${c(e.payment.amount)}, card ${c(e.payment.card)})` : ''} | ${c(e.url)} | ${c(e.approval)} | ${c(result(e))} |`,
        )
        .join('\n')
    );
  }
}
