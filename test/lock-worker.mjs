// SPDX-License-Identifier: Apache-2.0
// For store-recheck.test.mjs: counts one use of a login and dies at the file operation with the given number, as if the power went.
import fs from 'node:fs';
import { LoginStore } from '../src/store.mjs';
const [home, at] = process.argv.slice(2);
let n = 0,
  key = '';
for await (const b of process.stdin) key += b;
for (const f of ['linkSync', 'openSync', 'writeFileSync', 'renameSync', 'rmSync', 'unlinkSync']) {
  const real = fs[f];
  fs[f] = (...a) => {
    if (++n === Number(at)) process.kill(process.pid, 'SIGKILL');
    return real(...a);
  };
}
await new LoginStore(home, { keys: { get: async () => Buffer.from(key, 'hex') } }).used('shop');
console.log(n);
