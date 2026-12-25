// SPDX-License-Identifier: Apache-2.0
// For acceptance.test.mjs: one whole sign-in in a process of its own, with the environment the test gives. PRELOAD: Playwright is loaded
// first, with its log on, and the setting is gone before Hands is loaded. Invented login.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { TRAP } from './trap-site.mjs';
const [cdp, url, page] = process.argv.slice(2);
if (process.env.PRELOAD) {
  await import('playwright-core');
  delete process.env.DEBUG;
  console.log('LOGGER ' + createRequire(import.meta.url)('playwright-core/lib/utilsBundle').debug.enabled('pw:protocol'));
}
const { Approver, Credentials, Receipts, Session } = await import('../src/index.mjs'),
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-sw-'));
let reads = 0;
const c = new Credentials(home, { read: async (x, { kind }) => (reads++, TRAP[kind]) });
c.add({ name: 'mine', origin: url, sources: { password: 'pass=web/shop' } });
const s = new Session({ cdp, credentials: c, receipts: new Receipts(home, 'x'), approver: new Approver(async () => true) });
await s.connect();
const o = await s.act({
  steps: [
    { do: 'goto', value: url + page },
    { do: 'fill', name: 'Password', credential: 'mine', field: 'password' },
    { do: 'click', name: 'Sign in' },
    { do: 'wait', value: 'Signed in' },
  ],
});
console.log('RESULT ' + o.replace(/\n/g, ' '));
console.log('READS ' + reads);
await s.close();
