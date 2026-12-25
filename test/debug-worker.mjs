// SPDX-License-Identifier: Apache-2.0
// For review-browser.test.mjs: one saved sign-in with the environment the test gives (Playwright's log switched on). Invented login.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Approver, Credentials, Receipts, Session } from '../src/index.mjs';
import { TRAP } from './trap-site.mjs';
const [cdp, url, page] = process.argv.slice(2),
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'hands-dw-')),
  c = new Credentials(home, { read: async (x, { kind }) => TRAP[kind] });
c.add({ name: 'mine', origin: url, sources: { password: 'pass=web/shop' } });
const s = new Session({ cdp, credentials: c, receipts: new Receipts(home, 'x'), approver: new Approver(async () => true) });
await s.connect();
const o = await s.act({
  steps: [
    { do: 'goto', value: url + page },
    { do: 'fill', name: 'Password', credential: 'mine', field: 'password' },
  ],
});
console.log('RESULT ' + o.replace(/\n/g, ' '));
await s.close();
