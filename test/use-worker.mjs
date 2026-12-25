// SPDX-License-Identifier: Apache-2.0
// For acceptance.test.mjs: a second program that changes the list of saved logins. It says when it starts and when it is done.
import fs from 'node:fs';
import { Credentials } from '../src/credentials.mjs';
const [home, what, mark] = process.argv.slice(2),
  c = new Credentials(home);
fs.writeFileSync(mark + '.ready', '');
if (what === 'use') c.used('mine');
else {
  c.remove('mine');
  c.add({ name: 'mine', origin: 'https://shop.example', sources: { password: 'pass=web/shop' } });
}
fs.writeFileSync(mark + '.done', '');
