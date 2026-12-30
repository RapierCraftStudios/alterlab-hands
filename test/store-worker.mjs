// SPDX-License-Identifier: Apache-2.0
// For store.test.mjs: uses one login again and again, until done or killed. The key is an invented one, given by the test.
import { LoginStore } from '../src/store.mjs';
const [home, key, times] = process.argv.slice(2),
  s = new LoginStore(home, { keys: { get: async () => Buffer.from(key, 'hex') } });
process.stdout.write('ready\n');
for (let i = 0; i < Number(times); i++) await s.used('shop');
