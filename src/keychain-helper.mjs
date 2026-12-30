// SPDX-License-Identifier: Apache-2.0
// One keychain call, in a process of its own: when the system keychain does not answer, the library blocks the whole process
// (keyring-node issue 156), so the caller must be able to end it. The secret goes over pipes, never on a command line.
// Usage: node keychain-helper.mjs get|set|delete default|keyutils ACCOUNT. Exit code: see EXIT.
import fs from 'node:fs';
import { EXIT, SERVICE } from './device-key.mjs';
const [op, store, account] = process.argv.slice(2);
const end = (code) => {
  process.exitCode = code;
};
try {
  let Entry;
  try {
    ({ Entry } = await import('@napi-rs/keyring'));
  } catch {
    process.exit(EXIT.library);
  }
  // On Linux the store is always named: left open, the library quietly uses kernel memory, which is empty after a restart.
  const e = new Entry(SERVICE, account, { linux: { store: store === 'keyutils' ? 'keyutils' : 'secret-service' } });
  if (op === 'get') {
    const v = e.getSecret();
    if (!v) end(EXIT.none);
    else fs.writeSync(1, Uint8Array.from(v));
  } else if (op === 'set') e.setSecret(new Uint8Array(fs.readFileSync(0)));
  else if (op === 'delete') end(e.deleteCredential() ? 0 : EXIT.none);
  else end(EXIT.failed);
} catch (x) {
  end(x?.code === 'NoStorageAccess' ? EXIT.locked : ['PlatformFailure', 'NoDefaultStore'].includes(x?.code) ? EXIT.missing : EXIT.failed);
}
