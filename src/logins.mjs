// SPDX-License-Identifier: Apache-2.0
// The one way to the saved logins, for every part of Hands. The local login store is not released: its files are not in the package, and
// they are loaded only when HANDS_LOCAL_STORE=1 is set.
import { Credentials } from './credentials.mjs';
export const storeOn = () => process.env.HANDS_LOCAL_STORE === '1';
/** What the store needs, or null when it is switched off. Switched on without its files, nothing goes on: the old list must not take over. */
export async function storeKit() {
  if (!storeOn()) return null;
  try {
    return { ...(await import('./store.mjs')), ...(await import('./device-key.mjs')) };
  } catch (e) {
    if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e;
    throw new Error(
      'HANDS_LOCAL_STORE is set, but the local login store is not released and not in this copy of Hands. Remove that setting',
      {
        cause: e,
      },
    );
  }
}
export async function savedLogins(home, store) {
  if (store === undefined) {
    const kit = await storeKit();
    store = kit && new kit.LoginStore(home);
  }
  return new Credentials(home, { store });
}
