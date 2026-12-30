// SPDX-License-Identifier: Apache-2.0
// The saved login of a browser test. As a rule it is read from a password manager, which is a stand-in. With HANDS_TEST_STORE=1 the same
// test runs with the values in the login store. Then the system keychain is the stand-in.
import { Credentials } from '../src/index.mjs';
export const STORED = process.env.HANDS_TEST_STORE === '1';
export const fakeKeys = () => {
  const m = new Map();
  return {
    m,
    get: async (id) => (m.has(id) ? Buffer.from(m.get(id)) : null),
    set: async (id, k) => void m.set(id, Buffer.from(k)),
    delete: async (id) => m.delete(id),
  };
};
export async function saved(home, { read, values, sources, ...login }) {
  if (!STORED) {
    const c = new Credentials(home, { read });
    c.add({ ...login, sources });
    return c;
  }
  const { LoginStore } = await import('../src/store.mjs'),
    store = new LoginStore(home, { keys: fakeKeys() }),
    put = ({ sources, ...x }, o) => store.put(x, Object.fromEntries(Object.keys(sources).map((k) => [k, values[k]])), o),
    open = store.open.bind(store),
    c = new Credentials(home, { store, read });
  await store.create();
  await put({ ...login, sources });
  // What a test does to a login of a password manager, done to one of the store. Each has to be waited for.
  c.add = put;
  c.set = async (name, { paused, ...rules }) => {
    if (paused !== undefined) await (paused ? store.pause(name) : store.resume(name));
    if (Object.keys(rules).length) await put({ ...login, sources, ...rules }, { replace: true });
  };
  store.open = async (e, kind) => {
    await c.read({}, { kind }); // counted, delayed or made to fail by the test
    return open(e, kind);
  };
  return c;
}
