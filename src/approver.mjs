// SPDX-License-Identifier: Apache-2.0
// One queue of questions for one person, however many accounts are running.
// `ask` shows the question to a person and resolves to true only on a clear yes. With no `ask`, nothing risky runs.
import { oneLine } from './util.mjs';
export class Approver {
  #tail = Promise.resolve();
  asked = 0;
  constructor(ask = null) {
    this.ask = ask;
  }
  request({ account, site, what }) {
    if (!this.ask) return Promise.resolve({ ok: false, by: 'nobody available to approve' });
    const text = `${account ? `[${account}] ` : ''}Hands wants to ${what}\non ${site}. Allow?`;
    const turn = this.#tail.then(async () => {
      this.asked++;
      try {
        return (await this.ask(text)) === true ? { ok: true, by: 'approved by the user' } : { ok: false, by: 'declined' };
      } catch (e) {
        return { ok: false, by: `could not ask: ${oneLine(e)}` };
      }
    });
    this.#tail = turn;
    return turn;
  }
}
