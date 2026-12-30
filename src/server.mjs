// SPDX-License-Identifier: Apache-2.0
// MCP over stdio. Four tools. Questions go to the person through the client (elicitation), never to the model.
import fs from 'node:fs';
import readline from 'node:readline';
import { Approver } from './approver.mjs';
import { batch } from './profiles.mjs';
import { handover, replay, save } from './tasks.mjs';
import { oneLine } from './util.mjs';
const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const str = { type: 'string' },
  map = { type: 'object', additionalProperties: true };
export const tools = [
  {
    name: 'observe',
    description:
      'Read the page: text and elements with refs (e12), which stay valid while the element exists. query keeps lines containing any of the |-separated terms. text:true gives raw page text (code, files). full lifts the length limit.',
    inputSchema: { type: 'object', properties: { query: str, text: { type: 'boolean' }, full: { type: 'boolean' } } },
  },
  {
    name: 'act',
    description:
      'Run steps in order; returns what changed. Send every step you can predict in one call; it stops at the first failure. Target by ref, or by visible name (and role) on pages not seen yet. Each step waits for the page to settle. use runs an action the site declares (name, inputs), listed when the site opens: prefer it to clicking. query filters the returned page.',
    inputSchema: {
      type: 'object',
      required: ['steps'],
      properties: {
        query: str,
        steps: {
          type: 'array',
          items: {
            type: 'object',
            required: ['do'],
            properties: {
              do: {
                type: 'string',
                enum: ['goto', 'click', 'fill', 'select', 'press', 'wait', 'scroll', 'back', 'hover', 'drag', 'upload', 'use', 'pay'],
              },
              ref: str,
              name: str,
              role: str,
              value: { type: 'string', description: 'url, text, option, key, text to wait for, or file path for upload' },
              to: { type: 'string', description: 'drag: name of the element to drop on' },
              inputs: map,
              credential: {
                type: 'string',
                description: 'fill: name of a saved login of this site, instead of value. You never see the value',
              },
              field: { type: 'string', enum: ['username', 'password', 'code'] },
              card: str,
              amount: { type: 'string', description: 'pay: like 42.00' },
              currency: str,
              gone: { type: 'boolean', description: 'wait until the text is gone' },
              submit: { type: 'boolean', description: 'fill, then Enter' },
            },
          },
        },
      },
    },
  },
  {
    name: 'save',
    description:
      'Save a finished task so it can be rerun without a model. Call it on the page that shows the answer. steps: the # numbers of the steps that are really needed, in order, starting with a goto. chosen: required whenever the target of a step was picked by comparing content on the page (cheapest, newest, first result); replay then stops if that content changed. inputs: only values the user said will change between runs. answer: regex rules on the raw page text; find returns group 1; within narrows the text first; count returns the number of matches.',
    inputSchema: {
      type: 'object',
      required: ['task', 'steps', 'answer'],
      properties: {
        task: str,
        steps: { type: 'array', items: { type: 'integer' } },
        chosen: { type: 'array', items: { type: 'integer' } },
        inputs: { type: 'object', additionalProperties: str },
        answer: {
          type: 'array',
          items: {
            type: 'object',
            required: ['label', 'find'],
            properties: { label: str, find: str, within: str, count: { type: 'boolean' } },
          },
        },
      },
    },
  },
  {
    name: 'run',
    description: 'Rerun saved tasks without a model. Give profile to run in a named account; several accounts run at the same time.',
    inputSchema: {
      type: 'object',
      required: ['jobs'],
      properties: {
        parallel: { type: 'integer' },
        jobs: { type: 'array', items: { type: 'object', required: ['task'], properties: { task: str, profile: str, inputs: map } } },
      },
    },
  },
];
/** approver: only for programs that embed Hands and put the question to a person themselves. trustClient: the user has said that the AI tool
 *  shows our questions to them and never answers by itself. Hands cannot see that from here, so logins of the login store wait for it. */
export function serve({
  session,
  home,
  receipts,
  manifests,
  approver = new Approver(),
  input = process.stdin,
  output = process.stdout,
  onClose = () => process.exit(0),
  trustClient = false,
}) {
  const vouched = trustClient || !!approver.ask;
  const out = (o) => output.write(JSON.stringify({ jsonrpc: '2.0', ...o }) + '\n'),
    wait = new Map();
  let chain = Promise.resolve(),
    n = 0;
  if (session) Object.assign(session, { approver, vouched });
  const need = () => {
    if (!session) throw new Error('no browser connected: start with --cdp or --profile, or use run with a profile');
    return session;
  };
  async function call(name, a) {
    if (name === 'observe') return need().observe(a);
    if (name === 'act') return need().act(a);
    if (name === 'save') return save(need(), home, a);
    if (name !== 'run') throw new Error(`unknown tool ${name}`);
    const jobs = a.jobs || [],
      inAccounts = jobs.filter((j) => j.profile && j.profile !== session?.account),
      here = jobs.filter((j) => !inAccounts.includes(j)),
      r = [];
    for (const j of here) {
      await need().connect();
      r.push({ profile: session.account || '-', task: j.task, ...(await replay(session, home, j.task, j.inputs)) });
    }
    if (inAccounts.length)
      r.push(
        ...(await batch({
          home,
          jobs: inAccounts,
          parallel: Math.min(Math.max(1, a.parallel || 3), 8),
          approver,
          receipts,
          manifests,
          vouched,
        })),
      );
    return r
      .map(
        (x) =>
          `${x.profile} ${x.task}: ${
            x.ok
              ? Object.entries(x.answer)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(', ')
              : handover(x)
          }`,
      )
      .join('\n');
  }
  readline
    .createInterface({ input })
    .on('line', (l) => {
      if (!l.trim()) return;
      let m;
      try {
        m = JSON.parse(l);
      } catch {
        return out({ id: null, error: { code: -32700, message: 'not JSON' } });
      }
      if (!m.method) {
        wait.get(m.id)?.(m.result);
        wait.delete(m.id);
        return;
      }
      if (m.method === 'initialize') {
        if (m.params?.capabilities?.elicitation && !approver.ask)
          approver.ask = async (message) => {
            const r = await new Promise((ok) => {
              const id = 'h' + ++n;
              wait.set(id, ok);
              out({
                id,
                method: 'elicitation/create',
                params: {
                  message,
                  requestedSchema: {
                    type: 'object',
                    properties: { approve: { type: 'boolean', title: 'Allow this action' } },
                    required: ['approve'],
                  },
                },
              });
            });
            return r?.action === 'accept' && r.content?.approve === true;
          };
        return out({
          id: m.id,
          result: {
            protocolVersion: m.params?.protocolVersion || '2025-06-18',
            capabilities: { tools: {} },
            serverInfo: { name: 'hands', version: VERSION },
          },
        });
      }
      if (m.method === 'tools/list') return out({ id: m.id, result: { tools } });
      if (m.method === 'tools/call') {
        chain = chain
          .then(() => call(m.params.name, m.params.arguments || {}))
          .then(
            (text) => out({ id: m.id, result: { content: [{ type: 'text', text }] } }),
            (e) =>
              out({
                id: m.id,
                result: {
                  isError: true,
                  content: [{ type: 'text', text: 'Error: ' + (session ? session.redact.text(oneLine(e)) : oneLine(e)) }],
                },
              }),
          );
        return;
      }
      if (m.id !== undefined)
        out(m.method === 'ping' ? { id: m.id, result: {} } : { id: m.id, error: { code: -32601, message: 'method not found' } });
    })
    .on('close', () => chain.finally(onClose));
}
