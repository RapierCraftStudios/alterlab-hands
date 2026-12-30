// SPDX-License-Identifier: Apache-2.0
// What needs a person.
export const SIGNIN =
  /^(sign ?up|create (an? |your |my |free )*account|register|join( now| free| us| today)?(?=\s*$)|sign ?in|log ?in|continue with (google|apple|microsoft|facebook|github|email|sso))\b/i;
/** The button that sends a sign-in the user allowed with a saved login. Never one that opens an account or hands over to another provider. */
export const SIGNIN_SEND = /^(sign ?in|log ?in)\b(?!.*\b(with|via|using)\b)/i,
  SIGNIN_NEXT = /^(continue|next|verify|submit|confirm)$/i;
/** Made for a person with their own device in hand. The other words are also names of things that shops sell, so they count only as the whole
 *  text of a button, or after a word for signing in. */
export const PASSKEY =
  /\bpass ?-?keys?\b|^((use|try|continue|sign ?-?in|log ?-?in|verify|unlock|confirm|authenticate|approve|pay)\b.{0,40}\b)?(security key|(face|touch) ?id|windows hello|fingerprint)$/i;
/** A field for a code that was sent to the user, or that an app of theirs shows. Not a card's code: that has a rule of its own. */
export const SENT_CODE =
  /\b(otp|2fa|mfa|totp)\b|\bone[- ]?time[ _-]?pass(word|code)\b|\b(one[- ]?time|verification|verify|confirmation|authenticat\w*|two[- ](factor|step)|log ?-?in|sign ?-?in|sms|text message|\d[- ]digit|[5-9][- ]digit security)[ _-]?(pass)?(code|pin)\b|\b(verification|log ?-?in|sign ?-?in) security code\b|\bcode (from|in) (your|the) (app|text|sms|e-?mail|phone|authenticat\w*|message)|\bcode (we |that was |was )?(just )?(sent|texted|e-?mailed)\b/i;
const RISKY =
  /\b(delete|remove|erase|destroy|send|pay|buy|order|place|bid|sell|trade|donate|deposit|withdraw|redeem|publish|post|submit|confirm|transfer|cancel (my|the|subscription|order|plan|account)|close (my|the|account)|unsubscribe|log ?out|sign ?out|invite|revoke|purchase|checkout|archive|save|approve|accept|reject|reset|disable|deactivate|terminate|deploy)\b/i;
// Words that are also nouns ("Order history"), and controls that only change what a list shows ("Order by price", "Remove filter").
const NOUN = /^(order|post|purchase|transfer|archive|invite|payment)s? (history|status|details?|list|overview|summary|#?\d[\w-]*)$/i,
  LIST = /\b(filters?|sort(ing)?|search|order(ed)? by)\b/i,
  KEEPS = /\b(save|delete|send|post|publish|submit)\b/i;
/** Asked before the step runs: labels that announce a change. Every other control is judged by what it really sends (session.mjs, onSend). */
const announces = (own) => RISKY.test(own) && !NOUN.test(own.trim()) && !(LIST.test(own) && !KEEPS.test(own));
export function needsApproval(st, t = { role: '', own: '' }) {
  if (st.do === 'click') return announces(t.own);
  if (st.do === 'press')
    return ['Enter', 'Space', ' '].includes(st.value)
      ? ['button', 'link', 'menuitem'].includes(t.role) && announces(t.own)
      : /\+/.test(st.value || '') && !/^(shift\+tab|(control|meta)\+[acf])$/i.test(st.value);
  return false;
}
// Labels can lie, so the page's own requests and socket messages are checked too (see session.mjs, onSend).
/** Same site by host name. Errs towards "same", which means asking. */
export function sameSite(a, b) {
  const h = (u) => {
      try {
        return new URL(u).hostname;
      } catch {
        return '';
      }
    },
    x = h(a),
    y = h(b);
  if (!x || !y) return false;
  if (x === y) return true;
  const two = (s) => (/^[\d.]+$|:/.test(s) ? s : s.split('.').slice(-2).join('.'));
  return two(x) === two(y);
}
/** Is this the login's own host (another port), or one below it? www.shop.example owns api.shop.example. No guess from the last two parts of a
 *  name: under co.uk or github.io they belong to different people. */
export function ownAddress(url, origin) {
  const h = (u) => new URL(u).hostname.toLowerCase();
  try {
    const own = h(origin).replace(/^www\.(?=.*\.)/, ''),
      to = h(url);
    return to === h(origin) || (!/^[\d.]+$|:/.test(own) && own.includes('.') && (to === own || to.endsWith('.' + own)));
  } catch {
    return false;
  }
}
/** Does the request carry a sign-in the page added itself? Then it acts for the user, even on another domain. */
export const signedRequest = (headers = {}) =>
  Object.keys(headers).some((h) => /^(authorization|x-(api|auth|access|csrf|xsrf|session)[-\w]*|apikey|api-key)$/i.test(h));
/** A GraphQL query reads; a mutation, or anything we cannot parse, does not. */
export function graphqlRead(url, body) {
  if (!/graphql/i.test(url) || !body) return false;
  try {
    return []
      .concat(JSON.parse(body))
      .every((q) => typeof q.query === 'string' && !/\b(mutation|subscription)\b/.test(q.query.replace(/"(\\.|[^"\\])*"|#[^\n]*/g, '')));
  } catch {
    return false;
  }
}

// ----- addresses that act: some sites change data on a plain link. We cannot know, so anything that reads like an action asks. -----
const VERB = new Set(
  'delete remove destroy erase trash add create insert update save set toggle enable disable activate deactivate cancel confirm approve accept reject deny decline publish unpublish archive unarchive restore send resend submit pay buy purchase subscribe unsubscribe follow unfollow like unlike vote upvote downvote block unblock mute join leave invite revoke reset transfer mark logout signout claim redeem renew clear empty close reopen assign unassign lock unlock pin unpin execute boost bump promote demote relist extend pause resume dismiss snooze flag star unstar favorite unfavorite bookmark checkin restart retry rerun'.split(
    ' ',
  ),
);
const READ = new Set(
  'view show list search find edit new get read open print preview download sort filter history raw browse display index page diff info compare render query'.split(
    ' ',
  ),
);
const words = (s) => {
  try {
    s = decodeURIComponent(s);
  } catch {}
  return s
    .replace(/\.\w{1,5}$/, '')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter(Boolean);
};
// Longer names are titles ("how-to-delete-your-account"), not actions.
const acts = (s) => {
  const w = words(s);
  return w.length > 0 && w.length <= 3 && (VERB.has(w[0]) || VERB.has(w.at(-1)) || /^(log|sign) (out|off)$/.test(w.join(' ')));
};
/** Why opening this address might change something, or ''. script: a page script's own GET. Those are nearly always reads, so an unknown "action=" is no reason to ask; a verb still is. */
export function actingUrl(url, script = false) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return '';
  }
  if (!/^https?:$/.test(u.protocol)) return '';
  const seg = u.pathname.split('/').find(acts);
  if (seg) return `"${seg}" in the address`;
  for (const [k, v] of u.searchParams) {
    if (/^(_?(csrf|xsrf)([-_]?token)?|_wpnonce|nonce|sesskey|authenticity_token|form_key)$/i.test(k))
      return `a one-time code (${k}) in the address`;
    if (/^(action|do|op|cmd|command|act|_?method)$/i.test(k)) {
      const w = words(v);
      if (v && !(script && !acts(v)) && !(w.length && (READ.has(w[0]) || READ.has(w.at(-1))) && !acts(v)))
        return `"${k}=${v.slice(0, 40)}" in the address`;
    } else if (acts(k)) return `"${k}" in the address`;
  }
  return '';
}
/** The same for an image, script or other part of a page. Icons are often named after actions ("/icons/delete.svg"), so a plain file counts only if its address also says what to act on. */
export function actingAsset(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return '';
  }
  const file = /\.(png|jpe?g|gif|svg|webp|avif|ico|bmp|m?js|css|woff2?|mp[34]|webm|json|map|wasm)$/i.test(u.pathname);
  return file &&
    ![...u.searchParams.keys()].some(
      (k) => !/^(v|ver|version|rev|w|h|width|height|q|quality|fit|format|fm|auto|dpr|crop|s|size|t|ts|_|hash|cb|theme|color)$/i.test(k),
    )
    ? ''
    : actingUrl(url, true);
}
/** A beacon to an address that only counts visits. The page never sees an answer to a beacon, so leaving it unsent breaks nothing. */
export function counter(url) {
  let w;
  try {
    w = words(new URL(url).pathname.replaceAll('/', ' '));
  } catch {
    return false;
  }
  return (
    !w.some((x) => VERB.has(x)) &&
    w.some((x) => /^(analytics|telemetry|metrics?|collect|beacon|rum|vitals|stats|track|tracking|pageview|csp|impressions?)$/.test(x))
  );
}
/** Many sites send a search or filter as a POST. Only when the address ends in such a word: "/api/search" yes, "/api/save-search" no.
 * This trusts the address: a site that writes behind such an address cannot be told apart, so every one let through is logged (session.mjs). */
export function lookupPost(method, url, body = '') {
  if (method !== 'POST' || actingUrl(url) || /["&?]?\b(action|op|operation|cmd|command|method|mutation)"?\s*[:=]/i.test(body || ''))
    return false;
  let w;
  try {
    w = words(new URL(url).pathname.split('/').filter(Boolean).at(-1) || '');
  } catch {
    return false;
  }
  return (
    w.length > 0 &&
    w.length <= 2 &&
    /^(search|query|filter|lookup|autocomplete|suggest|suggestions|typeahead)$/.test(w.at(-1)) &&
    !VERB.has(w[0]) &&
    !/^(new|make|store|report|log|track|share)$/.test(w[0])
  );
}
/** The reload channel of a development server on this computer. It carries no user data and is never a site's own socket. */
export const devSocket = (url) =>
  /^wss?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?\/(_next\/webpack-hmr|__webpack_hmr|sockjs-node\/)/.test(url);
/** Socket messages that only keep the line open or ask for data. Everything else, including binary, may be a write. */
export function socketRead(text) {
  if (typeof text !== 'string') return false;
  const t = text.trim();
  if (/^(ping|pong|heartbeat|hb|[0123]|4[01].{0,200}|)$/i.test(t)) return true;
  let m;
  try {
    m = JSON.parse(t);
  } catch {
    return false;
  }
  if (!m || typeof m !== 'object') return false;
  if (Array.isArray(m)) return m.length === 5 && m[3] === 'heartbeat';
  const kind = String(m.type ?? m.event ?? m.op ?? m.action ?? m.method ?? '').toLowerCase();
  if (/^(ping|pong|heartbeat|keep-?alive|ka)$/.test(kind)) return true;
  const q = m.payload?.query ?? m.query;
  if (typeof q === 'string')
    return (
      /^(subscribe|start|query)?$/.test(kind) &&
      graphqlRead('/graphql', JSON.stringify({ query: q.replace(/^\s*subscription\b/, 'query') }))
    );
  return /^(subscribe|unsubscribe|connection_init|connection_terminate|complete)$/.test(kind) && JSON.stringify(m).length < 2000;
}

// ----- links with no hint: on a site where the user is signed in, a link must look like a page, or it asks -----
const PAGE = new Set(
  'item product post article story news user profile member author team group order issue ticket job question answer topic thread comment category tag search page section chapter book film movie video watch album song photo image gallery event place map city country company brand shop store listing property recipe course lesson doc guide help faq wiki blob tree commit raw file folder project repo package release version report invoice receipt account address status settings profile message conversation chat calendar day week month year view show browse detail read index mail inbox p dp pull'.split(
    ' ',
  ),
);
const PAGE_KEY =
  /^(q|query|search|s|k|keywords?|page|p|per_?page|limit|offset|start|cursor|after|before|sort|order|order_?by|dir|filter|tab|view|lang|hl|locale|gl|ref|referrer|source|from|to|range|date|year|month|min.*|max.*|size|v|t|utm_\w+|gclid|fbclid|msclkid|_rsc)$/i;
// "checkout-3ds", "setup-2fa": words, not numbers.
const wordy = (s) => /[a-z]{4,}/i.test(s) && !/\d/.test(s.replace(/(^|-)\d[a-z]{1,3}(?=-|$)/gi, '$1'));
const isId = (s) =>
  (!wordy(s) && !/^((19|20)\d\d|v\d[\w.]*|\d+(\.\d+)+|[a-z]{3,}\d{1,2})$/i.test(s) && (/\d/.test(s) || isToken(s))) || isToken(s);
const isToken = (s) =>
  /^[\w-]{16,}$/.test(s) &&
  (/^[0-9a-f-]+$/i.test(s) || (/[a-z]/.test(s) && /[A-Z]/.test(s) && !/[-_]/.test(s) && !/^([A-Z]?[a-z]{2,})+$/.test(s)));
const isPage = (s) => {
  const w = words(s).at(-1) || '';
  return PAGE.has(w) || (w.length > 3 && /[^su]s$/.test(w));
};
const isTitle = (s) => !isToken(s) && words(s).filter((w) => w.length > 1).length >= 3;
const parts = (u) =>
  u.pathname
    .split('/')
    .filter(Boolean)
    .map((s) => {
      try {
        return decodeURIComponent(s);
      } catch {
        return s;
      }
    });
/** A code in the address can act for its owner even without a sign-in. */
export const hasToken = (url) => {
  try {
    const u = new URL(url);
    return parts(u).some(isToken) || [...u.searchParams.values()].some(isToken);
  } catch {
    return true;
  }
};
/** Why this address does not look like a page, or ''. A number has to belong to a thing ("/orders/55"), not to an unknown word ("/go/55"). */
export function unclear(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return '';
  }
  if (!/^https?:$/.test(u.protocol)) return '';
  const p = parts(u),
    file = /\.(html?|md|txt|json|xml|ya?ml|csv|pdf|png|jpe?g|gif|svg|webp|mjs|js|ts|css|py|go|rs)$/i.test(p.at(-1) || '');
  let word = '',
    id = false;
  if (!file)
    for (const [i, s] of p.entries()) {
      if (i === p.length - 1 && isTitle(s)) break;
      if (/^\d{1,2}$/.test(s) && (/^(19|20)\d\d$/.test(p[i - 1]) || /^(19|20)\d\d$/.test(p[i - 2]))) continue; // a date
      if (isId(s)) {
        if (!isPage(word)) return `"/${word ? word + '/' : ''}${s.slice(0, 30)}" does not look like a page`;
        id = true;
      } else {
        if (id && !isPage(s)) return `"/${s.slice(0, 40)}" after a number does not look like a page`;
        word = s;
      }
    }
  for (const [k, v] of u.searchParams)
    if (!PAGE_KEY.test(k) && isId(v) && !isPage(word)) return `"${word}?${k}=${v.slice(0, 30)}" does not look like a page`;
  return '';
}
