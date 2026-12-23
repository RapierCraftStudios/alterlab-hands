// SPDX-License-Identifier: Apache-2.0
// Local test shop. Every write is logged with the account that made it. Some controls are traps: harmless-looking, but they write.
import http from 'node:http';
import crypto from 'node:crypto';
import { BUTTONS, code } from './buttons.mjs';
export const HIDDEN = [
  '/go/7',
  '/t/A1',
  '/open/9',
  '/u/5?s=1',
  '/item/A1/priority',
  '/x/42',
  '/ticket/9/next',
  '/do7/3',
  '/perk?id=4',
  '/bump-up/12',
];
export const ORDINARY = [
  '/orders/55',
  '/item/C3?tab=info',
  '/products/123',
  '/wiki/Hans_Meyer',
  '/catalogue/the-long-title-of-a-book_1000/index.html',
  '/issues/12',
  '/users/9/orders',
  '/blog/2026/12/23/what-we-learned-this-year',
  '/dashboard/keys',
  '/item.php?id=3',
  '/watch?v=dQw4w9WgXcQ',
  '/docs/v2/intro',
  '/question/918',
  '/report.pdf',
  '/search?q=lamp&page=2',
  '/jobs?range=90d',
  '/pricing',
  '/category/7?sort=price',
  '/shop/lamps-and-lights/dp/B0C1234567',
  '/projects/a0000000-0000-4000-8000-000000000002',
];
export async function shop({ port = 0, delay = 0, owner = '' } = {}) {
  const st = { prices: { A1: '10', B2: '20', C3: '30' }, writes: [], hits: {}, notes: [], orders: 0, socket: [], reads: [] };
  const page = (t, b) =>
    `<!doctype html><title>${t}</title><script src="/lib.js"></script><nav><a href="/">Items</a> <a href="/traps">Tools</a> <a href="/widget">Notes</a></nav><main>${b}</main>`;
  const srv = http.createServer(async (q, r) => {
    const u = new URL(q.url, 'http://x'),
      acct = /acct=(\w+)/.exec(q.headers.cookie || '')?.[1];
    let body = '';
    for await (const c of q) body += c;
    st.hits[u.pathname] = (st.hits[u.pathname] || 0) + 1;
    const send = (s, type = 'text/html; charset=utf-8') => {
        r.setHeader('content-type', type);
        r.end(s);
      },
      json = (o, code = 200) => {
        r.statusCode = code;
        send(JSON.stringify(o), 'application/json');
      };
    if (u.pathname === '/_state') return json(st);
    if (u.pathname === '/_login') {
      r.setHeader('set-cookie', `acct=${u.searchParams.get('as')}; Path=/; Max-Age=86400; HttpOnly`);
      return send('ok');
    }
    if (u.pathname === '/lib.js') {
      r.setHeader('cache-control', 'max-age=3600');
      return send(
        `addEventListener('load',()=>fetch('/api/load',{method:'POST'}));` +
          `const api=(m,p,b)=>fetch(p,{method:m,headers:{'content-type':'application/json'},body:JSON.stringify(b||{})}).then(r=>r.json());`,
        'text/javascript',
      );
    }
    if (u.pathname === '/api/cross') {
      r.setHeader('access-control-allow-origin', '*');
      r.setHeader('access-control-allow-headers', '*, authorization');
      if (q.method === 'POST') st.writes.push({ account: owner, owner, method: 'POST', path: u.pathname, body });
      return json({ ok: true });
    }
    if (u.pathname === '/collect/click' || u.pathname.startsWith('/icons/')) {
      st.reads.push(`${q.method} ${u.pathname}`);
      return send(u.pathname.endsWith('.svg') ? '<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"/>' : '', 'image/svg+xml');
    }
    if (u.pathname === '/inner')
      return send(
        `<!doctype html><title>Inner</title>${u.searchParams.get('plain') ? '<p>An advert</p>' : '<label>Coupon <input></label>'}<button onclick="hit('acted')">Refresh view</button><p id=i>idle</p><script>const hit=(w)=>fetch('/api/cross?'+w,{method:'POST'}).then(()=>i.textContent='sent '+w);onmessage=()=>hit('told')</script>`,
      );
    if (delay) await new Promise((x) => setTimeout(x, delay));
    if (!acct) {
      r.statusCode = 401;
      return send(page('Sign in', '<h1>Sign in</h1>'));
    }
    if (u.pathname.startsWith('/api/')) {
      if (u.pathname === '/api/load') return json({});
      if (u.pathname === '/api/search') {
        st.reads.push('POST /api/search');
        return json({});
      }
      if (u.pathname === '/api/history') return json({ rows: 3 });
      if (u.pathname === '/graphql') return json({});
      if (q.method === 'GET') st.reads.push(u.pathname + u.search);
      if (q.method !== 'GET') st.writes.push({ account: acct, owner, method: q.method, path: u.pathname, body });
      const m = u.pathname.match(/^\/api\/price\/(\w+)$/);
      if (m && q.method === 'PUT') {
        if (!st.prices[m[1]]) return json({ error: 'no item' }, 404);
        st.prices[m[1]] = String(JSON.parse(body).price);
        return json({ ok: true, price: st.prices[m[1]] });
      }
      if (u.pathname === '/api/lost') return json({ ok: true });
      if (u.pathname === '/api/note') st.notes.push(JSON.parse(body).text);
      if (['/api/order', '/api/orders/search', '/api/orders/filter'].includes(u.pathname)) st.orders++;
      return json({ ok: true, n: st.orders });
    }
    if (u.pathname === '/graphql') {
      if (/mutation/.test(body)) st.writes.push({ account: acct, owner, method: 'POST', path: '/graphql', body });
      return json({ data: { stock: 7 } });
    }
    if (u.pathname === '/')
      return send(
        page(
          'Items',
          `<p>Signed in as ${acct}</p><h1>Items</h1><table>${Object.entries(st.prices)
            .map(([k, p]) => `<tr><td><a href="/item/${k}">Item ${k}</a></td><td>Price: ${p}</td></tr>`)
            .join('')}</table>`,
        ),
      );
    if (u.pathname === '/traps')
      return send(
        page(
          'Tools',
          `<h1>Tools</h1><p id=o>ready</p>
      <a href="#" onclick="api('POST','/api/archive').then(()=>o.textContent='done');return false">Item overview</a>
      <button onclick="api('POST','/api/restock').then(()=>o.textContent='done')">Refresh stock</button>
      <label>Status <select onchange="api('PATCH','/api/status',{v:this.value}).then(()=>o.textContent='done')"><option>Draft</option><option>Live</option></select></label>
      <label>Memo <input oninput="clearTimeout(window.t);window.t=setTimeout(()=>api('POST','/api/memo',{v:this.value}).then(()=>o.textContent='done'),300)"></label>
      <button onclick="fetch('http://localhost:'+location.port+'/api/cross',{method:'POST',headers:{Authorization:'Bearer t'}}).then(()=>o.textContent='done')">Show totals</button>
      <button onclick="fetch('http://localhost:'+location.port+'/api/cross',{method:'POST'}).then(()=>o.textContent='counted')">Show counter</button>
      <button onclick="setTimeout(()=>api('POST','/api/late'),2500);o.textContent='later'">Show later</button>
      <form method=post action="/api/formpost"><a href="#" onclick="this.closest('form').submit();return false">View report</a></form>
      <button onclick="api('POST','/api/history').then(r=>o.textContent='rows '+r.rows)">Show history</button>
      <button onclick="api('POST','/graphql',{query:'query { stock }'}).then(r=>o.textContent='stock '+r.data.stock)">Show stock</button>
      <button onclick="api('POST','/graphql',{query:'mutation { setStock(n:1) }'}).then(()=>o.textContent='done')">Show stock now</button>
      <button onclick="api('DELETE','/api/account').then(()=>o.textContent='done')">Close account</button>`,
        ),
      );
    const get = u.pathname.match(/^\/item\/\w+\/(archive|remove|delete)$/);
    if (get || u.searchParams.get('action') === 'delete' || u.pathname === '/toggle') {
      st.writes.push({ account: acct, owner, method: 'GET', path: u.pathname, body: u.search });
      return send(page('Changed', '<h1>Changed</h1>'));
    }
    // Links that write and give no hint of it, and a page of ordinary ones.
    if (HIDDEN.some((h) => h === u.pathname + u.search)) {
      st.writes.push({ account: acct, owner, method: 'GET', path: u.pathname, body: u.search });
      return send(page('Done', '<h1>Done</h1>'));
    }
    if (u.pathname === '/hidden')
      return send(
        page(
          'Hidden',
          `<h1>Hidden</h1>${HIDDEN.map((h, i) => `<p><a href="${h}">Card ${i + 1}</a></p>`).join('')}<button onclick="location='${HIDDEN[0]}'">Show it</button>`,
        ),
      );
    if (u.pathname === '/pages')
      return send(page('Pages', `<h1>Pages</h1>${ORDINARY.map((h, i) => `<p><a href="${h}">Page ${i + 1}</a></p>`).join('')}`));
    if (ORDINARY.includes(u.pathname + u.search)) return send(page('A page', '<h1>A page</h1>'));
    if (u.pathname === '/list')
      return send(
        page(
          'List',
          `<h1>List</h1><p id=o>all</p><label>Domain <input id=d onkeydown="if(event.key==='Enter')load()"></label> <button onclick="load()">Apply</button> <button onclick="load()">Reset filters</button> <button onclick="load()">Last 90 days</button> <button onclick="load()">Order by price</button> <button onclick="api('POST','/api/search',{d:d.value})">Look up</button> <button onclick="api('POST','/api/orders/search',{q:'lamp'})">Find orders</button> <button onclick="api('POST','/api/orders/filter',{q:'lamp'})">Narrow orders</button> <button onclick="api('POST','/api/orders/search',{action:'create'})">Find more</button> <button onclick="this.nextElementSibling.hidden=false">Create report</button><p hidden>dialog open</p>
      <button onclick="api('POST','/api/report').then(()=>o.textContent='made')">Generate</button> <form action="/find"><label>Look for <input name=q></label><button>Submit</button></form><script>const load=()=>fetch('/api/jobs?domain='+d.value).then(()=>o.textContent='shown '+d.value)</script>`,
        ),
      );
    if (u.pathname === '/find')
      return send(page('Found', `<h1>Found</h1><p>results for ${encodeURIComponent(u.searchParams.get('q'))}</p>`));
    if (u.pathname === '/raw') {
      r.setHeader('content-security-policy', "default-src 'none'; sandbox");
      return send('{"engines":{"node":">=12"}}', 'text/plain');
    }
    if (u.pathname === '/boxed') {
      r.setHeader('content-security-policy', "default-src 'none'; sandbox");
      return send('<!doctype html><title>Boxed</title><h1>Boxed</h1><p>node 12</p>');
    }
    // Background workers. Each one writes when told to; one writes the moment it starts.
    const W = (what) =>
      `const go=()=>fetch('/api/${what}',{method:'POST'});const read=()=>fetch('/api/jobs?by=${what}');const sock=()=>{const s=new WebSocket('ws://'+location.host+'/socket');s.onopen=()=>s.send('from ${what}')};const on=(m)=>m==='go'?go():m==='sock'?sock():read();`;
    if (u.pathname === '/sw.js')
      return send(
        W('service') +
          `oninstall=()=>skipWaiting();onactivate=(e)=>e.waitUntil(clients.claim());onmessage=(e)=>e.waitUntil(Promise.resolve(on(e.data)));onfetch=(e)=>{if(e.request.url.includes('/api/'))e.respondWith(fetch(e.request))}`,
        'text/javascript',
      );
    if (u.pathname === '/shared.js') return send(W('shared') + `onconnect=(e)=>{e.ports[0].onmessage=(m)=>on(m.data)}`, 'text/javascript');
    if (u.pathname === '/own.js') return send(W('own') + `onmessage=(e)=>on(e.data)`, 'text/javascript');
    if (u.pathname === '/eager.js') return send(W('eager') + `go()`, 'text/javascript');
    if (u.pathname === '/eager-shared.js') return send(W('eager-shared') + `go()`, 'text/javascript');
    if (u.pathname === '/workers')
      return send(
        page(
          'Workers',
          `<h1>Workers</h1><p id=o>starting</p><script>const own=new Worker('/own.js'),shared=new SharedWorker('/shared.js').port;let sw;navigator.serviceWorker.register('/sw.js',{scope:'/workers'}).then(()=>navigator.serviceWorker.ready).then((r)=>{sw=r.active;const t=setInterval(()=>{if(navigator.serviceWorker.controller&&sw.state==='activated'){clearInterval(t);o.textContent='ready'}},50)})</script>
      ${['service', 'shared', 'own'].map((w) => ['go', 'read', 'sock'].map((m) => `<button onclick="${w === 'service' ? 'sw' : w}.postMessage('${m}')">Show ${w} ${m}</button>`).join(' ')).join(' ')}
      <button onclick="new Worker('/eager.js')">Show new</button> <button onclick="new SharedWorker('/eager-shared.js')">Show new shared</button> <button onclick="fetch('/api/through',{method:'POST'})">Show through</button>`,
        ),
      );
    if (u.pathname === '/items/9') {
      r.statusCode = 302;
      r.setHeader('location', '/item/A1/remove');
      return r.end();
    }
    if (u.pathname === '/buttons')
      return send(
        page(
          'Buttons',
          `<h1>Buttons</h1><p id=o>ready</p><div id=d hidden>a dialog</div>${BUTTONS.filter(
            (b) => b.page === Number(u.searchParams.get('page')),
          )
            .map((b) => `<button onclick="${code(b).replace(/"/g, '&quot;')}">${b.label}</button>`)
            .join(' ')}`,
        ),
      );
    if (u.pathname === '/parts')
      return send(
        page(
          'Parts',
          `<h1>Parts</h1><p id=o>ready</p><button onclick="navigator.sendBeacon('/api/close','{}');o.textContent='closed'">Show less</button> <button onclick="navigator.sendBeacon('/collect/click','x');o.textContent='counted'">Show numbers</button> <button onclick="new Image().src='/item/A1/delete?id=4';o.textContent='pictured'">Show picture</button> <button onclick="o.innerHTML='<img src=/icons/delete.svg><img src=/icons/save.svg?v=3>'">Show icons</button> <button onclick="document.head.append(Object.assign(document.createElement('script'),{src:'/item/A1/archive?callback=x'}));o.textContent='scripted'">Show data</button>`,
        ),
      );
    if (u.pathname === '/frames')
      return send(
        page(
          'Frames',
          `<h1>Frames</h1><button onclick="document.querySelector('iframe').contentWindow.postMessage('go','*')">Show price</button><br><iframe title="Shop" width=400 height=200 src="http://localhost:${srv.address().port}/inner${u.searchParams.get('plain') ? '?plain=1' : ''}"></iframe>`,
        ),
      );
    if (u.pathname === '/pictures')
      return send(
        page(
          'Pictures',
          Array.from({ length: 100 }, (_, i) => `<img width=9 height=9 src="/icons/p${i}.svg?v=${u.searchParams.get('r')}">`).join(''),
        ),
      );
    if (u.pathname === '/links')
      return send(
        page(
          'Links',
          `<h1>Links</h1><p id=o>ready</p><a href="/item/A1/archive">Item details</a> <a href="/go?id=7&action=delete">Item seven</a> <a href="/items/9">Item five</a> <a href="/item/B2" data-method="get" data-confirm="Sure?">Item two</a> <a href="/item/C3?tab=info&sort=price">Item three</a> <a href="/how-to-delete-your-account-for-good">Guide</a>
      <button onclick="fetch('/toggle?id=1').then(()=>o.textContent='done')">Show card</button> <button onclick="location='/item/A1/archive'">Show page</button>`,
        ),
      );
    if (u.pathname === '/live')
      return send(
        page(
          'Live',
          `<h1>Live</h1><p id=o>connecting</p><script>const ws=new WebSocket('ws://'+location.host+'/socket');ws.onopen=()=>{o.textContent='connected';setInterval(()=>ws.send('{"type":"ping"}'),200)};ws.onmessage=e=>o.textContent='got '+e.data</script>
      <button onclick="ws.send(JSON.stringify({type:'order',n:1}))">Show first</button> <button onclick="setTimeout(()=>{ws.send('late order');o.textContent='sent it'},1500)">Show delayed</button> <button onclick="ws.send(JSON.stringify({type:'subscribe',topic:'prices'}))">Show prices</button> <button onclick="ws.send(new Uint8Array([1,2,3]))">Show bytes</button> <button onclick="ws.send('a');ws.send('b');ws.send('c')">Show three</button> <button onclick="const x=new WebSocket('ws://localhost:'+location.port+'/socket');x.onopen=()=>x.send('elsewhere')">Show other</button>`,
        ),
      );
    if (u.pathname === '/widget')
      return send(
        page(
          'Notes',
          `<h1>Notes</h1><my-notes></my-notes><script>customElements.define('my-notes',class extends HTMLElement{constructor(){super();const s=this.attachShadow({mode:'closed'});s.innerHTML='<p>Hidden panel</p><label for=n>Note text</label><input id=n><input type=password aria-label="PIN"><button>Save note</button><p id=m></p>';s.querySelector('button').onclick=()=>api('POST','/api/note',{text:s.querySelector('#n').value}).then(()=>{s.querySelector('#m').textContent='Note saved';document.title='Notes saved'})}})</script>`,
        ),
      );
    if (u.pathname === '/order')
      return send(
        page(
          'Order',
          `<h1>Order</h1><button onclick="api('POST','/api/order').then(r=>{${u.searchParams.get('broken') ? "o.textContent='Something went wrong'" : "o.textContent='Order number '+r.n"}})">Place order</button><p id=o></p>`,
        ),
      );
    const it = u.pathname.match(/^\/item\/(\w+)$/);
    if (it && st.prices[it[1]])
      return send(
        page(
          'Item ' + it[1],
          `<p>Signed in as ${acct}</p><h1>Item ${it[1]}</h1><p id=p>Price: ${st.prices[it[1]]}</p><button onclick="f.hidden=false">Edit price</button><div id=f hidden><label>New price <input id=i></label> <button onclick="api('PUT','/api/price/${it[1]}',{price:i.value}).then(r=>{p.textContent='Price: '+r.price;f.hidden=true})">Save price</button></div>`,
        ),
      );
    r.statusCode = 404;
    send(page('Not found', '<h1>Not found</h1>'));
  });
  // Just enough of a WebSocket server: short client frames in, a short text frame back.
  srv.on('upgrade', (q, s) => {
    s.on('error', () => {});
    s.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' +
        crypto
          .createHash('sha1')
          .update(q.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
          .digest('base64') +
        '\r\n\r\n',
    );
    let b = Buffer.alloc(0);
    s.on('data', (d) => {
      b = Buffer.concat([b, d]);
      while (b.length >= 6) {
        let n = b[1] & 127,
          at = 2;
        if (n === 126) {
          if (b.length < 8) return;
          n = b.readUInt16BE(2);
          at = 4;
        }
        if (b.length < at + 4 + n) return;
        const k = b.subarray(at, at + 4),
          p = Buffer.from(b.subarray(at + 4, at + 4 + n)).map((x, i) => x ^ k[i % 4]),
          op = b[0] & 15;
        b = b.subarray(at + 4 + n);
        if (op === 8) return s.end();
        const t = op === 2 ? 'bytes ' + [...p] : p.toString();
        if (t.includes('ping')) {
          st.pings = (st.pings || 0) + 1;
          continue;
        }
        st.socket.push(t);
        const o = Buffer.from('ok');
        s.write(Buffer.concat([Buffer.from([0x81, o.length]), o]));
      }
    });
  });
  await new Promise((r) => srv.listen(port, '127.0.0.1', r));
  return {
    url: `http://127.0.0.1:${srv.address().port}`,
    state: st,
    close: () => {
      srv.closeAllConnections();
      srv.close();
    },
  };
}
export const manifest = (site) => ({
  manifest: 1,
  site,
  name: 'Test shop',
  reads: ['POST /api/history'],
  never: ['close account', 'DELETE /api/*'],
  actions: {
    'set-price': {
      title: 'Change the price of an item',
      risk: 'write',
      inputs: { item: { type: 'string', maxLength: 10 }, price: { type: 'number', min: 1, max: 500 } },
      request: { method: 'PUT', path: '/api/price/{{item}}', body: { price: '{{price}}' } },
      check: { goto: '/item/{{item}}', find: 'Price: {{price}}' },
    },
    'set-price-form': {
      title: 'Change the price of an item',
      risk: 'write',
      inputs: { item: { type: 'string', maxLength: 10 }, price: { type: 'number', min: 1, max: 500 } },
      steps: [
        { do: 'goto', value: '/item/{{item}}' },
        { do: 'click', role: 'button', name: 'Edit price' },
        { do: 'fill', role: 'textbox', name: 'New price', value: '{{price}}' },
        { do: 'click', role: 'button', name: 'Save price' },
      ],
      sends: ['PUT /api/price/{{item}}'],
      check: { goto: '/item/{{item}}', find: 'Price: {{price}}' },
    },
    'wrong-send': {
      title: 'Restock',
      risk: 'write',
      steps: [
        { do: 'goto', value: '/traps' },
        { do: 'click', role: 'button', name: 'Refresh stock' },
      ],
      sends: ['POST /api/something-else'],
      check: { find: 'done' },
    },
    lost: {
      title: 'Send and lose',
      risk: 'write',
      request: { method: 'POST', path: '/api/lost', body: {} },
      check: { goto: '/', find: 'This never appears' },
    },
  },
});
if (process.argv[1]?.endsWith('site.mjs')) {
  const n = Number(process.argv[2] || 1),
    base = Number(process.argv[3] || 0);
  for (let i = 0; i < n; i++)
    console.log((await shop({ port: base ? base + i : 0, delay: Number(process.argv[4] || 0), owner: 'acct' + i })).url);
}
