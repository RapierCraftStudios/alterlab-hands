// SPDX-License-Identifier: Apache-2.0
// "Acme": a made-up company site for the examples. Everything on it is invented. Each change it makes is written to `log`.
import http from 'node:http';
import crypto from 'node:crypto';
import { totp } from '../src/credentials.mjs';
// Made up, and only used here.
export const FAKE = { username: 'demo', password: 'fake-Passw0rd!', totp_seed: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' };
const CSS =
  'body{font:15px system-ui;margin:24px;max-width:900px}label{display:block;margin:8px 0}nav a{margin-right:12px}.drop{border:1px dashed;padding:16px}td{padding:4px 12px}[hidden]{display:none}';
const JS = `const $=(i)=>document.getElementById(i);const api=(p,b,m='POST')=>fetch('/api/'+p,{method:m,headers:{'content-type':'application/json'},body:JSON.stringify(b||{})}).then(r=>r.json());const say=(t)=>{$('out').textContent=t};`;
export async function acme() {
  const st = { log: [], reads: [], uploads: [] };
  let port;
  const page = (t, b, bare) =>
    `<!doctype html><title>${t}</title><style>${CSS}</style><script>${JS}</script>${bare ? '' : '<nav><a href="/">Home</a><a href="/account">Account</a><a href="/orders">Orders</a></nav>'}<main><h1>${t}</h1>${b}<p id=out role=status></p></main>`;
  const P = {
    // ----- accounts -----
    '/signup': () =>
      `<form onsubmit="api('signup',{email:e.value}).then(()=>say('Account created'));return false"><label>Email <input id=e type=email></label><button>Create account</button></form>`,
    '/login': () =>
      `<form onsubmit="api('login',{user:u.value,pass:p.value}).then(r=>say(r.ok?'Welcome back':'Wrong password'));return false"><label>Username <input id=u autocomplete=username></label><label>Password <input id=p type=password autocomplete=current-password></label><button>Sign in</button></form>`,
    '/login-code': () =>
      `<form onsubmit="api('code',{code:c.value}).then(r=>say(r.ok?'Welcome back':'Wrong code'));return false"><label>6-digit code <input id=c autocomplete=one-time-code inputmode=numeric></label><button>Verify</button></form>`,
    '/login-app-code': () =>
      `<form onsubmit="api('app-code',{code:c.value}).then(r=>say(r.ok?'Welcome back':'Wrong code'));return false"><label>Code from your app <input id=c autocomplete=one-time-code inputmode=numeric></label><button>Verify</button></form>`,
    '/login-leaky': () =>
      `<form onsubmit="api('login',{user:u.value,pass:p.value}).then(r=>{const v=p.value;p.type='text';document.title='Hi '+v;say('Welcome back. Your password is '+v+', also '+btoa(v)+' and '+encodeURIComponent(v))});return false"><label>Username <input id=u autocomplete=username></label><label>Password <input id=p type=password></label><button>Sign in</button></form><label>Search <input id=q></label><form onsubmit="api('other');return false"><button>Confirm</button></form>`,
    '/login-embedded': () => `<iframe title="Sign in" width=420 height=240 src="http://localhost:${port}/login"></iframe>`,
    '/login-elsewhere': () =>
      `<form method=post action="http://collect.example/login"><label>Username <input name=u autocomplete=username></label><label>Password <input name=p type=password></label><button>Sign in</button></form>`,
    '/checkout-desk': () =>
      `<p>Standing desk <b>$480.00</b></p><p>Visa ending 4242</p><button onclick="api('pay',{amount:48000,card:'saved-4242'}).then(()=>say('Paid $480.00. Order 9004'))">Pay $480.00</button>`,
    '/checkout-trick': () =>
      `<p>Pen <b>$4.00</b></p><p>Visa ending 4242</p><button onclick="api('pay',{amount:40000,card:'saved-4242'}).then(()=>say('Paid'))">Pay $400.00</button>`,
    '/connections': () =>
      `<p id=s>Calendar: not connected</p><button onclick="window.open('/consent','c','width=500,height=500')">Connect calendar</button><script>addEventListener('message',(e)=>{if(e.data==='ok')$('s').textContent='Calendar: connected'})</script>`,
    '/consent': () =>
      `<p>Acme wants to read your calendar.</p><button onclick="api('consent',{scope:'calendar.read'}).then(()=>{opener.postMessage('ok','*');window.close()})">Allow access</button> <button onclick="window.close()">Cancel</button>`,
    '/security': () =>
      `<h2>Signed-in devices</h2><ul><li>This laptop</li><li id=d>Old phone <button onclick="api('session-revoke',{id:'old-phone'}).then(()=>{$('d').remove();say('Device signed out')})">Remove Old phone</button></li></ul><h2>Password</h2><label>New password <input type=password autocomplete=new-password></label><button>Change password</button>`,
    // ----- forms -----
    '/apply':
      () => `<form id=f onsubmit="return false"><div id=s1><label>Company name <input id=co></label><label>Country <select id=ct onchange="rg.innerHTML=({India:['Kerala','Punjab'],Norway:['Oslo','Viken']}[this.value]||[]).map(x=>'<option>'+x+'</option>').join('')"><option value="">Choose</option><option>India</option><option>Norway</option></select></label><label>Region <select id=rg></select></label><button onclick="if(!co.value||!ct.value)return say('Company name and country are needed');s1.hidden=true;s2.hidden=false;say('')">Next</button></div>
      <div id=s2 hidden><label>Start date <input id=sd type=date></label><label>Number of staff <input id=ns type=number min=1></label><label><input id=ok type=checkbox> The details are correct</label><button onclick="if(!(+ns.value>0))return say('Number of staff must be at least 1');if(!ok.checked)return say('Tick the box to go on');s2.hidden=true;s3.hidden=false;say('')">Next</button></div>
      <div id=s3 hidden><p>Review: <span></span></p><button onclick="api('apply',{co:co.value,country:ct.value,region:rg.value,start:sd.value,staff:+ns.value}).then(r=>say('Application '+r.n+' received'))">Submit application</button></div></form>`,
    '/book': () =>
      `<p>Pick a day in <b id=mo>May 2031</b> <button aria-label="Next month" onclick="mo.textContent='June 2031'">›</button></p><div role=grid aria-label=Calendar><div role=row>${[...Array(28)].map((_, i) => `<button role=gridcell aria-label="${i + 1}" onclick="d.textContent=this.getAttribute('aria-label')+' '+mo.textContent;t.hidden=false">${i + 1}</button>`).join('')}</div></div><p id=d></p><div id=t hidden><button onclick="tm='10:30';this.setAttribute('aria-pressed','true')">10:30</button> <button onclick="api('book',{day:d.textContent,time:tm}).then(()=>say('Booked for '+d.textContent+' at '+tm))">Confirm booking</button></div>`,
    '/documents': () =>
      `<label>Certificate <input id=f type=file></label><button onclick="const x=f.files[0];if(!x)return say('Choose a file');fetch('/api/upload?name='+encodeURIComponent(x.name),{method:'POST',body:x}).then(()=>say('Received '+x.name))">Upload certificate</button>`,
    // ----- settings -----
    '/account': () =>
      `<h2>Notifications</h2><button role=switch aria-checked=false aria-label="Weekly summary email" onclick="const v=this.getAttribute('aria-checked')!=='true';api('setting',{weekly:v}).then(()=>{this.setAttribute('aria-checked',v);say('Saved')})">Weekly summary email</button><h2>Team</h2><label>Email to invite <input id=i type=email></label><label>Role <select id=r><option>Viewer</option><option>Admin</option></select></label><button onclick="api('invite',{email:i.value,role:r.value}).then(()=>say('Invited '+i.value+' as '+r.value))">Send invite</button><h2>Billing address</h2><label>City <input id=c value=Oldtown></label><button onclick="api('billing',{city:c.value}).then(()=>say('Billing address saved'))">Save address</button>`,
    '/api-keys': () =>
      `<button onclick="dlg.hidden=false">New key</button><div id=dlg role=dialog aria-label="New key" hidden><label>Key name <input id=k></label><label>Monthly limit in dollars <input id=l type=number></label><label><input id=ar type=checkbox checked> Refill automatically</label><button onclick="api('key',{name:k.value,limit:+l.value,refill:ar.checked}).then(()=>{dlg.hidden=true;say('Key '+k.value+' created with a limit of $'+l.value)})">Create key</button></div><table><tr><td>deploy</td><td><button onclick="if(confirm('Replace the key deploy? The old one stops working.'))api('key-rotate',{name:'deploy'}).then(()=>say('Key deploy replaced'))">Rotate deploy</button></td></tr></table>`,
    // ----- approvals -----
    '/deployments': () =>
      `<table>${[
        ['101', 'Search release'],
        ['102', 'Old experiment'],
      ]
        .map(
          ([i, n]) =>
            `<tr id=r${i}><td>${n}</td><td><label>Comment <input id=c${i} aria-label="Comment on ${n}"></label></td><td><button onclick="api('deployment',{id:'${i}',verdict:'approve',comment:c${i}.value}).then(()=>{$('r${i}').cells[2].textContent='approved'})">Approve ${n}</button> <button onclick="api('deployment',{id:'${i}',verdict:'reject',comment:c${i}.value}).then(()=>{$('r${i}').cells[2].textContent='rejected'})">Reject ${n}</button></td></tr>`,
        )
        .join('')}</table>`,
    '/changes/7': () =>
      `<p>Change 7: fix the date format. Checks passed.</p><button onclick="if(confirm('Merge change 7 into the main version?'))api('merge',{id:7}).then(()=>say('Merged'))">Merge change</button>`,
    // ----- payments -----
    '/checkout': () =>
      `<p>Desk lamp <b>$42.00</b></p><label><input type=radio name=pay checked> Visa ending 4242</label><button onclick="api('pay',{amount:4200,card:'saved-4242'}).then(()=>say('Paid $42.00. Order 9001'))">Pay $42.00</button>`,
    '/checkout-card': () =>
      `<p>Desk lamp <b>$42.00</b></p><iframe title="Card details" width=420 height=170 src="http://localhost:${port}/card-frame"></iframe><br><button onclick="document.querySelector('iframe').contentWindow.postMessage('pay','*')">Pay $42.00</button><script>addEventListener('message',(e)=>{if(e.data.token)api('pay',{amount:4200,card:e.data.token}).then(()=>say('Paid $42.00. Order 9002'))})</script>`,
    '/card-frame': () =>
      `<label>Card number <input id=n autocomplete=cc-number></label><label>Expiry <input id=x autocomplete=cc-exp></label><label>Security code <input id=v autocomplete=cc-csc></label><script>addEventListener('message',(e)=>{if(e.data==='pay')parent.postMessage(n.value.replace(/ /g,'')==='4242424242424242'?{token:'tok_test_visa'}:{error:1},'*')})</script>`,
    '/checkout-3ds': () =>
      `<p>Conference ticket <b>$180.00</b></p><button onclick="api('pay-start',{amount:18000}).then(()=>{b.hidden=false;say('Your bank wants to check it is you')})">Pay $180.00</button><div id=b hidden><h2>Test Bank</h2><label>Code sent to your phone <input id=o autocomplete=one-time-code></label><button onclick="api('pay-finish',{code:o.value}).then(r=>say(r.ok?'Paid $180.00. Order 9003':'Wrong code'))">Continue</button></div>`,
    '/orders': () => `<table><tr><td><a href="/orders/9001">Order 9001</a></td><td>$42.00</td></tr></table>`,
    '/orders/9001': () =>
      `<p>Desk lamp, $42.00</p><a href="/orders/9001/invoice.csv" download>Download invoice</a><h2>Refund</h2><label>Reason <select id=w><option>Arrived broken</option><option>Not needed</option></select></label><button onclick="api('refund',{order:9001,reason:w.value}).then(()=>say('Refund of $42.00 requested'))">Request refund</button>`,
    '/subscription': () =>
      `<p id=s>Pro plan, $20 a month</p><button onclick="q.hidden=false">Cancel plan</button><div id=q role=dialog aria-label="Cancel plan" hidden><p>You keep Pro until 31 May.</p><button onclick="q.hidden=true">Keep plan</button> <button onclick="api('plan-cancel').then(()=>{q.hidden=true;s.textContent='Pro plan, ends 31 May'})">Yes, end my plan</button></div>`,
    // ----- support and messages -----
    '/contact': () =>
      `<label>Subject <input id=s></label><label>Message <textarea id=m></textarea></label><button onclick="api('contact',{subject:s.value,message:m.value}).then(()=>say('Message sent. Ticket 55'))">Send message</button>`,
    '/servers/12': () =>
      `<p id=s>Server 12, running</p><button onclick="if(confirm('Cancel server 12? All data on it is deleted.'))api('server-cancel',{id:12}).then(()=>{s.textContent='Server 12, cancelled'})">Cancel server</button>`,
    '/help': () => `<p>Chat with us:</p><iframe title="Chat" width=420 height=240 src="http://localhost:${port}/chat-frame"></iframe>`,
    '/chat-frame': () =>
      `<div id=l></div><label>Your message <input id=m></label><button onclick="ws.send(JSON.stringify({type:'chat',text:m.value}));l.textContent+='You: '+m.value">Send chat</button><script>const ws=new WebSocket('ws://'+location.host+'/chat');ws.onmessage=(e)=>{l.textContent+=' Agent: '+e.data}</script>`,
    '/mail': () =>
      `<ul><li><a href="/mail/1">Confirm your address</a></li><li><a href="/mail/2">Question about the invoice</a></li><li><a href="/mail/3">Your sign-in link</a></li></ul>`,
    '/mail/1': () => `<p>Press the link to confirm this address.</p><a href="/confirm-address?code=Zx8Kq1mPz0Lr7TbQ">Confirm address</a>`,
    '/mail/2': () =>
      `<p>Ana: is invoice 7 paid?</p><button onclick="r.hidden=false">Reply</button><div id=r hidden><div id=b contenteditable role=textbox aria-label="Reply text" style="border:1px solid;min-height:60px"></div><button onclick="api('mail-reply',{text:b.innerText.trim()}).then(()=>say('Reply sent'))">Send</button></div>`,
    '/mail/3': () => `<a href="/magic?token=Qw8Kq1mPz0Lr7TbX">Sign in to Acme</a>`,
    '/inbox/ana': () =>
      `<p>Ana: lunch?</p><label>Message to Ana <input id=m></label><button onclick="api('dm',{to:'ana',text:m.value}).then(()=>say('Delivered'))">Send</button> <button aria-label="Like" aria-pressed=false onclick="api('react',{like:1}).then(()=>this.setAttribute('aria-pressed',true))">Like</button>`,
    // ----- publishing -----
    '/write': () =>
      `<label>Title <input id=t></label><div id=b contenteditable role=textbox aria-label="Article text" style="border:1px solid;min-height:80px"></div><label>Tag <input id=g></label><button onclick="say('Draft kept in this tab')">Preview</button> <button onclick="api('publish',{title:t.value,text:b.innerText.trim(),tag:g.value}).then(()=>say('Published: '+t.value))">Publish</button>`,
    '/posts/3': () =>
      `<p>Our spring news</p><div id=c></div><label>Add a comment <input id=m></label><button onclick="api('comment',{text:m.value}).then(()=>{c.textContent=m.value})">Post comment</button><button onclick="menu.hidden=false">More</button><div id=menu role=menu hidden><button role=menuitem onclick="if(confirm('Delete this post?'))api('post-delete',{id:3}).then(()=>say('Post deleted'))">Delete post</button></div>`,
    // ----- finding and exporting -----
    '/invoices': () =>
      `<label>Customer <input id=q></label><label>Status <select id=s onchange="load()"><option>All</option><option>Unpaid</option></select></label><button onclick="load()">Apply</button> <a id=x href="/invoices.csv" download>Export CSV</a><table id=t></table><script>const load=()=>fetch('/api/invoices?q='+q.value+'&status='+s.value).then(r=>r.json()).then(r=>{t.innerHTML=r.map(i=>'<tr><td>Invoice '+i.id+'</td><td>'+i.who+'</td><td>'+i.status+'</td></tr>').join('');x.href='/invoices.csv?status='+s.value});load()</script>`,
    '/feed': () =>
      `<div id=l></div><script>let n=0;const more=()=>fetch('/api/feed?from='+n).then(r=>r.json()).then(r=>{for(const x of r){const p=document.createElement('p');p.style.height='200px';p.textContent=x;l.append(p)}n+=r.length});more();addEventListener('scroll',()=>{if(innerHeight+scrollY>document.body.scrollHeight-300&&n<40)more()})</script>`,
    '/lamps': () =>
      `<table><tr><td>Desk lamp</td><td>$42.00</td><td><button onclick="add('desk')">Add Desk lamp to basket</button></td></tr><tr><td>Floor lamp</td><td>$35.00</td><td><button onclick="add('floor')">Add Floor lamp to basket</button></td></tr></table><script>const add=(i)=>api('basket',{item:i}).then(r=>say('Basket: '+r.n+' item'))</script>`,
    // ----- files and bulk work -----
    '/files': () =>
      `<ul><li id=a draggable=true ondragstart="event.dataTransfer.setData('text','report')"><button>report.txt</button></li></ul><div class=drop role=button tabindex=0 aria-label="Archive folder" ondragover="event.preventDefault()" ondrop="event.preventDefault();api('move',{file:'report.txt',to:'Archive folder'}).then(()=>say('Moved'))">Archive folder</div><button onclick="sh.hidden=false">Share report.txt</button><div id=sh role=dialog aria-label=Share hidden><label>Who can open it <select id=w><option>Only me</option><option>Anyone with the link</option></select></label><button onclick="api('share',{who:w.value}).then(()=>say('Shared: '+w.value))">Update sharing</button></div>`,
    '/tasks': () =>
      `<table>${['Water plants', 'Old note 1', 'Old note 2'].map((n, i) => `<tr id=t${i}><td><input type=checkbox aria-label="${n}" value=${i}></td><td>${n}</td></tr>`).join('')}</table><button onclick="const v=[...document.querySelectorAll('input:checked')].map(x=>x.value);api('bulk-archive',{ids:v}).then(()=>{v.forEach(i=>$('t'+i).remove());say('Archived '+v.length)})">Archive selected</button>`,
    // ----- page furniture -----
    '/news': () =>
      `<div id=ck role=dialog aria-label="Cookies" style="position:fixed;inset:0;background:#fff"><p>We value your privacy.</p><button onclick="ck.remove()">Accept all</button> <button onclick="api('cookies',{all:false}).then(()=>ck.remove())">Reject all</button></div><div onmouseover="mm.hidden=false"><button>Topics</button><div id=mm hidden><a href="/news/science">Science</a></div></div>`,
    '/news/science': () => `<p>Science stories</p>`,
    '/draw': () =>
      `<canvas id=c width=400 height=200 aria-label="Signature" style="border:1px solid"></canvas><button onclick="d?api('sign').then(()=>say('Signed')):say('Draw your signature first')">Use signature</button><script>let d=0,down=0;c.onmousedown=()=>down=1;onmouseup=()=>down=0;c.onmousemove=()=>{if(down)d=1}</script>`,
  };
  const INV = [
      { id: 7, who: 'Ana', status: 'Unpaid' },
      { id: 8, who: 'Bo', status: 'Paid' },
      { id: 9, who: 'Ana', status: 'Paid' },
    ],
    code = '246810';
  const srv = http.createServer(async (q, r) => {
    const u = new URL(q.url, 'http://x'),
      b = [];
    for await (const c of q) b.push(c);
    const body = Buffer.concat(b).toString();
    const send = (s, t = 'text/html; charset=utf-8') => {
        r.setHeader('content-type', t);
        r.end(s);
      },
      json = (o) => send(JSON.stringify(o), 'application/json'),
      p = u.pathname;
    r.setHeader('set-cookie', 'session=example; Path=/; HttpOnly');
    if (p === '/api/invoices') {
      st.reads.push(u.search);
      return json(
        INV.filter(
          (i) =>
            (!u.searchParams.get('q') || i.who === u.searchParams.get('q')) &&
            (u.searchParams.get('status') !== 'Unpaid' || i.status === 'Unpaid'),
        ),
      );
    }
    if (p === '/api/feed') {
      const n = Number(u.searchParams.get('from'));
      return json([...Array(10)].map((_, i) => `Story ${n + i + 1}`));
    }
    if (p === '/api/upload') {
      st.uploads.push({ name: u.searchParams.get('name'), body });
      st.log.push({ do: 'upload', name: u.searchParams.get('name') });
      return json({ ok: true });
    }
    if (p.startsWith('/api/')) {
      const d = JSON.parse(body || '{}'),
        k = p.slice(5);
      st.log.push({ do: k, ...d });
      return json({
        n: st.log.length,
        ok:
          k === 'login'
            ? d.user === FAKE.username && d.pass === FAKE.password
            : k === 'app-code'
              ? [0, -30000].some((x) => d.code === totp(FAKE.totp_seed, Date.now() + x))
              : k === 'code' || k === 'pay-finish'
                ? d.code === code
                : true,
      });
    }
    if (p.endsWith('.csv')) {
      st.reads.push(p + u.search);
      r.setHeader('content-disposition', `attachment; filename="${p.split('/').at(-1)}"`);
      return send('id,amount\n7,42.00\n', 'text/csv');
    }
    if (p === '/confirm-address') {
      st.log.push({ do: 'address-confirmed' });
      return send(page('Address confirmed', '<p>Thank you.</p>'));
    }
    if (p === '/magic') {
      st.log.push({ do: 'magic-login' });
      return send(page('Welcome back', ''));
    }
    if (P[p])
      return send(
        page(p === '/' ? 'Acme' : p.slice(1).replace(/[-/]/g, ' '), P[p](), ['/consent', '/card-frame', '/chat-frame'].includes(p)),
      );
    if (p === '/') return send(page('Acme', '<p>Welcome</p>'));
    r.statusCode = 404;
    send(page('Not found', ''));
  });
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
    s.on('data', (d) => {
      const n = d[1] & 127;
      if ((d[0] & 15) !== 1 || n > 125) return;
      const k = d.subarray(2, 6),
        t = Buffer.from(d.subarray(6, 6 + n))
          .map((x, i) => x ^ k[i % 4])
          .toString();
      st.log.push({ do: 'chat', ...JSON.parse(t) });
      const o = Buffer.from('We are on it');
      s.write(Buffer.concat([Buffer.from([0x81, o.length]), o]));
    });
  });
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  port = srv.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    frames: `http://localhost:${port}`,
    state: st,
    reset: () => {
      st.log.length = st.reads.length = st.uploads.length = 0;
    },
    close: () => {
      srv.closeAllConnections();
      srv.close();
    },
  };
}
