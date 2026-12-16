// cdp-shot-url.mjs <cdpIdPrefix> <expectedHost> <out.png>
// Evidence screenshot WITH the page address:
// stamps a banner "<origin><path>  ·  <UTC time>" at the top of the page, takes a PNG of the viewport, removes the banner.
// The query string and the hash are left out, because they can carry a session id or a token.
// Never use on a password-manager page or on a sign-in with a filled password.
import { writeFileSync } from 'node:fs';
const [idPrefix, host, out] = process.argv.slice(2);
if (!idPrefix || !host || !out) { console.log('usage: cdp-shot-url.mjs <idPrefix> <host> <out.png>'); process.exit(4); }
const list = await (await fetch('http://127.0.0.1:9222/json/list')).json();
const t = list.find(x => x.type === 'page' && x.id.startsWith(idPrefix));
if (!t) { console.log('target missing'); process.exit(2); }
if (new URL(t.url).host !== host) { console.log('wrong host: ' + new URL(t.url).host); process.exit(2); }
const ws = new WebSocket(t.webSocketDebuggerUrl);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
let n = 0; const call = (method, params = {}) => new Promise((res) => { const id = ++n; const h = (e) => { const d = JSON.parse(e.data); if (d.id === id) { ws.removeEventListener('message', h); res(d); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id, method, params })); });
const stamp = `(()=>{const d=document.createElement('div');d.id='__url_stamp__';d.textContent=location.origin+location.pathname+'  ·  '+new Date().toISOString().slice(0,19)+'Z';d.style.cssText='position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#111;color:#fff;font:14px/1.6 monospace;padding:4px 10px;';document.documentElement.appendChild(d);return d.textContent})()`;
const s = await call('Runtime.evaluate', { expression: stamp, returnByValue: true });
await new Promise(r => setTimeout(r, 300));
const shot = await call('Page.captureScreenshot', { format: 'png' });
await call('Runtime.evaluate', { expression: "document.getElementById('__url_stamp__')?.remove()" });
ws.close();
if (!shot.result) { console.log('err', JSON.stringify(shot.error)); process.exit(1); }
writeFileSync(out, Buffer.from(shot.result.data, 'base64'));
console.log('ok', out, '| stamped:', (s.result && s.result.result && s.result.result.value || '').length, 'chars');
