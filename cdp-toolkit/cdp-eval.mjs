// cdp-eval.mjs <cdpIdPrefix> <expectedHost> <scriptFile>
// Fallback for a browser MCP server when it is disconnected: runs ONE function expression from <scriptFile>
// (e.g. `async () => { ... }`) in the Chrome tab whose CDP id starts with <cdpIdPrefix>, on 127.0.0.1:9222.
// Same rules as evaluate_script with dialogAction "dismiss": any JS dialog the page opens is dismissed.
// Prints ONLY the function's return value as JSON (or the exception text). Never prints a tab URL:
// a host mismatch prints the host alone and exits 2.
import { readFileSync } from 'node:fs';
const [idPrefix, expectedHost, scriptFile] = process.argv.slice(2);
if (!idPrefix || !expectedHost || !scriptFile) { console.log('usage: cdp-eval.mjs <cdpIdPrefix> <expectedHost> <scriptFile>'); process.exit(64); }
const src = readFileSync(scriptFile, 'utf8').trim();
const list = await (await fetch('http://127.0.0.1:9222/json/list')).json();
const t = list.find(x => x.type === 'page' && x.id.startsWith(idPrefix));
if (!t) { console.log('target missing'); process.exit(2); }
const host = (() => { try { return new URL(t.url).host; } catch { return '?'; } })();
if (host !== expectedHost) { console.log('wrong host: ' + host); process.exit(2); }
const ws = new WebSocket(t.webSocketDebuggerUrl);
let id = 0; const w = new Map();
ws.onmessage = ev => {
  const m = JSON.parse(ev.data);
  if (m.id && w.has(m.id)) { w.get(m.id)(m); w.delete(m.id); return; }
  if (m.method === 'Page.javascriptDialogOpening') { send('Page.handleJavaScriptDialog', { accept: false }); console.error('dialog dismissed: ' + m.params.type); }
};
const send = (method, params = {}) => new Promise(r => { const i = ++id; w.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
await send('Page.enable');
const res = await send('Runtime.evaluate', { expression: `(${src})()`, awaitPromise: true, returnByValue: true, userGesture: true, timeout: 170000 });
if (res.error) console.log('cdp error: ' + res.error.message);
else if (res.result.exceptionDetails) console.log('exception: ' + (res.result.exceptionDetails.exception?.description || res.result.exceptionDetails.text).split('\n')[0]);
else console.log(JSON.stringify(res.result.result.value));
ws.close(); process.exit(0);
