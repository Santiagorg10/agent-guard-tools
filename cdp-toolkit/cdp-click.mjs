// cdp-click.mjs <tabPrefix> <expectedHost> <x> <y>  trusted CSS-coordinate click
const [pre,host,x,y]=process.argv.slice(2);const list=await (await fetch('http://127.0.0.1:9222/json/list')).json();const t=list.find(z=>z.type==='page'&&z.id.startsWith(pre));
if(!t||t.url.split('/')[2]!==host){console.log('host mismatch');process.exit(2)}
const ws=new WebSocket(t.webSocketDebuggerUrl);let id=0;const w=new Map();await new Promise(r=>ws.onopen=r);ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id&&w.has(m.id)){w.get(m.id)(m);w.delete(m.id)}};
const send=(method,params={})=>new Promise(r=>{const i=++id;w.set(i,r);ws.send(JSON.stringify({id:i,method,params}))});
for(const type of ['mouseMoved','mousePressed','mouseReleased'])await send('Input.dispatchMouseEvent',{type,x:+x,y:+y,button:'left',clickCount:1});console.log('clicked');ws.close();process.exit(0)