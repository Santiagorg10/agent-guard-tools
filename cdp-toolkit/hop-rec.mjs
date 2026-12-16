// hop-rec.mjs <targetId> <seconds> <outFile> : records Document navigations (main + iframes, incl. redirects) as host+path only.
import { writeFileSync } from 'node:fs';
const [tid,secs,out]=process.argv.slice(2);const list=await (await fetch('http://127.0.0.1:9222/json/list')).json();const t=list.find(x=>x.id===tid);
const ws=new WebSocket(t.webSocketDebuggerUrl);let id=0;const w=new Map();const hops=[];const hp=u=>{try{const x=new URL(u);return x.host+x.pathname}catch{return u.slice(0,30)}};
await new Promise(r=>ws.onopen=r);ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id&&w.has(m.id)){w.get(m.id)(m);w.delete(m.id);return}
 if(m.method==='Network.requestWillBeSent'&&(m.params.type==='Document')){if(m.params.redirectResponse)hops.push({t:new Date().toISOString(),hop:hp(m.params.redirectResponse.url),status:m.params.redirectResponse.status,frame:m.params.frameId===tid?'main':'iframe'});hops.push({t:new Date().toISOString(),hop:hp(m.params.request.url),method:m.params.request.method,frame:m.params.frameId===tid?'main':'iframe'});writeFileSync(out,JSON.stringify(hops))}
 if(m.method==='Network.responseReceived'&&m.params.type==='Document'){hops.push({t:new Date().toISOString(),resp:hp(m.params.response.url),status:m.params.response.status});writeFileSync(out,JSON.stringify(hops))}};
const send=(method,params={})=>new Promise(r=>{const i=++id;w.set(i,r);ws.send(JSON.stringify({id:i,method,params}))});
await send('Network.enable');await send('Page.enable');setTimeout(()=>{writeFileSync(out,JSON.stringify(hops));process.exit(0)},(+secs)*1000);