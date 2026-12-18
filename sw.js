const base = new URL(self.registration.scope);
const sessions = new Map();
const decoder = new TextDecoder();
const decode = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function importSession(token, raw, owner) {
  const key = await crypto.subtle.importKey('raw', decode(raw), 'AES-GCM', false, ['decrypt']);
  const bytes = new Uint8Array(await (await fetch(new URL('manifest.bin', base), {cache:'no-store'})).arrayBuffer());
  const manifest = JSON.parse(decoder.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},key,bytes.slice(12))));
  sessions.set(token, {key, manifest, owners:new Set([owner])});
}
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('message', event => {
  if (event.data?.type === 'unlock') {
    event.waitUntil(importSession(event.data.token, event.data.key, event.source.id).then(() => event.ports[0]?.postMessage({ok:true}), () => event.ports[0]?.postMessage({ok:false})));
  } else if (event.data?.type === 'lock') { sessions.delete(event.data.token); event.ports[0]?.postMessage({ok:true}); }
});
const bridge = `<script>(()=>{
  const at=location.pathname.indexOf('/view/'), root=location.pathname.slice(0,at+1), token=location.pathname.slice(at+6).split('/')[0];
  navigator.serviceWorker.addEventListener('message',e=>{
    if(e.data?.type!=='key-request'||e.data.token!==token)return;
    const key=sessionStorage.getItem('verulam-key');
    if(key)e.ports[0].postMessage({key});
  });
  document.addEventListener('click',async e=>{
    const button=e.target.closest('#signout-btn,[data-ml-signout]');
    if(!button)return;
    e.preventDefault();
    e.stopImmediatePropagation();
    button.disabled=true;
    sessionStorage.removeItem('verulam-key');
    sessionStorage.removeItem('verulam-token');
    await fetch(root+'__logout?session='+encodeURIComponent(token),{method:'POST'}).catch(()=>{});
    location.replace(root);
  },true);
})()</script>`;
async function recover(token) {
  if (sessions.has(token)) return sessions.get(token);
  const clients = await self.clients.matchAll({type:'window',includeUncontrolled:true});
  for (const client of clients) {
    if (!new URL(client.url).pathname.includes('/view/'+token+'/')) continue;
    const key = await new Promise(resolve => {const c = new MessageChannel();const timer = setTimeout(()=>resolve(null),1000);c.port1.onmessage = e => {clearTimeout(timer);resolve(e.data?.key)};client.postMessage({type:'key-request',token},[c.port2]);});
    if (key) {try {await importSession(token,key,client.id);return sessions.get(token)} catch (_) {}}
  }
  return null;
}
function responseRange(request, bytes, mime) {
  const headers = {'Content-Type':mime, 'Accept-Ranges':'bytes', 'Cache-Control':'no-store'};
  const range = request.headers.get('Range');
  if (!range) {headers['Content-Length']=String(bytes.length); return new Response(bytes,{status:200,headers});}
  const match = /^bytes=(\d*)-(\d*)$/.exec(range);
  if (!match || (!match[1] && !match[2])) return new Response(null,{status:416,headers:{...headers,'Content-Range':`bytes */${bytes.length}`}});
  let start = match[1] ? Number(match[1]) : Math.max(0,bytes.length-Number(match[2]));
  let end = match[1] && match[2] ? Math.min(Number(match[2]),bytes.length-1) : bytes.length-1;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || start >= bytes.length) return new Response(null,{status:416,headers:{...headers,'Content-Range':`bytes */${bytes.length}`}});
  headers['Content-Range']=`bytes ${start}-${end}/${bytes.length}`; headers['Content-Length']=String(end-start+1);
  return new Response(bytes.slice(start,end+1),{status:206,headers});
}
self.addEventListener('fetch', event => {
 const url = new URL(event.request.url); if (url.origin !== base.origin || !url.pathname.startsWith(base.pathname)) return;
 const path = url.pathname.slice(base.pathname.length);
 if (path === '__logout' && event.request.method === 'POST') {sessions.delete(url.searchParams.get('session'));event.respondWith(new Response('',{status:200,headers:{'Cache-Control':'no-store'}}));return;}
 if (!path.startsWith('view/')) return;
 event.respondWith((async()=>{
  const parts = path.split('/'); const token = parts[1]; let relative = parts.slice(2).map(decodeURIComponent).join('/'); if (relative === '' || relative.endsWith('/')) relative += 'index.html';
  const session = await recover(token); if (!session || !session.owners.has(event.clientId)) return Response.redirect(base.href,302);
  if (event.resultingClientId) session.owners.add(event.resultingClientId);
  const entry = session.manifest[relative];
  if (!entry && session.manifest[relative + '/index.html']) return Response.redirect(new URL(url.pathname + '/' + url.search, url).href,302);
  if (!entry) return new Response('Not found',{status:404});
  const encrypted = new Uint8Array(await (await fetch(new URL('objects/'+entry.object,base),{cache:'no-store'})).arrayBuffer());
  let bytes = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:encrypted.slice(0,12)},session.key,encrypted.slice(12)));
  if (entry.mime === 'text/html') {const html = decoder.decode(bytes).replace('</head>',bridge+'</head>');bytes = new TextEncoder().encode(html);}
  return responseRange(event.request,bytes,entry.mime);
 })().catch(()=>new Response('Unable to load resource',{status:500})));
});
