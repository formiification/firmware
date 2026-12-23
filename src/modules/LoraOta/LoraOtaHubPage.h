#pragma once
// The hub's web page (/loraota): package catalog, upload (a seed-ota .zip from the nightly site, cut down to the
// signed package in the browser, or a .pkg), delete, and seeding to a direct neighbour. Talks to the JSON API in
// LoraOtaHubHttp.cpp; works offline (no external resources).

static const char LORA_OTA_HUB_PAGE[] = R"HTML(<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LoRaOTA hub</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d232b;--muted:#5d6874;--line:#dde2e8;--acc:#2563eb;--bad:#c62828;--ok:#2e7d32}
@media (prefers-color-scheme:dark){:root{--bg:#14181d;--card:#1c2229;--fg:#e6ebf0;--muted:#97a3af;--line:#2c3540;--acc:#6ea0ff;--bad:#ef6b6b;--ok:#6cc070}}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,sans-serif}
main{max-width:860px;margin:0 auto;padding:16px}
h1{font-size:20px;margin:4px 0 2px}h2{font-size:16px;margin:0 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:14px 0}
.meta{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:6px 6px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:12.5px}code{font-size:12.5px}
button,select,input[type=file]{font:inherit}
button{background:var(--acc);color:#fff;border:0;border-radius:7px;padding:6px 12px;cursor:pointer}
button.ghost{background:transparent;color:var(--acc);border:1px solid var(--line)}button.del{background:transparent;color:var(--bad);border:1px solid var(--line)}
button:disabled{opacity:.5;cursor:default}
select{padding:5px;border-radius:7px;border:1px solid var(--line);background:var(--card);color:var(--fg);max-width:100%}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.bar{height:8px;background:var(--line);border-radius:5px;overflow:hidden;margin:8px 0}.bar>div{height:100%;background:var(--acc)}
.err{color:var(--bad)}.ok{color:var(--ok)}
@media (max-width:600px){.hide-sm{display:none}}
</style></head><body><main>
<h1>LoRaOTA hub</h1><div class="meta" id="who">…</div>

<div class="card"><h2>Paczki</h2><div id="pkgs" class="meta">Wczytuję…</div><div class="meta" id="free"></div></div>

<div class="card"><h2>Dodaj paczkę</h2>
<p class="meta">Plik <b>…-ota-seed.zip</b> z przycisku 🔐 seed-ota na stronie nightly (podpisany Twoim kluczem administratora) albo gotowa paczka <b>.pkg</b>. Strona wycina z pliku seed-ota samą podpisaną paczkę, a hub przyjmie ją tylko z podpisem jednego ze swoich kluczy administratora.</p>
<div class="row"><input type="file" id="file" accept=".zip,.pkg"><button id="up" onclick="upload()">Wyślij do huba</button></div>
<p id="upmsg" class="meta"></p></div>

<div class="card"><h2>Wyślij przez LoRa do sąsiada</h2>
<p class="meta">Hub pyta węzeł o jego płytkę i wysyła wybraną paczkę (domyślnie najnowszą dla tej płytki). Zwykle zajmuje najwyżej 2% czasu antenowego; <b>slow</b> 0,5%, <b>fast</b> do <span id="fastp">9</span>%. Węzeł instaluje ją dopiero na komendę <code>!install</code>.</p>
<div class="row"><select id="tgt"></select><select id="pkgsel"></select><select id="speed" title="Tempo wysyłania"><option value="">zwykłe, 2%</option><option value="fast">fast</option><option value="slow">slow, 0,5%</option></select><label class="meta" title="Bramki MQTT nie publikują takich ramek. Działa, gdy węzeł docelowy ma firmware, które to obsługuje."><input type="checkbox" id="hid"> ukryj przed MQTT</label><button id="seedbtn" onclick="seed()">Wyślij</button><button class="ghost" onclick="stopSeed()">Zatrzymaj</button></div>
<div id="seedst" class="meta" style="margin-top:10px"></div></div>
</main>
<script>
const $=id=>document.getElementById(id);let S=null;
const kb=n=>(n/1024).toFixed(0)+' KB';
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function refresh(){try{S=await (await fetch('/api/v1/loraota/status',{cache:'no-store'})).json()}catch(e){return}
 $('fastp').textContent=S.fast_percent;$('speed').options[1].textContent='fast, do '+S.fast_percent+'%';
 $('who').textContent=(S.node.name||'')+' · '+S.node.id+' · '+S.node.version;
 $('free').textContent='Wolne miejsce: '+kb(S.free)+'. Gdy go zabraknie, najstarsze paczki są usuwane automatycznie.';
 $('pkgs').innerHTML=S.packages.length?'<table><tr><th>#</th><th>Płytka</th><th>Wersja</th><th class="hide-sm">sha8</th><th class="hide-sm">Rozmiar</th><th></th></tr>'+
  S.packages.map(p=>`<tr><td>${p.seq}</td><td>${esc(p.env)}</td><td>${esc(p.version)}</td><td class="hide-sm"><code>${p.sha8}</code></td><td class="hide-sm">${kb(p.size)} · ${p.blocks} bl.</td><td><button class="del" onclick="del(${p.seq})">Usuń</button></td></tr>`).join('')+'</table>':'Brak paczek.';
 const t=$('tgt'),tv=t.value;t.innerHTML=S.neighbours.length?S.neighbours.map(n=>`<option value="${n.id}">${esc(n.name||n.id)} (${n.id}, SNR ${n.snr} dB)</option>`).join(''):'<option value="">brak bezpośrednich sąsiadów</option>';if(tv)t.value=tv;
 const k=$('pkgsel'),kv=k.value;k.innerHTML='<option value="0">najnowsza dla płytki celu</option>'+S.packages.map(p=>`<option value="${p.seq}">#${p.seq} ${esc(p.env)} ${esc(p.version)}</option>`).join('');k.value=kv||'0';
 const s=S.seed;let h='';
 if(s.probing)h=`Pytam ${s.target} o płytkę…`;
 else if(s.state!=='idle'){const pct=s.total?Math.round(s.acked*100/s.total):0;h=`${s.target}: <b>${s.state}</b> ${s.acked}/${s.total} bloków${s.mode?' · '+s.mode:''}${s.hide?(s.hidden?' · ukryte przed MQTT':' · jeszcze widoczne w MQTT'):''}${s.seq?' (paczka #'+s.seq+')':''}<div class="bar"><div style="width:${pct}%"></div></div>`}
 if(s.note)h+=`<div>Ostatnio: ${esc(s.note)}</div>`;$('seedst').innerHTML=h||'Nic nie jest wysyłane.';}
async function del(seq){if(!confirm('Usunąć paczkę #'+seq+'?'))return;const r=await fetch('/api/v1/loraota/package?seq='+seq,{method:'DELETE'});if(!r.ok)alert((await r.json()).error||r.status);refresh()}
async function seed(){const t=$('tgt').value;if(!t)return;const r=await fetch('/api/v1/loraota/seed?target='+encodeURIComponent(t)+'&seq='+$('pkgsel').value+'&speed='+$('speed').value+'&hidden='+($('hid').checked?1:0),{method:'POST'});const j=await r.json();if(!r.ok)alert(j.error||r.status);refresh()}
async function stopSeed(){await fetch('/api/v1/loraota/seed/stop',{method:'POST'});refresh()}
// --- seed-ota .zip -> .pkg (header + manifest + signature + payload), cut out of the seed image
const u16=(b,o)=>b[o]|b[o+1]<<8,u32=(b,o)=>(b[o]|b[o+1]<<8|b[o+2]<<16|b[o+3]<<24)>>>0;
async function unzip(buf){const b=new Uint8Array(buf);let e=-1;for(let i=b.length-22;i>=Math.max(0,b.length-65557);i--)if(u32(b,i)===0x06054b50){e=i;break}
 if(e<0)throw new Error('to nie jest plik .zip');const n=u16(b,e+10);let p=u32(b,e+16);const out={};
 for(let k=0;k<n;k++){if(u32(b,p)!==0x02014b50)throw new Error('uszkodzony .zip');const m=u16(b,p+10),cs=u32(b,p+20),nl=u16(b,p+28),xl=u16(b,p+30),cl=u16(b,p+32),lo=u32(b,p+42);
  const name=new TextDecoder().decode(b.subarray(p+46,p+46+nl));const d0=lo+30+u16(b,lo+26)+u16(b,lo+28);let data=b.subarray(d0,d0+cs);
  if(m===8){data=new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer())}else if(m!==0)throw new Error('nieobsługiwana kompresja w .zip');
  out[name]=data;p+=46+nl+xl+cl}return out}
async function seedZipToPkg(buf){const z=await unzip(buf);const man=z['manifest.json'];if(!man)throw new Error('w .zip brak manifest.json');
 const app=JSON.parse(new TextDecoder().decode(man)).manifest.application;const bin=z[app.bin_file],dat=z[app.dat_file];if(!bin||!dat)throw new Error('w .zip brak obrazu lub pliku .dat');
 const sd=u16(dat,10),start={0x00b6:0x26000,0x0123:0x27000}[sd];if(!start)throw new Error('nieznany SoftDevice 0x'+sd.toString(16));
 const mo=0xE9000-start;if(bin.length<mo+272||u32(bin,mo)!==0x4d544f4c)throw new Error('to zwykły plik DFU bez paczki LoRaOTA: pobierz 🔐 seed-ota z nightly');
 const manifest=bin.subarray(mo+16,mo+208),sig=bin.subarray(mo+208,mo+272),plen=u32(manifest,112),st=0xE9000-((plen+4095)&~4095),off=st-start;
 const pkg=new Uint8Array(16+192+64+plen),dv=new DataView(pkg.buffer);dv.setUint32(0,0x41544f4d,true);dv.setUint16(4,1,true);dv.setUint32(8,192,true);dv.setUint32(12,64,true);
 pkg.set(manifest,16);pkg.set(sig,208);pkg.set(bin.subarray(off,off+plen),272);return pkg}
async function upload(){const f=$('file').files[0],m=$('upmsg');if(!f)return;$('up').disabled=true;m.className='meta';m.textContent='Przygotowuję…';
 try{const buf=await f.arrayBuffer();const b=new Uint8Array(buf);let pkg;
  if(u32(b,0)===0x41544f4d)pkg=b;else if(u32(b,0)===0x04034b50)pkg=await seedZipToPkg(buf);else throw new Error('to nie jest plik seed-ota .zip ani .pkg');
  m.textContent='Wysyłam '+kb(pkg.length)+' (ok. '+Math.ceil(pkg.length/30000)+' s)…';
  const r=await fetch('/api/v1/loraota/package',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:pkg});const j=await r.json();
  if(!r.ok)throw new Error(j.error||('HTTP '+r.status));m.className='ok';m.textContent=(j.stored?'Zapisano: ':'Ta paczka już jest: ')+'#'+j.package.seq+' '+j.package.env+' '+j.package.version;
 }catch(e){m.className='err';m.textContent='✗ '+e.message}finally{$('up').disabled=false;refresh()}}
refresh();setInterval(refresh,4000);
</script></body></html>
)HTML";
