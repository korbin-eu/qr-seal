const TONE = {VERIFIED:"ok", SIGNED:"warn", UNSEALED:"neutral", INVALID:"bad", NO_KEY:"bad",
              EXPIRED:"bad", UNAVAILABLE:"neutral", NOT_A_URL:"neutral", NO_CODE:"neutral"};
const ICON = {ok:"✓", warn:"!", neutral:"?", bad:"✕"};
function esc(s){return String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))}
function verdictHTML(r, opts={}){
  const t = TONE[r.status]||"neutral";
  let h = `<div class="verdict ${t}"><div class="vicon">${ICON[t]}</div><div class="vbody">
    <div class="vhead">${esc(r.headline)}</div>`;
  if (r.label && (r.status==="VERIFIED"||r.status==="SIGNED")) h += `<div class="vlabel">${esc(r.label)}</div>`;
  if (r.url) h += `<div class="vurl">${esc(r.url)}</div>`;
  if (r.status==="SIGNED") h += `<div class="vnote">Only the owner of <b>${esc(r.signer)}</b> could make this code — but nobody has verified who that is. Is this the site you expected?</div>`;
  if (r.status==="INVALID") h += `<div class="vnote">The seal does not match this address. Someone changed the code or pasted a sticker over it. Do not enter any details.</div>`;
  if (r.status==="UNSEALED") h += `<div class="vnote">This is an ordinary QR code. It may be fine, but nothing proves who made it.</div>`;
  for (const w of (r.warnings||[])) h += `<div class="vwarn">⚠ ${esc(w)}</div>`;
  if (r.post_quantum) h += `<div class="vmeta" style="color:var(--acc)">◆ post-quantum seal (ML-DSA-44 batch)</div>`;
  if (r.key_source) h += `<div class="vmeta">${esc(r.seal||"")} · key: ${esc(r.signer)} via ${esc(r.key_source)}${r.expires?` · valid until ${new Date(r.expires*1000).toLocaleDateString()}`:""}</div>`;
  if (opts.open && r.url && r.status!=="NOT_A_URL")
    h += `<a class="vbtn ${r.safe_to_open?"":"ghost"}" href="${esc(r.url)}" rel="noopener noreferrer">${r.safe_to_open?"Open":"Open anyway"}</a>`;
  return h + `</div></div>`;
}
function pickVoice(){try{const vs=speechSynthesis.getVoices(),lang=(document.documentElement.lang||navigator.language||'en').slice(0,2);const ok=vs.filter(v=>v.lang&&v.lang.slice(0,2)===lang&&!/Albert|Bad News|Bahh|Bells|Boing|Bubbles|Cellos|Good News|Jester|Organ|Superstar|Trinoids|Whisper|Wobble|Zarvox|Grandma|Grandpa|Rocko|Shelley|Sandy|Flo|Eddy|Reed/i.test(v.name));return ok.find(v=>/Premium|Enhanced|Natural|Neural|Google/i.test(v.name))||ok.find(v=>v.localService)||ok[0]||null}catch(e){return null}}
function speak(r){try{speechSynthesis.cancel();const u=new SpeechSynthesisUtterance(r.spoken||r.headline);const v=pickVoice();if(v){u.voice=v;u.lang=v.lang}u.rate=0.95;u.pitch=1;u.volume=0.8;speechSynthesis.speak(u)}catch(e){}}
async function api(path, body, raw){
  const res = await fetch(path,{method:"POST",body: raw?body:JSON.stringify(body)}); return res.json();}
