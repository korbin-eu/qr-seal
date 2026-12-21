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
const VOICE={on:false,v:null};try{VOICE.on=localStorage.getItem("qrs-voice")==="1"}catch(e){}
function pickVoice(){const vs=speechSynthesis.getVoices();if(!vs.length)return null;const lang=(navigator.language||"en").slice(0,2);
 const score=v=>(v.lang.slice(0,2)===lang?100:v.lang.startsWith("en")?50:0)+(/premium|enhanced|natural|neural/i.test(v.name)?30:0)+(/google|samantha|daniel|serena|karen|moira|ava|zoe|siri/i.test(v.name)?15:0)+(v.localService?5:0)-(/compact|eloquence|novelty|bad news|bahh|bells|boing|bubbles|cellos|good news|jester|organ|superstar|trinoids|whisper|wobble|zarvox|albert|fred|junior|ralph|kathy|grandma|grandpa|rocko|shelley|flo|reed|sandy/i.test(v.name)?200:0);
 return vs.slice().sort((a,b)=>score(b)-score(a))[0]}
try{speechSynthesis.onvoiceschanged=()=>{VOICE.v=pickVoice()};VOICE.v=pickVoice()}catch(e){}
function speak(r,force){if(!force&&!VOICE.on)return;try{speechSynthesis.cancel();const u=new SpeechSynthesisUtterance(r.spoken||r.headline);
 VOICE.v=VOICE.v||pickVoice();if(VOICE.v){u.voice=VOICE.v;u.lang=VOICE.v.lang}u.rate=0.95;u.pitch=1;u.volume=0.85;speechSynthesis.speak(u)}catch(e){}}
function setVoice(on){VOICE.on=on;try{localStorage.setItem("qrs-voice",on?"1":"0")}catch(e){}document.querySelectorAll("[data-voice]").forEach(b=>{b.setAttribute("aria-pressed",on);b.textContent=on?"Read aloud: on":"Read aloud: off"})}
async function api(path, body, raw){
  const res = await fetch(path,{method:"POST",body: raw?body:JSON.stringify(body)}); return res.json();}
