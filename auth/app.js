// توليد الرقم الـ 6 (TOTP) داخل المتصفح - بدون سيرفر
function base32Decode(s){
  s=s.trim().replace(/[\s-]/g,'').toUpperCase().replace(/=+$/,'');
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits=0,value=0; const out=[];
  for(const ch of s){
    const idx=alphabet.indexOf(ch);
    if(idx===-1) throw new Error('bad secret');
    value=(value<<5)|idx; bits+=5;
    if(bits>=8){ out.push((value>>>(bits-8))&0xff); bits-=8; }
  }
  return new Uint8Array(out);
}

async function totpCode(secret,digits=6,period=30){
  const key=await crypto.subtle.importKey('raw',base32Decode(secret),
    {name:'HMAC',hash:'SHA-1'},false,['sign']);
  const counter=Math.floor(Date.now()/1000/period);
  const msg=new ArrayBuffer(8); const view=new DataView(msg);
  view.setUint32(0,Math.floor(counter/2**32)); view.setUint32(4,counter>>>0);
  const sig=new Uint8Array(await crypto.subtle.sign('HMAC',key,msg));
  const offset=sig[sig.length-1]&0x0f;
  const binary=((sig[offset]&0x7f)<<24)|((sig[offset+1]&0xff)<<16)|
               ((sig[offset+2]&0xff)<<8)|(sig[offset+3]&0xff);
  return String(binary%(10**digits)).padStart(digits,'0');
}

// يصفّي أي إدخال وياخذ فقط الكود:
// - رابط مثل https://2fa.fb.tools/CODE  -> CODE
// - otpauth://totp/account?secret=CODE أو secret=رابط كامل -> CODE
// - الكود وحده، بمسافات أو شرطات أو بدون -> CODE
function cleanCode(raw){
  if(!raw) return null;
  let s=String(raw).trim();
  try{ s=decodeURIComponent(s); }catch(e){}
  // إذا القيمة رابط، خذ الكود من آخر جزء بالرابط أو من باراميتر
  const urlMatch=s.match(/https?:\/\/[^\s]+/i);
  if(urlMatch){
    try{
      const u=new URL(urlMatch[0]);
      for(const k of ['secret','code','key','token']){
        const v=u.searchParams.get(k);
        if(v){ const c=cleanCode(v); if(c) return c; }
      }
      const parts=u.pathname.split('/').filter(Boolean);
      for(let i=parts.length-1;i>=0;i--){
        const c=cleanCode(parts[i]);
        if(c) return c;
      }
    }catch(e){}
  }
  // الكود وحده (ممكن بمسافات أو شرطات بين مجموعاته)
  const joined=s.replace(/[\s\-_]/g,'').toUpperCase().replace(/=+$/,'');
  if(/^[A-Z2-7]{16,}$/.test(joined)) return joined;
  // أي نص بيه كود: خذ أطول سلسلة تشبه كود المصادقة
  const tokens=s.toUpperCase().match(/[A-Z2-7]{16,}/g);
  if(tokens && tokens.length){
    return tokens.sort((a,b)=>b.length-a.length)[0];
  }
  return null;
}

function parseAuthLink(link){
  link=(link||'').trim(); if(!link) return null;
  if(link.toLowerCase().startsWith('otpauth://')){
    try{
      const u=new URL(link);
      const secret=cleanCode(u.searchParams.get('secret')||'');
      if(!secret) return null;
      return {s:secret,
              d:parseInt(u.searchParams.get('digits')||'6',10),
              p:parseInt(u.searchParams.get('period')||'30',10),
              label:decodeURIComponent(u.pathname.replace(/^\//,''))};
    }catch(e){ /* يكمل للتصفية العامة جوه */ }
  }
  const secret=cleanCode(link);
  if(!secret) return null;
  return {s:secret,d:6,p:30,label:''};
}

// ربط الصفحتين بدون سيرفر: البيانات تنحط برابط الزبون بعد علامة #
// الجزء اللي بعد # ما يوصل لأي سيرفر، يبقى بالمتصفح فقط.
function encodeData(data){
  return btoa(unescape(encodeURIComponent(JSON.stringify(data))))
    .replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function decodeData(str){
  str=str.replace(/-/g,'+').replace(/_/g,'/');
  while(str.length%4) str+='=';
  return JSON.parse(decodeURIComponent(escape(atob(str))));
}

// تشفير الرابط: كل مرة مفتاح وIV عشوائي جديد، فالرابط يتغيّر بالكامل
// حتى لو نفس الكود، والكود ما يبين داخل الرابط.
function bytesToB64url(bytes){
  let bin='';
  bytes.forEach(b=>bin+=String.fromCharCode(b));
  return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function b64urlToBytes(str){
  str=str.replace(/-/g,'+').replace(/_/g,'/');
  while(str.length%4) str+='=';
  const bin=atob(str);
  const out=new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) out[i]=bin.charCodeAt(i);
  return out;
}
async function encryptData(data){
  // حشوة عشوائية حتى حجم الرابط هم يتغيّر كل مرة
  const payload={...data,
    n:Math.random().toString(16).slice(2),
    pad:'x'.repeat(Math.floor(Math.random()*24))};
  const key=await crypto.subtle.generateKey(
    {name:'AES-GCM',length:256},true,['encrypt','decrypt']);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const cipher=new Uint8Array(await crypto.subtle.encrypt(
    {name:'AES-GCM',iv},key,
    new TextEncoder().encode(JSON.stringify(payload))));
  const rawKey=new Uint8Array(await crypto.subtle.exportKey('raw',key));
  const out=new Uint8Array(1+12+32+cipher.length);
  out[0]=1; out.set(iv,1); out.set(rawKey,13); out.set(cipher,45);
  return bytesToB64url(out);
}
async function decryptData(str){
  const bytes=b64urlToBytes(str);
  if(bytes[0]!==1) throw new Error('bad version');
  const iv=bytes.slice(1,13);
  const key=await crypto.subtle.importKey('raw',bytes.slice(13,45),
    {name:'AES-GCM'},false,['decrypt']);
  const plain=await crypto.subtle.decrypt(
    {name:'AES-GCM',iv},key,bytes.slice(45));
  return JSON.parse(new TextDecoder().decode(plain));
}

// رابط قصير عادي الشكل: بيانات مضغوطة ومشفّرة، بدون أي كلمة تدل على المصادقة
function base32Encode(bytes){
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits=0,value=0,out='';
  for(const b of bytes){
    value=(value<<8)|b; bits+=8;
    while(bits>=5){ out+=alphabet[(value>>>(bits-5))&31]; bits-=5; }
  }
  if(bits>0) out+=alphabet[(value<<(5-bits))&31];
  return out;
}
async function compactKeyIv(seed){
  const material=new Uint8Array(seed.length+12);
  material.set(seed); material.set(new TextEncoder().encode('auth-link-v2'),seed.length);
  const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',material));
  const key=await crypto.subtle.importKey('raw',digest.slice(0,16),
    {name:'AES-GCM'},false,['encrypt','decrypt']);
  return {key,iv:digest.slice(16,28)};
}
async function encryptCompact(data){
  const enc=new TextEncoder();
  const secretBytes=data.s?base32Decode(cleanCode(data.s)||data.s):new Uint8Array(0);
  const em=data.em?enc.encode(data.em):new Uint8Array(0);
  const pw=data.pw?enc.encode(data.pw):new Uint8Array(0);
  const idHex=(data.id||'00000000').padEnd(8,'0').slice(0,8);
  const plain=new Uint8Array(1+4+4+1+secretBytes.length+
    (em.length?1+em.length:0)+(pw.length?1+pw.length:0));
  let o=0;
  plain[o++]=(em.length?1:0)|(pw.length?2:0)|(data.e?4:0);
  const expSec=data.e?Math.floor(data.e/1000):0;
  plain[o++]=(expSec>>>24)&255; plain[o++]=(expSec>>>16)&255;
  plain[o++]=(expSec>>>8)&255; plain[o++]=expSec&255;
  for(let i=0;i<4;i++) plain[o++]=parseInt(idHex.slice(i*2,i*2+2),16);
  plain[o++]=secretBytes.length; plain.set(secretBytes,o); o+=secretBytes.length;
  if(em.length){ plain[o++]=em.length; plain.set(em,o); o+=em.length; }
  if(pw.length){ plain[o++]=pw.length; plain.set(pw,o); o+=pw.length; }
  const seed=crypto.getRandomValues(new Uint8Array(8));
  const {key,iv}=await compactKeyIv(seed);
  const cipher=new Uint8Array(await crypto.subtle.encrypt(
    {name:'AES-GCM',iv,tagLength:64},key,plain));
  const out=new Uint8Array(1+8+cipher.length);
  out[0]=2; out.set(seed,1); out.set(cipher,9);
  return bytesToB64url(out);
}
async function decryptCompact(str){
  const bytes=b64urlToBytes(str);
  if(bytes[0]!==2) throw new Error('bad version');
  const {key,iv}=await compactKeyIv(bytes.slice(1,9));
  const plain=new Uint8Array(await crypto.subtle.decrypt(
    {name:'AES-GCM',iv,tagLength:64},key,bytes.slice(9)));
  let o=0;
  const flags=plain[o++];
  const expSec=((plain[o]<<24)|(plain[o+1]<<16)|(plain[o+2]<<8)|plain[o+3])>>>0; o+=4;
  let id=''; for(let i=0;i<4;i++) id+=plain[o++].toString(16).padStart(2,'0');
  const sLen=plain[o++];
  const secret=base32Encode(plain.slice(o,o+sLen)); o+=sLen;
  const dec=new TextDecoder();
  const data={s:secret,d:6,p:30,id};
  if(flags&4) data.e=expSec*1000;
  if(flags&1){ const l=plain[o++]; data.em=dec.decode(plain.slice(o,o+l)); o+=l; }
  if(flags&2){ const l=plain[o++]; data.pw=dec.decode(plain.slice(o,o+l)); o+=l; }
  return data;
}

function fmtRemain(ms){
  const s=Math.max(0,Math.ceil(ms/1000));
  return String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0');
}

// إشارة الإيقاف المباشر: الأدمن يدز إشارة، وصفحة الزبون تتحقق منها كل كم ثانية
function stopTopic(id){ return 'auth-stop-'+id; }
async function sendStop(id){
  const r=await fetch('https://ntfy.sh/'+stopTopic(id),
    {method:'POST',body:'stop'});
  if(!r.ok) throw new Error('stop failed');
}
async function isStopped(id){
  if(!id) return false;
  // 1) قائمة الإيقاف بالموقع نفسه
  for(const path of ['revoked.json','auth/revoked.json']){
    try{
      const r=await fetch(path+'?t='+Date.now(),{cache:'no-store'});
      if(r.ok){
        const j=await r.json();
        if((j.revoked||[]).includes(id)) return true;
      }
    }catch(e){}
  }
  // 2) إشارة الإيقاف المباشر
  try{
    const r=await fetch('https://ntfy.sh/'+stopTopic(id)+'/json?poll=1&since=all',
      {cache:'no-store'});
    if(r.ok){
      const text=await r.text();
      for(const line of text.split('\n')){
        if(!line.trim()) continue;
        try{
          const j=JSON.parse(line);
          if(j.event==='message' && j.message==='stop') return true;
        }catch(e){}
      }
    }
  }catch(e){}
  return false;
}

function startCodeTimer(data,codeEl,fillEl,secsEl,statusEl,remainEl,credEl){
  // حتى الروابط القديمة اللي بيها الرابط كامل بمكان الكود تشتغل
  const secret=data.s?(cleanCode(data.s)||data.s):null;
  let stopped=false;
  function stopNow(text){
    stopped=true;
    codeEl.textContent='⛔';
    if(fillEl) fillEl.style.width='0%';
    if(secsEl) secsEl.textContent='0';
    if(remainEl) remainEl.textContent='';
    if(credEl) credEl.style.display='none';
    const cc=document.getElementById('copyCode');
    if(cc) cc.style.display='none';
    if(statusEl){ statusEl.textContent=text; statusEl.style.display='block'; }
  }
  async function tick(){
    if(stopped) return;
    // انتهاء الوقت
    if(data.e && Date.now()>=data.e){ stopNow('⏰ انتهى وقت هذا الرابط'); return; }
    if(remainEl){
      remainEl.textContent=data.e
        ? '⏳ ينتهي الرابط بعد '+fmtRemain(data.e-Date.now()) : '';
    }
    if(secret){
      try{ codeEl.textContent=await totpCode(secret,data.d||6,data.p||30); }
      catch(e){ codeEl.textContent='------'; }
    }
    const period=data.p||30;
    const remaining=period-(Math.floor(Date.now()/1000)%period);
    if(secsEl) secsEl.textContent=remaining;
    if(fillEl) fillEl.style.width=(remaining/period*100)+'%';
  }
  tick(); setInterval(tick,1000);
  // التحقق من زر الإيقاف
  if(data.id){
    const check=async()=>{
      if(!stopped && await isStopped(data.id)) stopNow('⛔ تم إيقاف هذا الرابط');
    };
    check(); setInterval(check,5000);
  }
  return {stopNow};
}
