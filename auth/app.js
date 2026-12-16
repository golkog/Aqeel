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

function startCodeTimer(data,codeEl,fillEl,secsEl){
  // حتى الروابط القديمة اللي بيها الرابط كامل بمكان الكود تشتغل
  const secret=cleanCode(data.s)||data.s;
  async function tick(){
    try{ codeEl.textContent=await totpCode(secret,data.d||6,data.p||30); }
    catch(e){ codeEl.textContent='------'; }
    const period=data.p||30;
    const remaining=period-(Math.floor(Date.now()/1000)%period);
    if(secsEl) secsEl.textContent=remaining;
    if(fillEl) fillEl.style.width=(remaining/period*100)+'%';
  }
  tick(); setInterval(tick,1000);
}
