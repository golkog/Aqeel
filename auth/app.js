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

function parseAuthLink(link){
  link=(link||'').trim(); if(!link) return null;
  if(link.toLowerCase().startsWith('otpauth://')){
    const u=new URL(link);
    const secret=u.searchParams.get('secret');
    if(!secret) return null;
    return {s:secret,
            d:parseInt(u.searchParams.get('digits')||'6',10),
            p:parseInt(u.searchParams.get('period')||'30',10),
            label:decodeURIComponent(u.pathname.replace(/^\//,''))};
  }
  return {s:link.replace(/[\s-]/g,''),d:6,p:30,label:''};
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
  async function tick(){
    try{ codeEl.textContent=await totpCode(data.s,data.d||6,data.p||30); }
    catch(e){ codeEl.textContent='------'; }
    const period=data.p||30;
    const remaining=period-(Math.floor(Date.now()/1000)%period);
    if(secsEl) secsEl.textContent=remaining;
    if(fillEl) fillEl.style.width=(remaining/period*100)+'%';
  }
  tick(); setInterval(tick,1000);
}
