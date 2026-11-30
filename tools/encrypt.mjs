// PRAXIS 입장 코드 암호화 도구
//
// 사용법:
//   PRAXIS_CODE='입장코드' node tools/encrypt.mjs <원본.html> <출력.html>
//
// 원본 HTML을 gzip으로 압축한 뒤 입장 코드에서 만든 키(PBKDF2-SHA256)로
// AES-256-GCM 암호화하고, 코드 입력 화면이 들어 있는 HTML 한 장으로 만든다.
// 원본(평문) HTML은 공개 저장소에 절대 커밋하지 않는다.

import { readFileSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { webcrypto as crypto } from "node:crypto";

const ITER = 600000;
const [, , src, out] = process.argv;
const code = process.env.PRAXIS_CODE;
if (!src || !out || !code) {
  console.error("사용법: PRAXIS_CODE='입장코드' node tools/encrypt.mjs <원본.html> <출력.html>");
  process.exit(1);
}

const plain = gzipSync(readFileSync(src), { level: 9 });
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(code.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
const key = await crypto.subtle.deriveKey(
  { name: "PBKDF2", hash: "SHA-256", salt, iterations: ITER },
  base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
const b64 = (u) => Buffer.from(u).toString("base64");
const payload = JSON.stringify({ v: 1, i: ITER, s: b64(salt), n: b64(iv), c: b64(ct) });

const html = `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>PRAXIS</title>
<meta name="robots" content="noindex,nofollow">
<meta name="theme-color" content="#0B1220">
<link rel="manifest" href="manifest.webmanifest">
<link rel="icon" type="image/png" sizes="192x192" href="icon-192.png">
<link rel="apple-touch-icon" href="apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="PRAXIS">
<meta property="og:type" content="website">
<meta property="og:title" content="PRAXIS">
<meta property="og:image" content="https://junmo9810-stack.github.io/praxis/og.png">
<meta property="og:url" content="https://junmo9810-stack.github.io/praxis/">
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:#0B1220;color:#E2E8F0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Noto Sans KR",sans-serif;
 display:grid;place-items:center;padding:max(16px,env(safe-area-inset-top)) 16px max(16px,env(safe-area-inset-bottom))}
form{width:100%;max-width:340px;text-align:center}
img{width:72px;height:72px;border-radius:18px;margin:0 auto 18px;display:block}
h1{font-size:20px;letter-spacing:.08em;margin:0 0 4px}
p{margin:0 0 22px;color:#94A3B8;font-size:13px}
input[type=password]{width:100%;font:inherit;font-size:17px;padding:13px 14px;border-radius:12px;border:1px solid #334155;
 background:#111A2E;color:#F8FAFC;text-align:center;letter-spacing:.1em;outline:none}
input[type=password]:focus{border-color:#38BDF8;box-shadow:0 0 0 3px rgba(56,189,248,.25)}
button{width:100%;margin-top:12px;font:inherit;font-weight:600;padding:13px;border:0;border-radius:12px;background:#38BDF8;color:#0B1220;cursor:pointer}
button:disabled{opacity:.6;cursor:wait}
label{display:flex;gap:8px;align-items:center;justify-content:center;margin-top:14px;font-size:13px;color:#94A3B8;cursor:pointer}
#m{min-height:20px;margin-top:12px;font-size:13px;color:#F87171}
.shake{animation:s .35s}
@keyframes s{20%,60%{transform:translateX(-6px)}40%,80%{transform:translateX(6px)}}
</style>
</head>
<body>
<form id="f" autocomplete="off" hidden>
<img src="icon-192.png" alt="">
<h1>PRAXIS</h1>
<p>입장 코드를 입력하세요</p>
<input id="c" type="password" inputmode="text" autocapitalize="off" autocorrect="off" spellcheck="false" aria-label="입장 코드" required>
<button id="b" type="submit">입장</button>
<label><input id="r" type="checkbox" checked> 이 기기에서 기억하기</label>
<div id="m" role="alert"></div>
</form>
<script id="payload" type="application/json">${payload}</script>
<script>
(async()=>{
const P=JSON.parse(document.getElementById("payload").textContent);
const K="praxis-gate-key";
const d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const e=u=>btoa(String.fromCharCode(...new Uint8Array(u)));
const f=document.getElementById("f"),c=document.getElementById("c"),b=document.getElementById("b"),m=document.getElementById("m"),r=document.getElementById("r");
async function open(key){
 const gz=await crypto.subtle.decrypt({name:"AES-GCM",iv:d(P.n)},key,d(P.c));
 const html=await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
 document.open();document.write(html);document.close();
}
async function derive(code){
 const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(code.normalize("NFC")),"PBKDF2",false,["deriveKey"]);
 return crypto.subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",salt:d(P.s),iterations:P.i},base,{name:"AES-GCM",length:256},true,["decrypt"]);
}
let saved=null;try{saved=localStorage.getItem(K)}catch(_){}
if(saved){
 try{const [salt,raw]=saved.split(":");if(salt!==P.s)throw 0;
  await open(await crypto.subtle.importKey("raw",d(raw),"AES-GCM",true,["decrypt"]));return}
 catch(_){try{localStorage.removeItem(K)}catch(_){}}
}
f.hidden=false;c.focus();
f.addEventListener("submit",async ev=>{
 ev.preventDefault();m.textContent="";b.disabled=true;b.textContent="확인 중…";
 let key;
 try{key=await derive(c.value);await crypto.subtle.decrypt({name:"AES-GCM",iv:d(P.n)},key,d(P.c))}
 catch(_){m.textContent="입장 코드가 올바르지 않습니다.";f.classList.remove("shake");void f.offsetWidth;f.classList.add("shake");
  b.disabled=false;b.textContent="입장";c.select();return}
 if(r.checked){try{localStorage.setItem(K,P.s+":"+e(await crypto.subtle.exportKey("raw",key)))}catch(_){}}
 await open(key);
});
})();
</script>
</body>
</html>
`;
writeFileSync(out, html);
console.log(`암호화 완료: ${out} (${(html.length / 1024).toFixed(0)} KB)`);
