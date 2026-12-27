// SPDX-License-Identifier: GPL-3.0-only
import QRCode from "qrcode";

const canvas=document.querySelector("canvas");
const message=document.querySelector("#message");
const timer=document.querySelector("#timer");
const title=document.querySelector("h1");
let done=false, countdown, poll;

function finish(heading,text) {
  if (done) return;
  done=true;
  clearInterval(countdown);
  clearTimeout(poll);
  canvas.hidden=timer.hidden=true;
  canvas.width=0;
  title.textContent=heading;
  message.textContent=text;
}
function expired() {
  finish("Link unavailable","Start pairing again in Maverick to get a fresh two-minute link.");
}
async function start() {
  const parts=/^#([\w-]{43})\.([\w-]{43})$/.exec(location.hash);
  history.replaceState(null,"",location.pathname);
  if (!parts) return expired();
  const [,ticket,secret]=parts;
  const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(ticket));
  const commit=btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  async function check() {
    const response=await fetch("/pair/offer",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({commit}),credentials:"omit",redirect:"error",cache:"no-store",
      signal:AbortSignal.timeout(7000)
    });
    if (!response.ok) return expired();
    const {packet,exp,claimed}=await response.json();
    if (done) return;
    if (claimed) return finish("Confirm your phone","Return to Maverick and press Enter. Compare the phone signing key on both screens before confirming. If you didn’t scan this code, cancel pairing.");
    if (typeof packet!=="string" || !Number.isSafeInteger(exp) || exp<=Date.now()) return expired();
    if (canvas.hidden) {
      const tick=()=>{
        const seconds=Math.ceil((exp-Date.now())/1000);
        if (seconds<=0) return expired();
        timer.textContent="Expires in "+Math.floor(seconds/60)+":"+String(seconds%60).padStart(2,"0");
      };
      await QRCode.toCanvas(canvas,["sr2",packet,ticket,secret].join(":"),{
        scale:6,margin:4,errorCorrectionLevel:"L"
      });
      if (done) return;
      message.textContent="In Jadaptive Secure Relay, select Scan pairing code. Check the relay and source key before you allow pairing.";
      canvas.hidden=timer.hidden=false;
      countdown=setInterval(tick,500);
      tick();
    }
    if (!done) poll=setTimeout(()=>check().catch(expired),2500);
  }
  await check();
}
addEventListener("pagehide",expired);
start().catch(expired);
