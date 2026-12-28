// SPDX-License-Identifier: GPL-3.0-only
// Generate disposable test identities outside app resources. Never package the fixture.
const {Endpoint,generateIdentity} = require("../../src/v2/client");
const {nonce,hash} = require("../../src/v2/wire");
const {createHmac} = require("node:crypto");
const fs = require("node:fs");
const origin = "https://relay.example.org";
async function run() {
  if(process.argv[2]==="check") {
    const f = JSON.parse(fs.readFileSync(process.argv[3]));
    const source = new Endpoint(origin,"source",f.source,":memory:");
    source.save(f.channel,f.peer,"both");
    const reply = fs.readFileSync(process.argv[4],"utf8").trim();
    // Match both native tests' synthetic clock, independent of CI build time.
    Date.now=()=>f.now;
    const [p,body]=await source.open(reply,"respond",f.channel);
    require("node:assert/strict").equal(body.value,"fixture answer");
    require("node:assert/strict").equal(p.request,f.id);
    require("node:assert/strict").equal(p.exp,f.now+60000);
    source.close();
    return;
  }
  const source=generateIdentity();
  const s = new Endpoint(origin,"source",source,":memory:");
  const r = new Endpoint(origin,"recipient",generateIdentity(),":memory:");
  s.send=async()=>({});
  const {channel,qr}=await s.offer("both");
  const [,raw,,secret]=qr.split(":");
  s.save(channel,r.me,"both");
  const id=nonce(), now=Date.now();
  const data=await s.seal(channel,{prompt:"Enter the test code",display:[{type:"info-alert",text:"Enter the test code"}]});
  const request=await s.sign("request",{id,channel,kind:"input",exp:now+60000,data});
  const proof=createHmac("sha256",Buffer.from(secret,"base64url")).update(
    ["sr2",hash(raw),"recipient",r.me.sign,r.me.box,id].join("\n")).digest("base64url");
  const key=k=>k.export({type:"pkcs8",format:"der"}).toString("base64url");
  const result={source,peer:r.me,now,id,channel,qr,proof,request,sign:key(r.signing),box:key(r.encryption)};
  fs.writeFileSync(process.argv[2],JSON.stringify(result),{mode:0o600});
  r.close();s.close();
}
run().catch(()=>{console.error("Mobile interop failed"); process.exitCode=1});
