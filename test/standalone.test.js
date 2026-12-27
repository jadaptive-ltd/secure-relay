// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {randomUUID,generateKeyPairSync,randomBytes} = require("node:crypto");

const {mkdtempSync,rmSync} = require("node:fs");
const {tmpdir} = require("node:os");
const {once} = require("node:events");
const {local} = require("../src/local");


test("local registration is closed by default and invitations cannot survive lockdown", t => {
  const dir = mkdtempSync(tmpdir()+"/relay-");
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const id = randomUUID();
  let db = local(dir+"/test.db");
  assert.throws(()=>db.invite(id));
  db.registration(true);
  const old = db.invite(id);
  db.registration(false);
  db.registration(true);
  assert.equal(db.enrol(id,"ignored",old),false);
  const invite = db.invite(id);
  assert.equal(db.enrol(id,"key",invite),true);
  assert.equal(db.enrol(id,"other",invite),false);
  db.registration(false);
  db.close();
  db = local(dir+"/test.db");
  assert.equal(db.permits(id),true);
  assert.throws(()=>db.invite(randomUUID()));
  db.revoke(id);
  assert.equal(db.permits(id),false);
  db.close();
});

for (const shared of [false,true]) test("HTTPS enrolment, WSS and a registered browser, shared host="+shared, {timeout:15000}, async t => {
  const { RelayClient } = await import("../src/secureRelay/client.mjs");
  const { generate,encrypt,decrypt,encode,suite } = await import("../src/secureRelay/crypto.mjs");
  const {control,browser,provider} = await require("../integration/fixture.cjs")(t,undefined,shared);
  const id = randomUUID();
  const client = new RelayClient(control,id,generateKeyPairSync("ed25519"));
  t.after(()=>client.close());
  provider.registration(true);
  const invitation = provider.invite(id);
  await client.enrol(invitation);
  await assert.rejects(client.enrol(invitation),/403/);
  const substitute = new RelayClient(control,id,generateKeyPairSync("ed25519"));
  await assert.rejects(substitute.enrol(invitation),/403/);
  await assert.rejects(substitute.connect(()=>{}),/403/);
  const other = randomUUID();
  const peer = new RelayClient(control,other,generateKeyPairSync("ed25519"));
  await peer.enrol(provider.invite(other));
  provider.registration(false);
  const wrong = "Basic "+Buffer.from("bob:"+provider.recipient(other,"bob")).toString("base64");
  const password = provider.recipient(id,"alice");
  const authorization = "Basic "+Buffer.from("alice:"+password).toString("base64");
  const events = new (require("node:events").EventEmitter)();
  const next = type => once(events,type).then(([m])=>m);
  await client.connect(m => events.emit(m.type,m));
  const pair = generate();
  const form = {title:"Test",description:"Approval",publicKey:encode(pair.publicKey),
    challenge:encode(randomBytes(32)),version:1,suite,fields:[{id:"value",type:"secret",label:"Example"}]};
  const request = {type:"share",id:"demo",ttl:60,form};
  const rejected = next("rejected");
  client.send({...request,profile:"private"});
  assert.equal((await rejected).reason,"routing_unavailable");
  const sharedEvent = next("shared");
  client.send(request);
  const {url} = await sharedEvent;
  assert.equal((await fetch(url)).status,401);
  if (!shared) assert.equal((await fetch(url.replace(browser,control),{headers:{authorization}})).status,404);
  assert.equal((await fetch(url,{headers:{authorization}})).status,200);
  const view = await (await fetch(url+"/form",{headers:{authorization}})).json();
  const body = JSON.stringify(await encrypt(view.id,view.form,{value:"example"}));
  for (const suffix of ["","/form","/response"]) {
    const options = suffix === "/response" ? {method:"POST",body} : {};
    const result = await fetch(url+suffix,{...options,headers:{origin:browser,
      authorization:wrong,"content-type":"application/json"}});
    assert.equal(result.status,401);
  }
  const post = origin => fetch(url+"/response",{method:"POST",headers:{authorization,origin,"content-type":"application/json"},body});
  assert.equal((await post(shared ? "https://unrelated.example" : control)).status,403);
  const received = next("submission");
  assert.equal((await post(browser)).status,202);
  assert.deepEqual(await decrypt(view.id,form,await received,pair.secretKey),{value:"example"});
  provider.remove("alice");
  assert.equal((await fetch(url+"/form",{headers:{authorization}})).status,401);
  const closed = once(client.socket,"close");
  provider.revoke(id);
  client.send({...request,id:"after-revoke"});
  assert.equal((await closed)[0],1008);
  await assert.rejects(client.connect(()=>{}),/403/);
  assert.equal((await fetch(url+"/form",{headers:{authorization}})).status,401);
});

test("expired invitations cannot enrol and the UUID can be invited again",t=>{
  let time = 0;
  const db = local(":memory:",()=>time);
  t.after(()=>db.close());
  const id = randomUUID();
  db.registration(true);
  const first = db.invite(id);
  assert.throws(()=>db.invite(id));
  time = 300000;
  assert.equal(db.enrol(id,"key",first),false);
  const next = db.invite(id);
  assert.equal(db.enrol(id,"key",first),false);
  assert.equal(db.enrol(id,"key",next),true);
  assert.throws(()=>db.invite(id));
});

test("gateway mode requires explicit trust and a matching host",async t=>{
  const {server}=require("../src/server");
  const control="https://relay.example", provider=local(":memory:");
  const base={control,browser:control,provider};
  assert.throws(()=>server({...base,gateway:true}));
  assert.throws(()=>server({...base,sharedHost:true}));
  const app=server({...base,sharedHost:true,gateway:true});
  t.after(async()=>{await app.close();provider.close()});
  const call=headers=>app.inject({method:"POST",url:"/api/v1/secure-relay/challenge",
    headers:{host:"relay.example",...headers},payload:{}});
  assert.equal((await call({host:"wrong.example","x-forwarded-host":"relay.example"})).statusCode,404);
  assert.equal((await call({origin:control})).statusCode,403);
  assert.equal((await call({"sec-fetch-site":"same-origin"})).statusCode,403);
});
