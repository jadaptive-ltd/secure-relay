// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const {MongoClient} = require("mongodb");
const {randomUUID} = require("node:crypto");
const {Endpoint,generateIdentity} = require("../src/v2/client");
const {endpoint,nonce,hash} = require("../src/v2/wire");
const {server} = require("../src/server");
const {shared,open} = require("../src/storage");
const uri = process.env.RELAY_TEST_MONGO;
const origin = "https://relay.example";

function post(port,body,path=endpoint) {
  return new Promise((resolve,reject)=>{
    const headers = {host:"relay.example","content-type":"application/json"};
    if (path==="/pair/offer") headers.origin = origin;
    const req = http.request({host:"127.0.0.1",port,path,method:"POST",headers},res=>{
      let data = "";
      res.on("data",chunk=>data+=chunk);
      res.on("end",()=>res.statusCode===200 ? resolve(JSON.parse(data)) : reject(Error("HTTP "+res.statusCode)));
    });
    req.on("error",reject);
    req.end(JSON.stringify(body));
  });
}

async function winner(...promises) {
  const results = await Promise.allSettled(promises);
  assert.equal(results.filter(r=>r.status==="fulfilled").length,1,JSON.stringify(results));
  assert.match(results.find(r=>r.status==="rejected").reason.message,/HTTP 403/);
  return results.findIndex(r=>r.status==="fulfilled");
}

test("two relay listeners share MongoDB without affinity", {skip:!uri,timeout:30000},async t=>{
  const name = "relay_test_"+randomUUID().replaceAll("-","");
  const client = await new MongoClient(uri).connect();
  const db = client.db(name);
  const servers = new Set();
  t.after(async ()=>{
    for (const stop of servers) await stop();
    await db.dropDatabase();
    await client.close();
  });
  let denied;
  const identity = {
    authorize: async p=>p.sign!==denied,
    register: async p=>p.role==="source" && p.token==="test-only"
  };
  async function start(provider) {
    const app = server({provider,identity,control:origin,browser:origin,sharedHost:true,gateway:true});
    await app.listen({host:"127.0.0.1",port:0});
    const port = app.server.address().port;
    async function stop() {
      await app.close();
      await provider.close();
      servers.delete(stop);
    }
    servers.add(stop);
    return {port,stop,reg:provider.v2};
  }
  const standalone = ()=>open({RELAY_STORAGE:"mongo",RELAY_MONGO_URI:uri,
    RELAY_MONGO_DATABASE:name,CONTROL_ORIGIN:origin});
  let a = await start(await standalone());
  const b = await start(await shared(db,origin));
  await assert.rejects(shared(db,"https://other.example"));
  function make(role,route) {
    const peer = new Endpoint(origin,role,generateIdentity(),":memory:");
    t.after(()=>peer.close());
    peer.send = packet=>post(route().port,{packet});
    return peer;
  }
  const source = make("source",()=>a);
  const phones = [make("recipient",()=>a),make("recipient",()=>b)];
  const yes = ()=>true;
  await b.reg.configure("source","external");
  await assert.rejects(source.register("invalid"),/403/);
  await source.register("test-only");
  await a.reg.configure("source","disabled");
  await b.reg.configure("recipient","pairing");
  const commit = hash(nonce());
  const raw = await source.sign("offer",{grant:"both",browser:true,commit});
  await source.send(raw);
  assert.equal((await post(b.port,{commit},"/pair/offer")).packet,raw);
  const {qr,channel} = await source.offer("both");
  const phone = phones[await winner(...phones.map(p=>p.claim(qr,yes)))];
  phone.send = packet=>post(b.port,{packet});
  await source.confirm(channel,yes);
  await phone.accept(channel);
  const packet = await phone.sign("poll",{channel});
  await winner(post(a.port,{packet}),post(b.port,{packet}));
  const id = await source.request(channel,"input","Private prompt");
  await a.stop();
  assert.deepEqual(await phone.poll(channel),{id,kind:"input",prompt:"Private prompt"});
  await phone.respond(channel,id,"private answer");
  a = await start(await standalone());
  await assert.rejects(post(a.port,{packet}),/403/);
  assert.deepEqual(await source.result(channel,id),{value:"private answer"});
  assert.doesNotMatch(JSON.stringify(await db.collection("relay_requests").findOne({_id:id})),/Private prompt|private answer/);
  const approval = await source.request(channel,"approval","Proceed?");
  assert.equal((await phone.poll(channel)).id,approval);
  await phone.respond(channel,approval,true);
  assert.deepEqual(await source.result(channel,approval),{value:true});
  const race = await source.request(channel,"approval","Race");
  await phone.poll(channel);
  const outcome = await winner(source.call("cancel",{channel,request:race}),phone.respond(channel,race,true));
  if (outcome===1) assert.deepEqual(await source.result(channel,race),{value:true});
  else await assert.rejects(source.result(channel,race),/403/);
  const stale = await source.request(channel,"approval","Expired");
  await db.collection("relay_requests").updateOne({_id:stale},{$set:{expires:new Date(0)}});
  assert.equal(await phone.poll(channel),null);
  await assert.rejects(source.result(channel,stale),/403/);
  denied = phone.me.sign;
  await assert.rejects(phone.poll(channel),/403/);
  denied = undefined;
  assert.equal(await phone.poll(channel),null);
  // Consuming an invitation and adding a peer must commit together.
  await a.reg.configure("source","invitation");
  const invite = await b.reg.invite("source");
  const candidates = [make("source",()=>a),make("source",()=>b)];
  await winner(...candidates.map(c=>c.register(invite)));
  await assert.rejects(make("source",()=>a).register(invite),/403/);
  const fresh = make("recipient",()=>b);
  const pending = await source.offer("approval");
  await fresh.claim(pending.qr,yes);
  await b.reg.configure("recipient","disabled");
  await a.reg.configure("recipient","pairing");
  await assert.rejects(source.confirm(pending.channel,yes),/403/);
  assert(!await b.reg.active(fresh.me));
  await a.reg.revoke(source.me.sign);
  await assert.rejects(phone.poll(channel),/403/);
  assert.equal((await b.reg.list()).channels.length,1);
  assert(await a.reg.limit("test",1));
  assert(!await b.reg.limit("test",1));
  await assert.rejects(post(b.port,{},"/api/v1/secure-relay/challenge"),/403/);
  await b.stop();
  await db.command({ping:1});
});

test("hosted push tokens rotate, expire and follow peer revocation", {skip:!uri},async t=>{
  const client=await new MongoClient(uri).connect();
  const db=client.db("relay_test_"+randomUUID().replaceAll("-",""));
  t.after(async()=>{await db.dropDatabase();await client.close()});
  let now=Date.now();
  const reg=await require("../src/v2/mongo").mongo(db,origin,()=>now);
  const phone=new Endpoint(origin,"recipient",generateIdentity(),":memory:");
  t.after(()=>phone.close());
  const key=phone.me.sign, first=nonce(), second=nonce();
  await db.collection("relay_peers").insertOne({_id:key,revoked:0,keys:[key,phone.me.box]});
  const read=()=>reg.run(r=>r.pushTarget(key));
  await reg.run(r=>r.savePush(key,first));
  await reg.run(r=>r.savePush(key,second));
  await reg.run(r=>r.dropPush(key,first));
  assert.equal((await read()).token,second);
  assert(!JSON.stringify(await reg.list()).includes(second));
  now+=31*86400000;
  assert.equal(await read(),null);
  await reg.run(r=>r.savePush(key,second));
  await reg.revoke(key);
  assert.equal(await read(),null);
});
