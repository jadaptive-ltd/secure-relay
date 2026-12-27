// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {randomUUID,generateKeyPairSync,randomBytes} = require("node:crypto");
const {EventEmitter,once} = require("node:events");
const fixture = require("../integration/fixture.cjs");

for (const pollOnly of [false,true]) test("Mongo browser relay splits proof, WSS, form, retry and racing submissions, pollOnly="+pollOnly,
  {skip:!process.env.RELAY_TEST_MONGO,timeout:25000},async t=>{
  const {RelayClient} = await import("../src/secureRelay/client.mjs");
  const {generate,encrypt,decrypt,encode} = await import("../src/secureRelay/crypto.mjs");
  const {a,b,control,browser} = await fixture(t,undefined,false,true,pollOnly);
  const id = randomUUID(), keys = generateKeyPairSync("ed25519");
  const client = new RelayClient(control,id,keys);
  t.after(()=>client.close());
  await client.enrol(await b.provider.invite(id));
  await b.provider.registration(false);
  const auth = "Basic "+Buffer.from("alice:"+await a.provider.recipient(id,"alice")).toString("base64");
  const post = client.post.bind(client);
  let proof;
  client.post = async (action,payload)=>{
    if (action!=="ticket") return post(action,payload);
    proof = payload;
    const reply = await b.app.inject({method:"POST",url:"/api/v1/secure-relay/ticket",
      headers:{host:new URL(control).host},payload});
    assert.equal(reply.statusCode,200);
    return reply.json();
  };
  const bus = new EventEmitter();
  let count = 0;
  const next = type=>once(bus,type).then(([m])=>m);
  await client.connect(m=>{
    if (m.type==="submission") count++;
    bus.emit(m.type,m);
  });
  await assert.rejects(post("ticket",proof),/403/);
  const form = pair=>({title:"Approval",description:"Synthetic",challenge:encode(randomBytes(32)),
    publicKey:encode(pair.publicKey),fields:[{id:"input",label:"Example",type:"secret"}]});
  const first = generate();
  async function share(id) {
    const event = next("shared");
    client.send({type:"share",id,ttl:60,form:form(first)});
    return (await event).url;
  }
  const url = await share("approval");
  const headers = {authorization:auth,origin:browser,"content-type":"application/json"};
  const view = async link=>(await fetch(link+"/form",{headers})).json();
  async function wait(link,status) {
    for (let i=0;i<100;i++) {
      const row = await view(link);
      if (row.status===status) return row;
      await new Promise(resolve=>setTimeout(resolve,30));
    }
    assert.fail("Expected "+status);
  }
  const row = await view(url);
  assert.equal(row.status,"open");
  const body = await encrypt(row.id,row.form,{input:"synthetic-one"});
  const submit = data=>fetch(url+"/response",{method:"POST",headers,body:JSON.stringify(data)});
  const response = next("submission");
  const results = await Promise.all([submit(body),a.app.inject({method:"POST",
    url:new URL(url).pathname+"/response",headers:{...headers,host:new URL(browser).host},payload:body})]);
  assert.deepEqual([results[0].status,results[1].statusCode].sort(),[202,409]);
  assert.deepEqual(await decrypt(row.id,row.form,await response,first.secretKey),{input:"synthetic-one"});
  const second = generate();
  client.send({type:"outcome",id:row.id,challenge:row.form.challenge,outcome:"retry",form:form(second)});
  const retry = await wait(url,"open");
  assert.equal((await submit(body)).status,400);
  const again = next("submission");
  assert.equal((await submit(await encrypt(row.id,retry.form,{input:"two"}))).status,202);
  assert.deepEqual(await decrypt(row.id,retry.form,await again,second.secretKey),{input:"two"});
  client.send({type:"outcome",id:row.id,challenge:retry.form.challenge,outcome:"complete"});
  await wait(url,"complete");
  const withdrawn = await share("withdrawn");
  client.send({type:"withdraw",id:"withdrawn"});
  await wait(withdrawn,"cancelled");
  const disconnected = await share("disconnect");
  client.close();
  await wait(disconnected,"unavailable");
  assert.equal(count,2);
  await client.connect(m=>bus.emit(m.type,m));
  const replaced = await share("replaced");
  const before = await view(replaced);
  assert.equal(before.status,"open");
  // Another instance takes ownership of this source. Closing the old socket
  // must leave the new connection intact and refuse any old browser reply.
  const replacement = randomBytes(32).toString("hex");
  await b.provider.broker.attach(id,replacement);
  await wait(replaced,"unavailable");
  const stale = await encrypt(before.id,before.form,{input:"late"});
  assert.equal((await fetch(replaced+"/response",{method:"POST",headers,
    body:JSON.stringify(stale)})).status,409);
  const closed = once(client.socket,"close");
  client.send({type:"withdraw",id:"replaced"});
  await closed;
  assert(await b.provider.broker.connected(id,replacement));
  await b.provider.remove("alice");
  assert.equal((await fetch(url,{headers})).status,401);
});
