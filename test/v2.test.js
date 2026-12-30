// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fixture = require("../integration/fixture.cjs");
const {Endpoint,generateIdentity} = require("../src/v2/client");
const {verify,nonce} = require("../src/v2/wire");

const yes = ()=>true;
async function setup(t,external) {
  const {control,provider,dir} = await fixture(t,external);
  const reg = provider.v2;
  function make(role,keys=generateIdentity(),path=":memory:") {
    const client = new Endpoint(control,role,keys,path);
    t.after(()=>client.close());
    return client;
  }
  const a = make("source"), b = make("recipient");
  reg.configure("source","invitation");
  const token = reg.invite("source");
  await a.register(token);
  await assert.rejects(make("source").register(token));
  reg.configure("source","disabled");
  reg.configure("recipient","pairing");
  return {a,b,make,reg,dir};
}

test("source lockdown, consent, single winner, independent pins and revocation",async t=>{
  const {a,b,make,reg} = await setup(t);
  const other = make("recipient");
  await assert.rejects(other.call("poll",{channel:nonce()}));
  assert.throws(()=>reg.invite("source"));
  const {qr,channel} = await a.offer("both");
  await assert.rejects(b.claim(qr,()=>false));
  const results = await Promise.allSettled([b.claim(qr,yes),other.claim(qr,yes)]);
  assert.equal(results.filter(r=>r.status==="fulfilled").length,1);
  const peer = results[0].status==="fulfilled"?b:other;
  assert(!reg.active(peer.me));
  await assert.rejects(a.confirm(channel,()=>false));
  await a.confirm(channel,yes);
  await peer.accept(channel);
  assert(reg.active(peer.me));
  await assert.rejects(peer.claim(qr,yes));
  const id = await a.request(channel,"input","Enter code");
  assert.deepEqual(await peer.poll(channel),{id,kind:"input",prompt:"Enter code"});
  await assert.rejects(peer.poll(channel));
  const second=await a.request(channel,"input","Another");
  assert.ok((await peer.call("poll",{channel,request:second})).packet);
  await a.cancel(channel,second);
  assert.deepEqual(await peer.call("poll",{channel,request:second}),{});
  assert.ok((await peer.call("poll",{channel,request:id})).packet);
  await peer.respond(channel,id,"fixture");
  assert.deepEqual(await peer.call("poll",{channel,request:id}),{});
  assert.deepEqual(await a.result(channel,id),{value:"fixture"});
  await assert.rejects(a.result(channel,id));
  const display=[{type:"warning-alert",text:"Verify destination"},{type:"command",label:"Command",text:"whoami"}];
  const prompt="Verify destination\nCommand: whoami";
  await assert.rejects(a.request(channel,"approval","Different",60,display));
  const next=await a.request(channel,"approval",prompt,60,display);
  assert.deepEqual(await peer.poll(channel),{id:next,kind:"approval",prompt,display});
  await peer.respond(channel,next,true);
  assert.deepEqual(await a.result(channel,next),{value:true});
  const schema="secure-relay/form/1";
  for(const [wizard,value] of [
    [{schema,preset:"command-review"},"block_node"],
    [{schema,pages:[{id:"subject",title:"Subject",fields:[{type:"text",id:"cn",label:"Name"}],
      actions:[{type:"submit",id:"finish",label:"Finish"}]}]},{action:"finish",values:{cn:"example.org"}}]
  ]) {
    const request=await a.form(channel,prompt,wizard,60,display);
    assert.deepEqual((await peer.poll(channel)).wizard,wizard);
    await assert.rejects(peer.respond(channel,request,true));
    await peer.respond(channel,request,value);
    assert.deepEqual(await a.result(channel,request),{value});
  }
  const pending = await a.request(channel,"approval","Allow?");
  await peer.revoke(channel);
  await assert.rejects(a.result(channel,pending));
  await assert.rejects(a.request(channel,"input","stop"));
  await assert.rejects(peer.poll(channel));
});

test("relay substitution, expired packets, grant limits and replay after restart",async t=>{
  const {a,make,dir} = await setup(t);
  const identity = generateIdentity(), path = dir+"/device.db";
  const b = make("recipient",identity,path);
  const {qr,channel} = await a.offer("approval");
  const forged = await make("recipient").sign("claim",{channel});
  await b.claim(qr,yes);
  const call = a.call.bind(a);
  a.call = async()=>({packet:forged});
  await assert.rejects(a.confirm(channel,yes));
  a.call = call;
  await a.confirm(channel,yes);
  await b.accept(channel);
  await assert.rejects(a.request(channel,"input","not allowed"));
  const packet = await a.sign("poll",{channel});
  await assert.rejects(verify(packet,"https://wrong.example"));
  await assert.rejects(a.send(await a.sign("offer",{exp:Date.now()-1})));
  const id = await a.request(channel,"approval","Allow?");
  const response = await b.call("poll",{channel});
  assert.equal((await b.poll(channel)).id,id);
  const restarted = make("recipient",identity,path);
  restarted.call = async()=>response;
  await assert.rejects(restarted.poll(channel));
  const signed = await b.sign("poll",{channel});
  await b.send(signed);
  await assert.rejects(b.send(signed));
  await a.cancel(channel,id);
  await assert.rejects(b.respond(channel,id,true));
  assert.equal(await b.poll(channel),null);
});

test("external denial, recipient invitations and reverse pairing with policy change",async t=>{
  const {a,b,make,reg} = await setup(t,p=>p.token==="test-only" && p.role==="recipient");
  reg.configure("recipient","external");
  await assert.rejects(b.register("invalid"));
  await b.register("test-only");
  reg.configure("recipient","invitation");
  await make("recipient").register(reg.invite("recipient"));
  const source = make("source");
  reg.configure("source","pairing");
  const {qr,channel} = await b.offer("input");
  await source.claim(qr,yes);
  reg.configure("source","disabled");
  await assert.rejects(b.confirm(channel,yes));
  assert(!reg.active(source.me));
  reg.configure("source","pairing");
  await assert.rejects(b.confirm(channel,yes));
  const next = await b.offer("both");
  await source.claim(next.qr,yes);
  await b.confirm(next.channel,yes);
  await source.accept(next.channel);
  await assert.rejects(a.call("result",{channel:next.channel,request:nonce()}));
  reg.revoke(source.me.sign);
  await assert.rejects(b.poll(next.channel));
});

test("QR expiry, confidential QR proof and recipient permissions survive a dishonest relay",async t=>{
  const {a,b,make} = await setup(t);
  const image = await a.offerImage("approval");
  assert.equal(image.png.subarray(1,4).toString(),"PNG");
  const {qr,channel} = await a.offer("approval");
  const [prefix,raw,ticket,secret] = qr.split(":");
  const stale = await a.sign("offer",{exp:Date.now()-1,grant:"both"});
  await assert.rejects(b.claim([prefix,stale,ticket,secret].join(":"),yes));
  await b.claim(qr,yes);
  const original = a.call.bind(a);
  const claim = await original("inspect",{channel});
  const parsed = await verify(claim.packet,a.origin);
  const impostor = make("recipient");
  const forged = await impostor.sign("claim",{...parsed,...impostor.me});
  a.call = async()=>({packet:forged});
  await assert.rejects(a.confirm(channel,yes));
  a.call = original;
  await a.confirm(channel,yes);
  await b.accept(channel);
  const data = await a.seal(channel,{prompt:"Unexpected input"});
  const unauthorized = await a.sign("request",{channel,kind:"input",data});
  await assert.rejects(a.send(unauthorized));
  b.call = async()=>({packet:unauthorized});
  await assert.rejects(b.poll(channel));
  const swapped = await impostor.sign("request",{channel,kind:"approval",data});
  b.call = async()=>({packet:swapped});
  await assert.rejects(b.poll(channel));
});

test("disabled pairing, absent external provider and invalid version fail closed",async t=>{
  const {a,b,reg} = await setup(t);
  const {qr} = await a.offer("approval");
  reg.configure("recipient","disabled");
  await assert.rejects(b.claim(qr,yes));
  reg.configure("recipient","external");
  await assert.rejects(b.register("synthetic"));
  await assert.rejects(a.call("offer",{v:1,grant:"both",commit:nonce()}));
  assert(!reg.active(b.me));
});
