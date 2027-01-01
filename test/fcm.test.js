// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {sender,notify} = require("../src/v2/fcm");
const {install} = require("../src/v2/server");
const {Endpoint,generateIdentity} = require("../src/v2/client");
const {endpoint,nonce} = require("../src/v2/wire");
const origin="https://relay.example";

test("FCM sends only an expiring hint and distinguishes invalid tokens from outages",async t=>{
  const send=sender("example-project",{getClient:async()=>({
    getRequestHeaders:async()=>new Headers({authorization:"Bearer test"})
  })});
  const token=nonce();
  let result=new Response("{}");
  const http=t.mock.method(global,"fetch",async(url,options)=>{
    assert.equal(url,"https://fcm.googleapis.com/v1/projects/example-project/messages:send");
    const {message}=JSON.parse(options.body);
    const expiration=message.apns.headers["apns-expiration"];
    const remaining=Number(expiration)-Math.floor(Date.now()/1000);
    assert.ok(remaining>0 && remaining<=60);
    assert.deepEqual(message,{apns:{
      headers:{"apns-push-type":"alert","apns-priority":"10","apns-collapse-id":"pending",
        "apns-expiration":expiration},
      payload:{aps:{alert:{title:"Secure Relay",body:"A request is waiting for your response."},
        sound:"default","interruption-level":"time-sensitive"}}
    },token,data:{event:"pending"},android:{
      priority:"HIGH",collapse_key:"pending",ttl:message.android.ttl}});
    assert.match(message.android.ttl,/^[1-9][0-9]?s$/);
    return result;
  });
  await send(token,Date.now()-1);
  assert.equal(http.mock.callCount(),0);
  await send(token,Date.now()+60000);
  result=new Response("{}",{status:503});
  await assert.rejects(send(token,Date.now()+60000));
  result=Response.json({error:{details:[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError",
    errorCode:"UNREGISTERED"}]}},{status:404});
  assert.equal(await send(token,Date.now()+60000),"invalid");
});

test("hosted push follows signed recipients and committed authorised requests",async t=>{
  const app=require("fastify")();
  const make=role=>new Endpoint(origin,role,generateIdentity(),":memory:");
  const phone=make("recipient"), node=make("source"),channel=nonce();
  t.after(async()=>{phone.close();node.close();await app.close()});
  let target,record,allowed=true,committed=false;
  const seen=new Set(),sent=[];
  const registry={
    active:()=>true,consume:p=>{assert(!seen.has(p.id));seen.add(p.id)},
    channel:()=>({managed:true,issuer:node.me.sign,guest:phone.me.sign,grantName:"both"}),
    savePush:(_id,token)=>{target={_id,token}},
    dropPush:()=>{target=null},pushTarget:id=>target?._id===id?target:null,
    request:(id,row)=>{record=row},get:()=>record
  };
  const storage={async run(fn){const result=await fn(registry);if(record)committed=true;return result}};
  install(app,origin,storage,{authorize:()=>true,workspace:()=>allowed},false,async token=>{
    sent.push({token,committed});
    throw Error("simulated outage");
  });
  const submit=async packet=>(await app.inject({method:"POST",url:endpoint,payload:{packet}})).statusCode;
  const register=(client,fcm)=>client.sign("push",{channel,fcm}).then(submit);
  assert.equal(await register(node,nonce()),403);
  assert.equal(await register(phone,"bad"),403);
  const first=await phone.sign("push",{channel,fcm:nonce()});
  assert.equal(await submit(first),200);
  assert.equal(await submit(first),403);
  const token=nonce();
  assert.equal(await register(phone,token),200);
  const request=()=>node.sign("request",{channel,kind:"approval",data:"a..b.c.d"}).then(submit);
  allowed=false;
  assert.equal(await request(),403);
  assert.equal(record,undefined);
  allowed=true;
  assert.equal(await request(),200);
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(sent,[{token,committed:true}]);
  assert.equal(await register(phone,""),200);
  assert.equal(await request(),200);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(sent.length,1);
});

test("obsolete and answered requests never wake a phone",async()=>{
  const send=()=>assert.fail("unexpected send");
  const storage={run:fn=>fn({channel:()=>({managed:true}),get:()=>({channel:"a",response:"done"})})};
  await notify(storage,send,{channel:"a",exp:Date.now()+60000});
});
