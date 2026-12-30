// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {execFileSync,spawn} = require("node:child_process");
const {readFileSync} = require("node:fs");
const {once} = require("node:events");
const {Endpoint,generateIdentity} = require("../src/v2/client");
const {nonce,endpoint} = require("../src/v2/wire");

test("managed Java source and recipient on different relays",{timeout:45000},async t=>{
  let keys;
  const channel = nonce();
  const identity = {
    authorize:()=>true,register:()=>true,
    workspace:(s,r,c)=>s===keys.sign && r===phone.me.sign && c===channel
  };
  const {dir,control,a,b} = await require("./fixture.cjs")(t,null,false,true,false,identity);
  for(const role of ["source","recipient"]) await a.provider.v2.configure(role,"external");
  const phone = new Endpoint(control,"recipient",generateIdentity(),":memory:");
  t.after(()=>phone.close());
  phone.send = async packet=>{
    const reply = await b.app.inject({method:"POST",url:endpoint,headers:{host:new URL(control).host},payload:{packet}});
    assert.equal(reply.statusCode,200);
    return reply.json();
  };
  await phone.register();
  execFileSync("keytool",["-importcert","-noprompt","-file",dir+"/cert","-keystore",dir+"/test.p12",
    "-storepass","changeit"],{stdio:"ignore"});
  const cp=readFileSync("sdk-java/target/cp","utf8").trim();
  const source="sdk-java/src/main/java/com/jadaptive/relay/RelaySource.java";
  execFileSync("javac",["-cp",cp,"-d",dir,source,source.replace("RelaySource.java","RelayForms.java"),"integration/WorkspaceInterop.java"]);
  const child=spawn("java",["-Djavax.net.ssl.trustStore="+dir+"/test.p12","-Djavax.net.ssl.trustStorePassword=changeit",
    "-cp",dir+":"+cp,"WorkspaceInterop",control,phone.me.sign,phone.me.box],{stdio:["pipe","pipe","inherit"]});
  t.after(()=>child.kill());
  const exit=once(child,"exit");
  const lines=require("node:readline").createInterface({input:child.stdout})[Symbol.asyncIterator]();
  const [sign,box]=(await lines.next()).value.split(" ");
  keys={sign,box,role:"source"};
  child.stdin.write(channel+"\n");
  for (const kind of ["approval","input"]) {
    assert.equal((await lines.next()).value,"ready");
    await phone.bind({origin:control,channel,peer:keys});
    const task=await phone.poll(channel);
    assert.equal(task.kind,kind);
    await phone.respond(channel,task.id,kind==="input"?"fixture":true);
    child.stdin.write("done\n");
  }
  assert.equal((await exit)[0],0);
});
