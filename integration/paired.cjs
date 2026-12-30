// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {execFileSync,spawn} = require("node:child_process");
const {mkdtempSync,readFileSync,rmSync} = require("node:fs");
const {tmpdir} = require("node:os");
const {once} = require("node:events");
const {Endpoint,generateIdentity} = require("../src/v2/client");

test("Docker v2: Java source to Node recipient via QR", {timeout:process.env.RELAY_SLOW_TEST ? 150000 : 60000}, async t=>{
  const dir = mkdtempSync(tmpdir()+"/relay2-");
  const docker = (...args)=>execFileSync("docker",args,{encoding:"utf8"}).trim();
  const volume = docker("volume","create");
  let container;
  t.after(()=>{
    if (container) docker("rm","-f",container);
    docker("volume","rm",volume);
    rmSync(dir,{recursive:true,force:true});
  });
  execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1",
    "-keyout","key","-out","cert","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1"],
    {cwd:dir,stdio:"ignore"});
  const cert = readFileSync(dir+"/cert");
  require("node:tls").setDefaultCACertificates([cert.toString()]);
  execFileSync("keytool",["-importcert","-noprompt","-file",dir+"/cert","-keystore",dir+"/test.p12",
    "-storepass","changeit"],{stdio:"ignore"});
  const probe = require("node:net").createServer().listen(0,"127.0.0.1");
  await once(probe,"listening");
  const port = probe.address().port;
  probe.close();
  await once(probe,"close");
  const origin = "https://127.0.0.1:"+port;
  for (const file of ["cert","key"]) {
    execFileSync("docker",["run","--rm","-i","-v",volume+":/data","secure-relay:phase2",
      "sh","-c","umask 077; cat > /data/"+file],{input:readFileSync(dir+"/"+file)});
  }
  container = docker("run","-d","-v",volume+":/data","-p","127.0.0.1:"+port+":8443",
    "-e","CONTROL_ORIGIN="+origin,"-e","BROWSER_ORIGIN=https://localhost:"+port,
    "-e","TLS_KEY=/data/key","-e","TLS_CERT=/data/cert","secure-relay:phase2");
  const admin = (...args)=>docker("exec",container,"node","src/admin.js",...args);
  admin("policy","source","invitation");
  admin("policy","recipient","pairing");
  const path = "sdk-java/target/";
  const cp = [path+"test-classes",path+"secure-relay-client-0.2.0-SNAPSHOT.jar",
    readFileSync(path+"cp","utf8").trim()].join(":");
  const java = spawn("java",["-Djavax.net.ssl.trustStore="+dir+"/test.p12",
    "-Djavax.net.ssl.trustStorePassword=changeit","-cp",cp,"com.jadaptive.relay.Interop",origin],
    {stdio:["pipe","pipe","inherit"]});
  t.after(()=>java.kill());
  const exit = once(java,"exit");
  const lines = require("node:readline").createInterface({input:java.stdout})[Symbol.asyncIterator]();
  const next = async()=> (await lines.next()).value;
  const send = s=>java.stdin.write(s+"\n");
  send(admin("issue","source"));
  const qr = await next();
  assert(qr?.startsWith("sr2:"));
  admin("policy","source","disabled");
  const peer = new Endpoint(origin,"recipient",generateIdentity(),dir+"/state.db");
  t.after(()=>peer.close());
  const channel = await peer.claim(qr,(pin,grant)=>pin.role==="source" && grant==="both");
  send(peer.me.sign);
  assert.equal(await next(),"approval");
  await peer.accept(channel);
  const first = await peer.poll(channel);
  assert.equal(first.prompt,"Restart test service?");
  if (process.env.RELAY_SLOW_TEST) {
    await new Promise(resolve=>setTimeout(resolve,65000));
  }
  await peer.respond(channel,first.id,true);
  send("ok");
  assert.equal(await next(),"input");
  const second = await peer.poll(channel);
  assert.equal(second.kind,"input");
  await peer.respond(channel,second.id,"synthetic");
  send("ok");
  assert.equal(await next(),"review");
  const review=await peer.poll(channel);
  assert.equal(review.wizard.preset,"command-review");
  await peer.respond(channel,review.id,"block_node");
  send("ok");
  assert.equal(await next(),"form");
  const form=await peer.poll(channel);
  const state=require("../src/forms/engine.cjs").session(form.wizard);
  state.change("name","sample");
  await peer.respond(channel,form.id,state.act("finish").result);
  send("ok");
  assert.equal(await next(),"cancelled");
  assert.equal(await peer.poll(channel),null);
  send("ok");
  assert.equal(await next(),"revoked");
  await assert.rejects(peer.poll(channel),/403/);
  assert.equal((await exit)[0],0);
});
