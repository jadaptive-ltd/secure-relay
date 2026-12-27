// SPDX-License-Identifier: GPL-3.0-only
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {spawn,execFileSync} = require("node:child_process");
const {createInterface} = require("node:readline");
const {generateKeyPairSync,randomUUID,randomBytes} = require("node:crypto");
const {EventEmitter,once} = require("node:events");
const playwright = require("playwright");
const fixture = require("./fixture.cjs");

async function open(t,engine,username,password) {
  const browser = await playwright[engine].launch({timeout:20000});
  t.after(()=>browser.close());
  const page = await browser.newPage({ignoreHTTPSErrors:true,httpCredentials:{username,password}});
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on("pageerror",err=>errors.push(err.message));
  t.after(()=>assert.deepEqual(errors,[]));
  return page;
}

test("JDK 25 enrolment, WSS, Chromium response and Java decryption", {timeout:60000},async t=>{
  const {dir,control,provider,browser} = await fixture(t);
  const id = randomUUID();
  execFileSync("keytool",["-importcert","-noprompt","-file",dir+"/cert","-keystore",dir+"/test.p12",
    "-storepass","changeit"],{stdio:"ignore"});
  const child = spawn("java",["-Djavax.net.ssl.trustStore="+dir+"/test.p12",
    "-Djavax.net.ssl.trustStorePassword=changeit","integration/RelayInterop.java",control,id],
    {stdio:["pipe","pipe","inherit"]});
  const exited = once(child,"exit");
  t.after(()=>child.kill());
  const lines = createInterface({input:child.stdout});
  child.stdin.end(provider.invite(id)+"\n");
  const {value:url} = await lines[Symbol.asyncIterator]().next();
  assert(url && url.startsWith(browser+"/s/"));
  const page = await open(t,"chromium","tester",provider.recipient(id,"tester"));
  await page.goto(url);
  await page.getByLabel("Test input").fill("synthetic-check");
  await page.getByText("Submit",{exact:true}).click();
  assert.equal((await exited)[0],0);
  await page.getByText(/Interaction complete/).waitFor();
});

for (const engine of ["chromium","firefox","webkit"]) {
  for (const sharedHost of [false,true]) test(engine+" structured input, links, retry, actions, cancellation and expiry, shared host="+sharedHost,{timeout:60000},async t=>{
    const {control,provider} = await fixture(t,undefined,sharedHost);
    const {RelayClient} = await import("../src/secureRelay/client.mjs");
    const {generate,encode,decrypt} = await import("../src/secureRelay/crypto.mjs");
    const id = randomUUID();
    const client = new RelayClient(control,id,generateKeyPairSync("ed25519"));
    t.after(()=>client.close());
    await client.enrol(provider.invite(id));
    const bus = new EventEmitter();
    await client.connect(m=>bus.emit(m.type,m));
    const page = await open(t,engine,"alice",provider.recipient(id,"alice"));
    const challenge = () => encode(randomBytes(32));
    let keys = generate();
    let form = {title:"<b>Test</b>",description:"Synthetic request",challenge:challenge(),
      publicKey:encode(keys.publicKey),fields:[{id:"answer",label:"Test field",type:"secret"}],
      links:[{label:"Continue",url:"https://example.org/login"}]};
    async function visit(id,ttl=60) {
      const ready = once(bus,"shared");
      client.send({type:"share",id,form,ttl});
      const [{url}] = await ready;
      await page.goto(url);
      await page.locator("#response").waitFor();
      assert.equal(await page.locator("#title").textContent(),form.title);
    }
    async function click(label,expected) {
      const incoming = once(bus,"submission");
      await page.getByRole("button",{name:label,exact:true}).click();
      const [msg] = await incoming;
      assert.deepEqual(await decrypt(msg.id,form,msg,keys.secretKey),expected);
      return {type:"outcome",id:msg.id,challenge:msg.challenge};
    }
    await visit("one");
    assert.equal(await page.locator("#title b").count(),0);
    assert.equal(await page.locator("#response a").getAttribute("rel"),"noopener noreferrer");
    assert.equal(await page.getByLabel("Test field").getAttribute("type"),"password");
    await page.getByLabel("Test field").fill("trial");
    const first = await click("Submit",{answer:"trial"});
    keys = generate();
    form = {...form,title:"Retry",challenge:challenge(),publicKey:encode(keys.publicKey),
      fields:[],actions:[{id:"ok",label:"Approve"}]};
    client.send({...first,outcome:"retry",form});
    const second = await click("Approve",{action:"ok"});
    client.send({...second,outcome:"complete"});
    await page.getByText(/Interaction complete/).waitFor();
    keys = generate();
    form = {...form,actions:[],challenge:challenge(),publicKey:encode(keys.publicKey)};
    await visit("two");
    client.send({...await click("Cancel",{cancel:true}),outcome:"cancelled"});
    await page.getByText(/interaction was cancelled/).waitFor();
    keys = generate();
    form = {...form,challenge:challenge(),publicKey:encode(keys.publicKey)};
    await visit("three",5);
    await page.getByText(/link has expired/).waitFor();
    assert(await page.locator("#response").isHidden());
  });
}
