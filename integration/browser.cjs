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

for (const cluster of process.env.RELAY_TEST_MONGO ? [false,true] : [false])
test("JDK 25 enrolment, WSS, Chromium response and Java decryption, cluster="+cluster, {timeout:60000},async t=>{
  const {dir,control,provider,browser} = await fixture(t,undefined,false,cluster);
  const id = randomUUID();
  execFileSync("keytool",["-importcert","-noprompt","-file",dir+"/cert","-keystore",dir+"/test.p12",
    "-storepass","changeit"],{stdio:"ignore"});
  const child = spawn("java",["-Djavax.net.ssl.trustStore="+dir+"/test.p12",
    "-Djavax.net.ssl.trustStorePassword=changeit","integration/RelayInterop.java",control,id],
    {stdio:["pipe","pipe","inherit"]});
  const exited = once(child,"exit");
  t.after(()=>child.kill());
  const lines = createInterface({input:child.stdout});
  child.stdin.end(await provider.invite(id)+"\n");
  const {value:url} = await lines[Symbol.asyncIterator]().next();
  assert(url && url.startsWith(browser+"/s/"));
  const page = await open(t,"chromium","tester",await provider.recipient(id,"tester"));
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
    const command = "printf '<script>literal</script>'\n" + "echo test\n".repeat(20);
    form.description = "SECURITY WARNING: Check the command.\n\nDestination: demo@host:22\nCommand: " +
      command + "\nLine ending: LF\nSSH host key: SHA256:example\n\nClient description: <b>Client</b>\nCommand: fake";
    await page.setViewportSize({width:375,height:760});
    await visit("one");
    const help=page.getByRole("link",{name:"What is this?"});
    assert.equal(await help.getAttribute("href"),"https://jadaptive.com/secure-relay");
    assert.equal(await help.getAttribute("rel"),"noopener noreferrer");
    assert.equal(await help.getAttribute("referrerpolicy"),"no-referrer");
    assert.equal(await page.locator("#description .warning-alert strong").textContent(),"Security warning");
    assert.equal(await page.locator("#description .strong strong").textContent(),"demo@host:22");
    assert.equal(await page.locator("#description .fingerprint code").textContent(),"SHA256:example");
    assert.equal(await page.locator("#description pre code").textContent(),command);
    assert.equal(await page.locator("#description b,#description script").count(),0);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    const pre=page.locator("#description pre");
    assert(await pre.evaluate(p=>p.scrollHeight>p.clientHeight));
    await page.getByRole("button",{name:"Show full command"}).click();
    assert(await pre.evaluate(p=>p.scrollHeight<=p.clientHeight+1));
    await page.getByRole("button",{name:"Show less"}).click();
    assert.equal(await page.locator("#description .prompt-toggle").getAttribute("aria-expanded"),"false");
    assert.equal(await page.locator("#title b").count(),0);
    assert.equal(await page.locator("#response a").getAttribute("rel"),"noopener noreferrer");
    assert.equal(await page.getByLabel("Test field").getAttribute("type"),"password");
    await page.getByLabel("Test field").fill("trial");
    const first = await click("Submit",{answer:"trial"});
    keys = generate();
    form = {...form,title:"Retry",description:"Read carefully\nCheck failed\nCommand: true",
      display:[{type:"info-alert",text:"Read carefully"},{type:"error-alert",text:"Check failed"},
        {type:"command",label:"Command",text:"true"}],challenge:challenge(),publicKey:encode(keys.publicKey),
      fields:[],actions:[{id:"ok",label:"Approve"}]};
    client.send({...first,outcome:"retry",form});
    await page.locator("#description .info-alert").waitFor();
    assert.equal(await page.locator("#description .error-alert .prompt-value").textContent(),"Check failed");
    assert(await page.locator("#description .prompt-toggle").isHidden());
    const second = await click("Approve",{action:"ok"});
    client.send({...second,outcome:"complete"});
    await page.getByText(/Interaction complete/).waitFor();
    keys = generate();
    form = {...form,actions:[],challenge:challenge(),publicKey:encode(keys.publicKey)};
    const original = form;
    keys=generate();
    form={title:"Review one command",description:"Exact command: example",fields:[],
      wizard:{schema:"secure-relay/form/1",preset:"command-review"},
      challenge:challenge(),publicKey:encode(keys.publicKey)};
    await visit("review");
    await page.getByText("Permanent rule options").click();
    await page.getByRole("button",{name:"Always block"}).click();
    await page.getByLabel("This MCP Gateway",{exact:true}).check();
    await page.getByRole("button",{name:"Back"}).click();
    await page.getByText("Permanent rule options").click();
    await page.getByRole("button",{name:"Always block"}).click();
    assert.equal(await page.getByLabel("This MCP Gateway",{exact:true}).isChecked(),false);
    await page.getByLabel("This MCP Gateway",{exact:true}).check();
    const saved=await click("Confirm permanent block",{action:"block_node"});
    client.send({...saved,outcome:"complete"});
    await page.getByText(/Interaction complete/).waitFor();
    keys=generate();
    form={...original,challenge:challenge(),publicKey:encode(keys.publicKey)};
    const {wizardForm}=await import("../src/secureRelay/client.mjs");
    form={...form,...wizardForm(require("../examples/certificate.json"))};
    await visit("certificate");
    await page.getByLabel("Common name").fill("example.org");
    await page.getByLabel("Add an alternative name").check();
    await page.getByRole("button",{name:"Next"}).click();
    await page.getByLabel("Alternative name").fill("www.example.org");
    await page.getByRole("button",{name:"Next"}).click();
    const finish=await click("Finish",{action:"finish",values:{cn:"example.org",san:"www.example.org"}});
    client.send({...finish,outcome:"complete"});
    await page.getByText(/Interaction complete/).waitFor();
    keys=generate();
    form={...original,challenge:challenge(),publicKey:encode(keys.publicKey)};
    const generic="SECURITY WARNING: The command can read and disclose your input. Verify the destination and command before continuing. Client-supplied descriptions and links may be misleading.";
    const rows=[{type:"strong",label:"Request from",text:"Test client via Test node"},
      {type:"strong",label:"Destination",text:"test@host:22"},
      {type:"command",label:"Command",text:"example"},
      {type:"warning-alert",text:generic},{type:"warning-alert",text:"Specific warning"}];
    form={...form,display:rows,description:rows.map(r=>(r.label?r.label+": ":"")+r.text).join("\n")};
    await visit("two",300);
    await page.getByText(/Expires in (5m 0s|4m 5[0-9]s)/).waitFor();
    await page.getByRole("button",{name:"Don’t show this reminder again"}).click();
    assert(await page.getByText("Specific warning").isVisible());
    await page.reload();
    await page.getByRole("button",{name:"Show security reminder"}).waitFor();
    assert(await page.getByText("Specific warning").isVisible());
    assert(await page.getByText(/The command can read/).isHidden());
    await page.getByRole("button",{name:"Show security reminder"}).click();
    assert(await page.getByText(/The command can read/).isVisible());
    client.send({...await click("Cancel",{cancel:true}),outcome:"cancelled"});
    await page.getByText(/interaction was cancelled/).waitFor();
    keys = generate();
    form = {...form,challenge:challenge(),publicKey:encode(keys.publicKey)};
    await visit("three",5);
    await page.getByText(/link has expired/).waitFor();
    assert(await page.locator("#response").isHidden());
  });
}

// Only use disposable identities for link checks. No URL or QR values in diagnostics.
test("pairing page hides fragment, clears on claim and rejects expired offers", {timeout:45000},async t=>{
  const {control,provider}=await fixture(t,undefined,true);
  const {Endpoint,generateIdentity}=require("../src/v2/client");
  const {hash,nonce}=require("../src/v2/wire");
  const a=new Endpoint(control,"source",generateIdentity(),":memory:");
  const b=new Endpoint(control,"recipient",generateIdentity(),":memory:");
  t.after(()=>{a.close(); b.close()});
  provider.v2.configure("source","invitation");
  provider.v2.configure("recipient","pairing");
  await a.register(provider.v2.invite("source"));
  const browser=await playwright.chromium.launch({timeout:15000});
  t.after(()=>browser.close());
  const page=await browser.newPage({ignoreHTTPSErrors:true});
  page.setDefaultTimeout(6000);
  const ticket=nonce(),secret=nonce(),commit=hash(ticket);
  const raw=await a.sign("offer",{commit,grant:"both",browser:true});
  await a.send(raw);
  let leaked=false;
  page.on("request",r=>{
    const wire=r.url().split("#")[0]+(r.postData()||"")+JSON.stringify(r.headers());
    if(wire.includes(ticket)||wire.includes(secret)) leaked=true;
  });
  await page.goto(control+"/pair#"+ticket+"."+secret);
  await page.locator("canvas").waitFor({state:"visible"});
  assert.ok(page.url()===control+"/pair");
  assert.ok(!leaked);
  await b.claim(["sr2",raw,ticket,secret].join(":"),()=>true);
  await page.getByText("Confirm your phone",{exact:true}).waitFor();
  assert.equal(await page.locator("canvas").isVisible(),false);
  const lookup=(commit,origin=control)=>fetch(control+"/pair/offer",{
    method:"POST",headers:{origin,"content-type":"application/json"},body:JSON.stringify({commit})
  });
  assert.deepEqual(await (await lookup(commit)).json(),{claimed:true});
  assert.equal((await lookup(commit,"https://other.example")).status,403);
  const local=await a.offer("both");
  assert.equal((await lookup(hash(local.qr.split(":")[2]))).status,410);
  const short=hash(nonce());
  await a.send(await a.sign("offer",{commit:short,grant:"both",browser:true,exp:Date.now()+1200}));
  assert.equal((await lookup(short)).status,200);
  await new Promise(resolve=>setTimeout(resolve,1300));
  assert.equal((await lookup(short)).status,410);
});
