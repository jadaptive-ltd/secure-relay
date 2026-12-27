// SPDX-License-Identifier: GPL-3.0-only
const {execFileSync} = require("node:child_process");
const {mkdtempSync,readFileSync,rmSync} = require("node:fs");
const {tmpdir} = require("node:os");
const {once} = require("node:events");
const {local} = require("../src/local");
const {server} = require("../src/server");

module.exports = async function fixture(t,external,sharedHost=false,cluster=false,pollOnly=false,identity) {
  const dir = mkdtempSync(tmpdir()+"/relay-");
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1",
    "-keyout","key","-out","cert","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1"],
    {cwd:dir,stdio:"ignore"});
  const https = {key:readFileSync(dir+"/key"),cert:readFileSync(dir+"/cert")};
  require("node:tls").setDefaultCACertificates([https.cert.toString()]);
  const probe = require("node:net").createServer().listen(0,"127.0.0.1");
  await once(probe,"listening");
  const port = probe.address().port;
  let uiPort = port;
  if (cluster) {
    const ui = require("node:net").createServer().listen(0,"127.0.0.1");
    await once(ui,"listening");
    uiPort = ui.address().port;
    ui.close();
    await once(ui,"close");
  }
  probe.close();
  await once(probe,"close");
  const control = "https://127.0.0.1:"+port, browser = sharedHost ? control : "https://localhost:"+uiPort;
  if (cluster) {
    const name = "browser_test_"+require("node:crypto").randomUUID().replaceAll("-","");
    const start = async port=>{
      const client = await new (require("mongodb").MongoClient)(process.env.RELAY_TEST_MONGO).connect();
      const db = client.db(name);
      const provider = await require("../src/storage").shared(db,control);
      if (pollOnly) provider.broker.watch = ()=>()=>{};
      const app = server({control,browser,provider,https,identity});
      await app.listen({host:"127.0.0.1",port});
      return {app,provider,db,client};
    };
    const a = await start(port), b = await start(uiPort);
    t.after(async ()=>{
      await Promise.all([a.app.close(),b.app.close()]);
      await a.db.dropDatabase();
      await Promise.all([a.client.close(),b.client.close()]);
    });
    await a.provider.registration(true);
    return {dir,control,browser,provider:a.provider,a,b};
  }
  const provider = local(":memory:");
  const app = server({control,browser,provider,https,external,sharedHost});
  await app.listen({host:"127.0.0.1",port});
  t.after(async () => { await app.close(); provider.close(); });
  provider.registration(true);
  return {dir,control,browser,provider};
};
