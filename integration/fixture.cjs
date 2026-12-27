// SPDX-License-Identifier: GPL-3.0-only
const {execFileSync} = require("node:child_process");
const {mkdtempSync,readFileSync,rmSync} = require("node:fs");
const {tmpdir} = require("node:os");
const {once} = require("node:events");
const {local} = require("../src/local");
const {server} = require("../src/server");

module.exports = async function fixture(t,external,sharedHost=false) {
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
  probe.close();
  await once(probe,"close");
  const control = "https://127.0.0.1:"+port, browser = sharedHost ? control : "https://localhost:"+port;
  const provider = local(":memory:");
  const app = server({control,browser,provider,https,external,sharedHost});
  await app.listen({host:"127.0.0.1",port});
  t.after(async () => { await app.close(); provider.close(); });
  provider.registration(true);
  return {dir,control,browser,provider};
};
