// SPDX-License-Identifier: GPL-3.0-only
// Run inside the disposable container only. The fixture key dies with its volume.
import { generateKeyPairSync,createPrivateKey,createPublicKey } from "node:crypto";
import { readFileSync,writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { RelayClient } from "file:///app/src/secureRelay/client.mjs";
import assert from "node:assert/strict";
const id = "00000000-aaaa-bbbb-cccc-000000000000";
const admin = (...args) => execFileSync("node",["src/admin.js",...args],{encoding:"utf8",stdio:["ignore","pipe","pipe"]}).trim();
assert.notEqual(process.getuid(),0);
if (process.argv[2] === "bootstrap") {
  assert.throws(()=>admin("invite",id));
  admin("registration","open");
  const keys = generateKeyPairSync("ed25519");
  const source = new RelayClient(process.env.CONTROL_ORIGIN,id,keys);
  await source.enrol(admin("invite",id));
  writeFileSync("/data/test-key",keys.privateKey.export({format:"pem",type:"pkcs8"}),{mode:0o600});
  admin("registration","close");
}
assert.throws(()=>admin("invite","00000000-aaaa-bbbb-cccc-000000000001"));
const privateKey = createPrivateKey(readFileSync("/data/test-key"));
const source = new RelayClient(process.env.CONTROL_ORIGIN,id,{privateKey,publicKey:createPublicKey(privateKey)});
await source.connect(()=>{});
assert(source.connected);
source.close();
