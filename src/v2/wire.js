// SPDX-License-Identifier: Apache-2.0
const {createHash,createPublicKey,randomBytes} = require("node:crypto");
const {compactVerify,CompactSign,decodeProtectedHeader} = require("jose");

const endpoint = "/api/v2/secure-relay";
const roles = ["source","recipient"];
const grants = ["approval","input","both"];
const nonce = () => randomBytes(32).toString("base64url");
const hash = data => createHash("sha256").update(data).digest("base64url");
const validId = id => typeof id === "string" && /^[\w-]{43}$/.test(id);
const header = {alg:"ES256",typ:"sr2+jws"};

function check(ok) {
  if (!ok) throw Error("Invalid relay operation");
}

function key(value) {
  check(typeof value === "string" && value.length === 122);
  const result = createPublicKey({key:Buffer.from(value,"base64url"),format:"der",type:"spki"});
  check(result.asymmetricKeyDetails?.namedCurve === "prime256v1" &&
    result.export({format:"der",type:"spki"}).toString("base64url") === value);
  return result;
}

function encode(packet, privateKey) {
  return new CompactSign(Buffer.from(JSON.stringify(packet))).setProtectedHeader(header).sign(privateKey);
}

// Only the self-authenticated registration and pairing messages may introduce keys.
// Callers must compare the verified keys to a registry or an out-of-band pin.
async function verify(raw,origin,now=Date.now()) {
  check(typeof raw === "string" && raw.length <= 15000 && /^[\w-]+\.[\w-]+\.[\w-]+$/.test(raw));
  const h = decodeProtectedHeader(raw);
  check(h.alg === header.alg && h.typ === header.typ && Object.keys(h).length === 2);
  const p = JSON.parse(Buffer.from(raw.split(".")[1],"base64url"));
  check(typeof p?.op === "string" && p.v === 2 && p.origin === origin && roles.includes(p.role) && validId(p.id) &&
    Number.isSafeInteger(p.exp) && p.exp > now && p.exp <= now+300000 && p.box !== p.sign);
  key(p.box);
  await compactVerify(raw,key(p.sign),{algorithms:["ES256"]});
  return p;
}

function same(a,b) {
  return a.sign === b.sign && a.box === b.box && a.role === b.role;
}

module.exports = {endpoint,roles,grants,nonce,hash,validId,check,key,encode,verify,same};
