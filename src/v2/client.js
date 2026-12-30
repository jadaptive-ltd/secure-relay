// SPDX-License-Identifier: Apache-2.0
const {generateKeyPairSync,createHmac,createPrivateKey,createPublicKey,timingSafeEqual} = require("node:crypto");
const {CompactEncrypt,compactDecrypt} = require("jose");
const {DatabaseSync} = require("node:sqlite");
const {endpoint,roles,grants,nonce,hash,validId,check,key,encode,verify,same} = require("./wire");

const publicPart = priv => createPublicKey(priv).export({format:"der",type:"spki"}).toString("base64url");
const pin = ({role,sign,box}) => ({role,sign,box});
const proof = (secret,offerHash,p) => createHmac("sha256",Buffer.from(secret,"base64url"))
  .update(["sr2",offerHash,p.role,p.sign,p.box,p.id].join("\n")).digest("base64url");

const Forms = require("../forms/engine.cjs");
function profile(kind,wizard) {
  if (wizard===undefined) return kind;
  Forms.compile(wizard);
  check(kind === (wizard.preset ? "approval" : "input"));
  return wizard.preset ? "command" : "form";
}
function validAnswer(kind,value) {
  if(value===null) return true;
  if(kind==="command") return typeof value==="string" && /^(allow|block)(_(ssh_account|global|node))?$/.test(value);
  if(kind==="form") {
    const id=/^[a-z][a-z0-9_-]{0,31}$/;
    const fields=value?.values;
    return typeof value?.action==="string" && id.test(value.action) && Object.keys(value).length===2 &&
      fields && typeof fields==="object" && !Array.isArray(fields) && Object.keys(fields).length<=48 &&
      Object.entries(fields).every(([k,v])=>id.test(k)&&typeof v==="string"&&v.length<=512) &&
      Buffer.byteLength(JSON.stringify(value))<=6000;
  }
  return typeof value===(kind==="approval" ? "boolean":"string");
}

function generateIdentity() {
  const make = () => generateKeyPairSync("ec",{namedCurve:"prime256v1"}).privateKey
    .export({format:"pem",type:"pkcs8"});
  return {signing:make(),encryption:make()};
}

class Endpoint {
  constructor(origin,role,identity,path) {
    check(new URL(origin).origin === origin && origin.startsWith("https://") && roles.includes(role));
    this.origin = origin;
    this.signing = createPrivateKey(identity.signing);
    this.encryption = createPrivateKey(identity.encryption);
    this.me = {role,sign:publicPart(this.signing),box:publicPart(this.encryption)};
    this.db = new DatabaseSync(path);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS pins(id TEXT PRIMARY KEY,peer TEXT,grantName TEXT,revoked INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,channel TEXT,expires INTEGER,kind TEXT,done INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY,binding TEXT);
    `);
    const binding = JSON.stringify([origin,this.me]);
    this.db.prepare("INSERT OR IGNORE INTO owner VALUES(1,?)").run(binding);
    check(this.db.prepare("SELECT binding FROM owner").get().binding === binding);
    this.pending = new Map();
    this.cleanup = setInterval(()=>{
      for (const [id,pair] of this.pending) if (pair.exp <= Date.now()) this.pending.delete(id);
    },30000);
    this.cleanup.unref();
  }
  close() { clearInterval(this.cleanup); this.pending.clear(); this.db.close(); }
  async sign(op,fields={}) {
    return encode({v:2,origin:this.origin,...this.me,id:nonce(),exp:Date.now()+60000,op,...fields},this.signing);
  }
  async send(packet) {
    const result = await fetch(this.origin+endpoint,{method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({packet}),redirect:"error",signal:AbortSignal.timeout(10000)});
    if (!result.ok) throw Error("Relay denied request: "+result.status);
    return result.json();
  }
  async call(op,fields) { return this.send(await this.sign(op,fields)); }
  register(token) { return this.call("register",{token}); }
  async offer(grant) {
    check(grants.includes(grant));
    const id = nonce(), ticket = nonce(), secret = nonce(), exp = Date.now()+120000;
    const raw = await this.sign("offer",{id,grant,exp,commit:hash(ticket)});
    await this.send(raw);
    this.pending.set(id,{raw,secret,grant,exp,commit:hash(ticket)});
    return {channel:id,qr:["sr2",raw,ticket,secret].join(":")};
  }
  async offerImage(grant) {
    const {channel,qr} = await this.offer(grant);
    return {channel,png:await require("qrcode").toBuffer(qr,{width:768,margin:4})};
  }
  async claim(qr,consent) {
    const [prefix,raw,ticket,secret,...extra] = qr.split(":");
    check(prefix === "sr2" && !extra.length && validId(ticket) && validId(secret));
    const offer = await verify(raw,this.origin);
    check(offer.op === "offer" && offer.role !== this.me.role && offer.commit === hash(ticket) &&
      grants.includes(offer.grant) && await consent(pin(offer),offer.grant) === true);
    const id = nonce(), channel = offer.id, offerHash = hash(raw);
    const signed = await this.sign("claim",{id,channel,offerHash,ticket,exp:offer.exp,
      proof:proof(secret,offerHash,{...this.me,id})});
    await this.send(signed);
    this.pending.set(channel,{claimHash:hash(signed),peer:pin(offer),grant:offer.grant,exp:offer.exp});
    return channel;
  }
  // Entries must come directly from the authenticated identity authority.
  // Never import a directory entry received from the relay or a QR link.
  async bind({origin,channel,peer}) {
    check(origin===this.origin && validId(channel) && roles.includes(peer.role) &&
      peer.role!==this.me.role && peer.sign!==this.me.sign && peer.sign!==peer.box);
    key(peer.sign);
    key(peer.box);
    const row = this.db.prepare("SELECT * FROM pins WHERE id=?").get(channel);
    if (row) check(!row.revoked && row.grantName==="both" && same(JSON.parse(row.peer),peer));
    await this.call("bind",{channel,peer:peer.sign});
    if (!row) this.save(channel,pin(peer),"both");
    return channel;
  }
  save(channel,peer,grant) {
    this.db.prepare("INSERT INTO pins(id,peer,grantName) VALUES(?,?,?)").run(channel,JSON.stringify(peer),grant);
    this.pending.delete(channel);
  }
  async confirm(channel,consent) {
    const state = this.pending.get(channel);
    check(state?.raw && state.exp>Date.now());
    const {packet} = await this.call("inspect",{channel});
    const p = await verify(packet,this.origin);
    check(hash(p.ticket) === state.commit && p.op === "claim" && p.channel === channel && p.role !== this.me.role && p.exp === state.exp &&
      p.offerHash === hash(state.raw) && validId(p.proof) &&
      timingSafeEqual(Buffer.from(p.proof),Buffer.from(proof(state.secret,p.offerHash,p))));
    check(await consent(pin(p),state.grant) === true);
    await this.call("confirm",{channel,claimHash:hash(packet),exp:p.exp});
    this.save(channel,pin(p),state.grant);
  }
  async accept(channel) {
    const state = this.pending.get(channel);
    check(state?.claimHash && state.exp>Date.now());
    const {packet} = await this.call("accepted",{channel});
    const p = await verify(packet,this.origin);
    check(same(p,state.peer) && p.op === "confirm" && p.channel === channel &&
      p.claimHash === state.claimHash && p.exp === state.exp);
    this.save(channel,state.peer,state.grant);
  }
  trust(channel,kind) {
    const row = this.db.prepare("SELECT * FROM pins WHERE id=? AND revoked=0").get(channel);
    check(row && (!kind || (["approval","input"].includes(kind) &&
      (row.grantName === "both" || row.grantName === kind))));
    return JSON.parse(row.peer);
  }
  async seal(channel,body) {
    const peer = this.trust(channel);
    return new CompactEncrypt(Buffer.from(JSON.stringify(body)))
      .setProtectedHeader({alg:"ECDH-ES",enc:"A256GCM"}).encrypt(key(peer.box));
  }
  async open(packet,op,channel) {
    const p = await verify(packet,this.origin);
    check(p.op === op && p.channel === channel && same(p,this.trust(channel,p.kind)));
    const {plaintext} = await compactDecrypt(p.data,this.encryption,{
      keyManagementAlgorithms:["ECDH-ES"],contentEncryptionAlgorithms:["A256GCM"]});
    try { return [p,JSON.parse(new TextDecoder().decode(plaintext))]; } finally { plaintext.fill(0); }
  }
  remember(id,channel,exp,kind,wizard) {
    check(["input","approval"].includes(kind));
    this.trust(channel,kind);
    check(exp>Date.now());
    this.db.prepare("DELETE FROM messages WHERE expires<=?").run(Date.now());
    this.db.prepare("INSERT INTO messages(id,channel,expires,kind) VALUES(?,?,?,?)").run(id,channel,exp,profile(kind,wizard));
  }
  pendingRequest(channel,id) {
    const row = this.db.prepare("SELECT * FROM messages WHERE id=? AND channel=? AND done=0").get(id,channel);
    check(row && row.expires>Date.now());
    this.trust(channel,row.kind==="command" ? "approval":row.kind==="form" ? "input":row.kind);
    return row;
  }
  finish(channel,id) {
    this.pendingRequest(channel,id);
    check(this.db.prepare("UPDATE messages SET done=1 WHERE id=? AND done=0").run(id).changes === 1);
  }
  form(channel,prompt,wizard,ttl=300,display) {
    Forms.compile(wizard);
    return this.request(channel,wizard.preset?"approval":"input",prompt,ttl,display,wizard);
  }
  async request(channel,kind,prompt,ttl=300,display,wizard) {
    check(this.me.role === "source" && Number.isInteger(ttl) && ttl>=1 && ttl<=300 && typeof prompt === "string");
    const id = nonce(), exp = Date.now()+ttl*1000;
    this.remember(id,channel,exp,kind,wizard);
    const rows = require("../secureRelay/display.cjs").checkedDisplay(display,prompt);
    check(display === undefined || rows);
    const data = await this.seal(channel,{prompt,wizard,display:rows||undefined});
    await this.call("request",{channel,id,kind,exp,data});
    return id;
  }
  async poll(channel) {
    check(this.me.role === "recipient");
    this.trust(channel);
    const {packet} = await this.call("poll",{channel});
    if (!packet) return null;
    const [p,body] = await this.open(packet,"request",channel);
    check(["input","approval"].includes(p.kind) && typeof body.prompt === "string");
    this.remember(p.id,channel,p.exp,p.kind,body.wizard);
    const display = require("../secureRelay/display.cjs").checkedDisplay(body.display,body.prompt);
    return {id:p.id,kind:p.kind,prompt:body.prompt,...(body.wizard ? {wizard:body.wizard}:{}),...(display ? {display} : {})};
  }
  async respond(channel,request,value) {
    check(this.me.role === "recipient");
    const row = this.pendingRequest(channel,request);
    check(validAnswer(row.kind,value));
    const data = await this.seal(channel,{value});
    this.finish(channel,request);
    await this.call("respond",{channel,request,exp:row.expires,data});
  }
  async result(channel,request) {
    check(this.me.role === "source");
    const row = this.pendingRequest(channel,request);
    const {packet} = await this.call("result",{channel,request});
    if (!packet) return null;
    const [p,body] = await this.open(packet,"respond",channel);
    check(p.request === request && p.exp === row.expires &&
      validAnswer(row.kind,body.value));
    this.finish(channel,request);
    return {value:body.value};
  }
  async cancel(channel,request) {
    check(this.me.role === "source");
    this.finish(channel,request);
    await this.call("cancel",{channel,request});
  }
  async revoke(channel) {
    check(this.db.prepare("UPDATE pins SET revoked=1 WHERE id=?").run(channel).changes);
    await this.call("revoke",{channel});
  }
}

module.exports = {Endpoint,generateIdentity};
