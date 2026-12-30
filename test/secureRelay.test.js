// SPDX-License-Identifier: GPL-3.0-only
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { createServer } = require("node:http");
const { generateKeyPairSync, sign, randomUUID, randomBytes } = require("node:crypto");
const { once } = require("node:events");
const { WebSocket } = require("ws");
const { createRelay, socketPath } = require("../src/services/secureRelay");

test("matches the first published X-Wing Appendix C vector", async () => {
  const { ml_kem768_x25519: xwing } = await import("@noble/post-quantum/hybrid.js");
  const seed = Buffer.from("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", "hex");
  const randomness = Buffer.from("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2", "hex");
  const pair = xwing.keygen(seed);
  const packet = xwing.encapsulate(pair.publicKey, randomness);
  const expected = "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384";
  assert.equal(Buffer.from(packet.sharedSecret).toString("hex"), expected);
  assert.equal(Buffer.from(xwing.decapsulate(packet.cipherText, pair.secretKey)).toString("hex"), expected);
  pair.secretKey.fill(0);
});

test("relay authenticates the registered instance and routes bounded single-use responses", { timeout: 10000 }, async (t) => {
  const { encrypt, decrypt, generate, encode, suite } = await import("../src/secureRelay/crypto.mjs");
  const instance = randomUUID(), other = randomUUID();
  const key = generateKeyPairSync("ed25519"), wrong = generateKeyPairSync("ed25519");
  let enabled = true;
  let clock = Date.now();
  const origin = "https://relay.example.test";
  const warnings = [];
  const relay = createRelay({ origin, clock: () => clock,
    logger:{warn:event=>warnings.push(event)},
    mobile:{recipient:async()=>null},
    authenticate: async (id) => id === instance ? key.publicKey : id === other ? wrong.publicKey : null,
    permits: async (id) => id === other || id === instance && enabled });
  const http = createServer();
  http.on("upgrade", (req, socket, head) => relay.upgrade(req, socket, head).catch(() => socket.destroy()));
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  t.after(() => { relay.close(); http.close(); });
  const wsUrl = "ws://127.0.0.1:" + http.address().port + socketPath;
  const proof = (person, challenge, privateKey) => sign(null,
    Buffer.from("jadaptive.secure-relay.proof.v1\n" + person + "\n" + challenge), privateKey).toString("base64url");
  const ticket = async (id, credentials) => {
    const challenge = await relay.challenge(id);
    return relay.issue(id, challenge, proof(id, challenge, credentials.privateKey));
  };
  async function connection(authorization) {
    const socket = new WebSocket(wsUrl, { headers: authorization ? { Authorization: authorization } : {} });
    const messages = [];
    let waiting;
    socket.on("message", (message) => {
      const parsed = JSON.parse(message.toString());
      if (waiting) { waiting(parsed); waiting = null; }
      else messages.push(parsed);
    });
    await once(socket, "open");
    return { socket, read: () => messages.length ? Promise.resolve(messages.shift()) : new Promise((resolve) => { waiting = resolve; }),
      send: (message) => socket.send(JSON.stringify(message)) };
  }
  assert.equal(await relay.challenge("malformed"), null);
  assert.equal(await relay.challenge(randomUUID()), null);
  await assert.rejects(connection(), /401/);
  const oneUse = await relay.challenge(instance);
  assert.equal(await relay.issue(other, oneUse, proof(other, oneUse, wrong.privateKey)), null);
  assert.equal(await relay.issue(instance, oneUse, proof(instance, oneUse, wrong.privateKey)), null);
  assert.equal(await relay.issue(instance, oneUse, proof(instance, oneUse, key.privateKey)), null);
  const firstTicket = await ticket(instance, key);
  const node = await connection("Relay " + firstTicket);
  assert.deepEqual(await node.read(), {type:"connected",instanceId:instance});
  await assert.rejects(connection("Relay " + firstTicket), /401/);
  const another = await connection("Relay " + await ticket(other, wrong));
  await another.read();

  const recipient = generate();
  const form = { title: "<script>untrusted</script>", description: "Synthetic fixture",
    publicKey: encode(recipient.publicKey), challenge: encode(randomBytes(32)), version: 1, suite,
    fields: [{ id:"secret", type:"secret", label:"Password" }] };
  const buttons = { type: "share", id: "confirmation", ttl: 10, form: {
    ...form, fields: [], actions: [{ id: "accept", label: "Accept", type: "primary" }, { id: "reject", label: "Reject", type: "danger" }]
  } };
  buttons.form.links = [{ label: "Sign in", url: "https://accounts.google.com/o/oauth2/auth?state=abc" }];
  for (const item of [{type:"html",text:"Synthetic fixture"},{type:"strong",text:"Different"}]) {
    node.send({...buttons,id:"bad-display",form:{...buttons.form,display:[item]}});
    assert.equal((await node.read()).type,"rejected");
  }
  buttons.form.display=[{type:"info-alert",text:"Synthetic fixture"}];
  buttons.ttl=300;
  buttons.deadline=clock+287000;
  node.send(buttons);
  const confirmation = (await node.read()).url.split("/").pop();
  assert.equal((await relay.view(confirmation)).expires,buttons.deadline);
  assert.deepEqual((await relay.view(confirmation)).form.display,buttons.form.display);
  assert.deepEqual((await relay.view(confirmation)).form.actions, buttons.form.actions);
  assert.deepEqual((await relay.view(confirmation)).form.links, buttons.form.links);
  for (const url of ["javascript:alert(1)", "https://user@example.org/", "http://example.org/"]) {
    node.send({ ...buttons, id: "bad-link", form: { ...buttons.form, links: [{ label: "Test", url }] } });
    assert.equal((await node.read()).type, "rejected");
  }
  node.send({ ...buttons, id: "invalid-actions", form: { ...buttons.form, actions: [
    { id: "reject", label: "Reject" }, { id: "reject", label: "Duplicate" }
  ] } });
  assert.equal((await node.read()).type, "rejected");

  const good = { type:"share", id:"demo", ttl: 10, form };
  node.send({ ...good, form: { ...form, fields: [{ type:"url", id:"target", label:"Other host" }] } });
  assert.equal((await node.read()).type, "rejected");
  for (const [extra,reason] of [
    [{ttl:1},"invalid_ttl"],
    [{ttl:301},"invalid_ttl"],
    [{deadline:clock},"invalid_ttl"],
    [{deadline:"300"},"invalid_ttl"],
    [{profile:"private"},"invalid_routing"],
    [{profile:"prf_"+"a".repeat(64),serviceId:randomUUID()},"recipient_unavailable"]
  ]) {
    node.send({...good,...extra});
    assert.deepEqual(await node.read(),{type:"rejected",id:"demo",reason});
    const warning = warnings.at(-1);
    assert.deepEqual(warning,{event:"secure_relay_rejected",trace:"2a97516c354b6884",
      reason,detail:reason==="recipient_unavailable"?"profile_mismatch":reason==="invalid_routing"?"invalid_profile":reason});
  }
  node.send(good);
  const link = await node.read();
  const token = link.url.split("/").pop();
  another.send({ type:"withdraw", id:"demo" });
  another.send({ ...good, id:"other" });
  const second = (await another.read()).url.split("/").pop();
  assert.equal((await relay.view(token)).status, "open");
  assert.equal((await relay.view(token)).status, "open");
  assert.equal((await relay.view(token)).form.title, form.title);

  const envelope = await encrypt("demo", form, { secret:"synthetic-wire-test" });
  assert.equal(await relay.submit(token, { ...envelope, challenge: randomBytes(32).toString("base64url") }), "bad");
  assert.equal(await relay.submit(token, { ...envelope, suite:"classical" }), "bad");
  assert(!JSON.stringify(envelope).includes("synthetic-wire-test"));
  node.send({...good,id:"paired"});
  const paired=(await node.read()).url.split("/").pop();
  node.send({type:"claimed",id:"paired",challenge:form.challenge});
  node.send({...good,id:"barrier"});
  await node.read();
  assert.equal((await relay.view(paired)).status,"pending");
  assert.equal(await relay.submit(paired,envelope),"duplicate");
  node.send({type:"outcome",id:"paired",challenge:form.challenge,outcome:"complete"});
  node.send({...good,id:"barrier2"});
  await node.read();
  assert.equal((await relay.view(paired)).status,"complete");
  const results = await Promise.all([relay.submit(token, envelope), relay.submit(token, envelope)]);
  assert.deepEqual(results.sort(), ["duplicate", "pending"]);
  const submission = await node.read();
  assert.equal(submission.type, "submission");
  assert.deepEqual(await decrypt("demo", form, submission, recipient.secretKey), {secret:"synthetic-wire-test"});
  await assert.rejects(decrypt("other", form, submission, recipient.secretKey));
  const modified = Buffer.from(submission.ciphertext, "base64url");
  modified[0] ^= 1;
  await assert.rejects(decrypt("demo", form, {...submission,ciphertext:modified.toString("base64url")}, recipient.secretKey));
  const replacement = generate();
  const next = { ...form, challenge: encode(randomBytes(32)), publicKey: encode(replacement.publicKey) };
  node.send({ type:"outcome", id:"demo", challenge:form.challenge, outcome:"retry", form:next });
  while ((await relay.view(token)).status !== "open") await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(await relay.submit(token, envelope), "bad");
  assert.notEqual((await encrypt("demo", next, {})).nonce, (await encrypt("demo", next, {})).nonce);

  enabled = false;
  assert.equal(await relay.challenge(instance), null);
  assert.equal(await relay.submit(token, await encrypt("demo", next, {})), "unavailable");
  clock += 11000;
  assert.equal((await relay.view(second)).status, "expired");
  assert.equal((await relay.view("not-a-share")).status, "invalid");
  recipient.secretKey.fill(0);
  replacement.secretKey.fill(0);
});

test("ambiguous legacy command boundaries retain the complete description", async () => {
  const {legacy} = await import("../src/secureRelay/present.mjs");
  const description = "SECURITY WARNING: Check.\n\nDestination: me@host\nCommand: echo first"+
    "\nLine ending: LF\nSSH host key: fake\n\nClient description: echo second"+
    "\nLine ending: LF\nSSH host key: real";
  assert.deepEqual(legacy(description),[{type:"text",text:description}]);
});
