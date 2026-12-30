// SPDX-License-Identifier: GPL-3.0-only
const {endpoint,grants,check,validId,hash,verify,same} = require("./wire");

function install(app,origin,storage,identity,sharedHost=false,
    send=identity.workspace && process.env.RELAY_FCM_PROJECT
      ? require("./fcm").sender(process.env.RELAY_FCM_PROJECT) : null) {
  // Only signed, deliberately browser-enabled offers can be displayed.
  // Lookup uses the existing ticket commitment. Both QR secrets stay in the fragment.
  if (sharedHost) app.post("/pair/offer",{bodyLimit:128},async (req,reply)=>{
    const commit=req.body?.commit;
    if (!storage || req.headers.origin!==origin || !validId(commit)) return reply.code(403).send();
    try {
      return await storage.run(async registry=>{
        const pair = await registry.browser(commit);
        const p = pair?.offer;
        check(p?.browser===true && p.role==="source" && pair.exp>Date.now() && await registry.active(p));
        check(await identity.authorize(Object.freeze(p),"browser")===true);
        return pair.claim ? {claimed:true} : {packet:pair.raw,exp:pair.exp};
      });
    } catch { return reply.code(410).send(); }
  });
  async function dispatch(raw) {
    const p = Object.freeze(await verify(raw,origin));
    check(await identity.authorize(p,p.op)===true);
    let epoch;
    if (p.op==="register") {
      const policy = await storage.policy(p.role);
      if (identity.workspace) check(policy.mode==="external");
      if (policy.mode==="external") {
        check(await identity.register(p)===true);
        epoch = policy.epoch;
      }
    }
    const result = await storage.run(registry=>execute(registry,p,raw,epoch));
    // Transaction callbacks can be retried. Only notify after the commit.
    if (identity.workspace && send && p.op==="request")
      require("./fcm").notify(storage,send,p).catch(()=>console.warn("Relay push unavailable"));
    return result;
  }
  async function execute(registry,p,raw,epoch) {
    const now = Date.now();
    const {op,id,exp} = p;
    check(exp>now);
    if (op === "register") {
      if (!identity.workspace || !await registry.active(p)) await registry.enrol(p,epoch);
      return {};
    }
    // Managed channels are authorised by an independent directory. Never
    // let a normal invitation or QR offer bypass its workspace checks.
    if (identity.workspace) check(["bind","request","respond","poll","push","result","cancel","revoke"].includes(op));
    if (op!=="offer") check(validId(p.channel));
    if (op === "claim") {
      const pair = await registry.pair(p.channel);
      check(pair && !pair.claim && pair.offer.role !== p.role && pair.offer.sign !== p.sign &&
        validId(p.ticket) && hash(p.ticket) === pair.offer.commit && validId(p.proof) &&
        p.offerHash === hash(pair.raw) && exp === pair.exp && await registry.active(pair.offer));
      const policy = await registry.policy(p.role);
      check(await registry.active(p) || policy.mode === "pairing");
      await registry.claim(p.channel,{claim:p,signedClaim:raw,epoch:policy.epoch});
      return {};
    }
    check(await registry.active(p));
    await registry.consume(p);
    if (op==="push") {
      check(identity.workspace && p.role==="recipient" && typeof p.fcm==="string");
      if (!p.fcm) await registry.dropPush(p.sign);
      else {
        check(send && /^[A-Za-z0-9_:-]{32,1024}$/.test(p.fcm));
        await registry.savePush(p.sign,p.fcm);
      }
      return {};
    }
    if (op==="bind") {
      check(identity.workspace && typeof p.peer==="string" && p.peer.length===122);
      const source = p.role==="source" ? p.sign : p.peer;
      const recipient = p.role==="recipient" ? p.sign : p.peer;
      check(await identity.workspace(source,recipient,p.channel)===true);
      await registry.bind(p.channel,source,recipient);
      return {};
    }
    if (op === "offer") {
      if (p.browser!==undefined) check(sharedHost && p.browser===true && p.role==="source" && exp<=now+120000);
      check(grants.includes(p.grant) && validId(p.commit));
      await registry.offer(id,{offer:p,raw,exp});
      return {};
    }
    if (op === "inspect" || op === "confirm" || op === "accepted") {
      const pair = await registry.pair(p.channel);
      check(pair && pair.claim && await registry.active(pair.offer));
      if (op === "accepted") {
        check(same(p,pair.claim) && pair.confirmation);
        await registry.channel(p);
        return {packet:pair.confirmation};
      }
      check(same(p,pair.offer) && !pair.confirmation);
      if (op === "inspect") return {packet:pair.signedClaim};
      check(p.claimHash === hash(pair.signedClaim) && p.exp === pair.exp);
      await registry.confirm(p.channel,raw);
      return {};
    }

    const channel = await registry.channel(p);
    if (identity.workspace) check(await identity.workspace(channel.issuer,channel.guest,p.channel)===true);
    else check(!channel.managed);
    if (op === "revoke") {
      await registry.disconnect(p.channel);
      return {};
    }
    if (op === "poll") {
      check(p.role === "recipient");
      // A notification can refer to a request other than the queue head.
      if (p.request !== undefined) {
        check(validId(p.request));
        const row = await registry.get(p.request);
        return row && row.channel === p.channel && !row.response ? {packet:row.request} : {};
      }
      const r = await registry.poll(p.channel);
      return r ? {packet:r.request} : {};
    }
    const encrypted = () => typeof p.data === "string" &&
      /^[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+$/.test(p.data);
    if (op === "request") {
      check(p.role === "source" && encrypted());
      check(["approval","input"].includes(p.kind) &&
        (channel.grantName === "both" || channel.grantName === p.kind));
      await registry.request(id,{request:raw,channel:p.channel,exp});
      return {};
    }
    check(validId(p.request));
    const r = await registry.get(p.request);
    check(r && r.channel === p.channel);
    if (op === "respond") {
      check(p.role === "recipient" && !r.response && encrypted() && exp === r.exp);
      await registry.finish(p.request,raw);
      return {};
    }
    check(p.role === "source");
    if (op === "result") return r.response ? {packet:r.response} : {};
    check(op === "cancel" && !r.response);
    await registry.finish(p.request);
    return {};
  }

  app.post(endpoint,async (req,reply)=>{
    if (req.headers.origin || !storage) return reply.code(403).send();
    try {
      return await dispatch(req.body?.packet);
    } catch {
      return reply.code(403).send({error:"denied"});
    }
  });
}
module.exports = {install};
