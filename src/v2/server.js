// SPDX-License-Identifier: GPL-3.0-only
const {endpoint,grants,check,validId,hash,verify,same} = require("./wire");

function install(app,origin,registry,external,sharedHost=false) {
  const pairs = new Map(), requests = new Map();
  function prune(map,now) {
    for (const [id,r] of map) if (r.exp <= now) map.delete(id);
  }
  const cleanup = setInterval(()=>{
    prune(pairs,Date.now());
    prune(requests,Date.now());
  },15000);
  cleanup.unref();
  app.addHook("onClose",async ()=>clearInterval(cleanup));
  // Only signed, deliberately browser-enabled offers can be displayed.
  // Lookup uses the existing ticket commitment. Both QR secrets stay in the fragment.
  if (sharedHost) app.post("/pair/offer",{bodyLimit:128},async (req,reply)=>{
    const commit=req.body?.commit;
    if (!registry || req.headers.origin!==origin || !validId(commit)) return reply.code(403).send();
    for (const pair of pairs.values()) {
      const p=pair.offer;
      if (p.commit!==commit || p.browser!==true || p.role!=="source" || pair.exp<=Date.now()
          || !registry.active(p)) continue;
      if (pair.claim) return {claimed:true};
      return {packet:pair.raw,exp:pair.exp};
    }
    return reply.code(410).send();
  });
  async function dispatch(raw) {
    const p = await verify(raw,origin);
    const now = Date.now();
    prune(pairs,now);
    prune(requests,now);
    const {op,id,exp} = p;
    check(exp>now);
    if (op === "register") {
      const policy = registry.policy(p.role);
      let epoch;
      if (policy.mode === "external") {
        check(typeof external === "function" && await external(Object.freeze(p)) === true);
        epoch = policy.epoch;
      }
      registry.enrol(p,epoch);
      return {};
    }
    if (op === "claim") {
      const pair = pairs.get(p.channel);
      check(pair && !pair.claim && pair.offer.role !== p.role && pair.offer.sign !== p.sign &&
        validId(p.ticket) && hash(p.ticket) === pair.offer.commit && validId(p.proof) &&
        p.offerHash === hash(pair.raw) && exp === pair.exp && registry.active(pair.offer));
      const policy = registry.policy(p.role);
      check(registry.active(p) || policy.mode === "pairing");
      Object.assign(pair,{claim:p,signedClaim:raw,epoch:policy.epoch});
      return {};
    }
    check(registry.active(p));
    registry.consume(p);
    if (op === "offer") {
      if (p.browser!==undefined) check(sharedHost && p.browser===true && p.role==="source" && exp<=now+120000);
      check(grants.includes(p.grant) && validId(p.commit) && pairs.size<1024 && !pairs.has(id));
      pairs.set(id,{offer:p,raw,exp});
      return {};
    }
    if (op === "inspect" || op === "confirm" || op === "accepted") {
      const pair = pairs.get(p.channel);
      check(pair && pair.claim && registry.active(pair.offer));
      if (op === "accepted") {
        check(same(p,pair.claim) && pair.confirmation);
        registry.channel(p);
        return {packet:pair.confirmation};
      }
      check(same(p,pair.offer) && !pair.confirmation);
      if (op === "inspect") return {packet:pair.signedClaim};
      check(p.claimHash === hash(pair.signedClaim) && p.exp === pair.exp);
      registry.admit(pair.offer,pair.claim,pair.epoch);
      pair.confirmation = raw;
      return {};
    }

    const channel = registry.channel(p);
    if (op === "revoke") {
      registry.revoke(p.channel);
      for (const [k,r] of requests) if (r.channel === p.channel) requests.delete(k);
      return {};
    }
    if (op === "poll") {
      check(p.role === "recipient");
      for (const r of requests.values()) {
        if (r.channel === p.channel && !r.response) return {packet:r.request};
      }
      return {};
    }
    const encrypted = () => typeof p.data === "string" &&
      /^[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+$/.test(p.data);
    if (op === "request") {
      check(p.role === "source" && encrypted() && requests.size<2048 && !requests.has(id));
      check(["approval","input"].includes(p.kind) &&
        (channel.grantName === "both" || channel.grantName === p.kind));
      check([...requests.values()].filter(r=>r.channel === p.channel).length<32);
      requests.set(id,{request:raw,channel:p.channel,exp});
      return {};
    }
    const r = requests.get(p.request);
    check(r && r.channel === p.channel);
    if (op === "respond") {
      check(p.role === "recipient" && !r.response && encrypted() && exp === r.exp);
      r.response = raw;
      return {};
    }
    check(p.role === "source");
    if (op === "result") return r.response ? {packet:r.response} : {};
    check(op === "cancel" && !r.response);
    requests.delete(p.request);
    return {};
  }

  app.post(endpoint,async (req,reply)=>{
    if (req.headers.origin || !registry) return reply.code(403).send();
    try {
      return await dispatch(req.body?.packet);
    } catch {
      return reply.code(403).send({error:"denied"});
    }
  });
}
module.exports = {install};
