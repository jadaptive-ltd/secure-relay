// SPDX-License-Identifier: GPL-3.0-only
const fastify = require("fastify");
const { readFileSync } = require("node:fs");
const { createPublicKey, verify } = require("node:crypto");
const { createRelay, uuid, socketPath, maxBody } = require("./services/secureRelay");

function origin(value) {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.origin !== value) throw Error("Expected HTTPS origin");
  return url;
}

function server({control, browser, provider, https, identity, external, sharedHost=false, gateway=false}) {
  const api = origin(control), ui = origin(browser);
  if (sharedHost ? api.origin !== ui.origin : api.hostname === ui.hostname)
    throw Error("Use separate HTTPS hosts or explicitly select a shared HTTPS origin");
  if (gateway ? https != null : !https?.key || !https.cert)
    throw Error("Configure TLS or a private HTTP listener behind a TLS gateway");
  const app = fastify({ ...(gateway ? {} : {https}), bodyLimit: maxBody });
  const relay = createRelay({
    origin: browser, broker:provider.broker, sharedLimit:provider.v2?.limit,
    authenticate: id => provider.authenticate(id),
    permits: id => provider.permits(id)
  });
  const prefix = "/api/v1/secure-relay/";
  const bundle = readFileSync(__dirname + "/../dist/secure-relay.js");
  const page = readFileSync(__dirname + "/index.html");
  const css = Buffer.concat([readFileSync(__dirname + "/style.css"),readFileSync(__dirname + "/forms/form.css")]);
  app.setErrorHandler((err, req, reply) => reply.code(err.statusCode || 500).send());
  app.setNotFoundHandler((req, reply) => reply.code(404).send());
  app.addHook("onRequest", async (req, reply) => {
    reply.header("Cache-Control","no-store").header("Referrer-Policy","no-referrer")
      .header("X-Content-Type-Options","nosniff")
      .header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'");
    const isApi = req.routeOptions.url?.startsWith(prefix) || req.routeOptions.url === "/api/v2/secure-relay";
    if (req.headers.host !== (isApi ? api.host : ui.host)) return reply.code(404).send();
    if (isApi && sharedHost && ("origin" in req.headers || "sec-fetch-site" in req.headers))
      return reply.code(403).send();
    if (identity?.workspace && req.routeOptions.url==="/readyz") return;
    const limit = provider.v2?.limit ?? relay.limit;
    // The hosted edge overwrites X-Real-IP. Trust it only from an explicitly
    // configured upstream address, never directly from public clients.
    const address = gateway && process.env.RELAY_GATEWAY_IP===req.raw.socket.remoteAddress &&
      require("node:net").isIP(req.headers["x-real-ip"]) ? req.headers["x-real-ip"] : req.ip;
    if (!await limit((isApi ? "api:" : "ui:")+address, isApi ? 60 : 180))
      return reply.code(429).send();
  });
  if (sharedHost) {
    const asset = (url,file,type) => {
      const contents = readFileSync(__dirname+"/"+file);
      app.get(url,async (_,reply)=>reply.header("X-Robots-Tag","noindex, nofollow")
        .header("Cross-Origin-Resource-Policy","same-origin").type(type).send(contents));
    };
    asset("/pair","pair.html","text/html; charset=utf-8");
    asset("/pair/app.js","../dist/pair.js","application/javascript");
    asset("/pair/style.css","pair.css","text/css");
    asset("/pair/mark.png","jadaptive-logo.png","image/png");
  }
  require("./v2/server").install(app,control,provider.v2,identity ?? require("./identity").singleUser(external),sharedHost);
  app.addHook("preClose", async () => relay.close());
  if (identity?.workspace) {
    // Hosted v1 stays on Activation until its browser login is migrated.
    app.server.on("upgrade",(_,socket)=>socket.destroy());
    return app;
  }
  app.post(prefix+"enrol", {bodyLimit:2048}, async (req, reply) => {
    const {instanceId,publicKey,proof} = req.body || {};
    const bearer = /^Bearer ([A-Za-z0-9_-]{20,512})$/.exec(req.headers.authorization || "");
    if (!bearer || typeof instanceId !== "string" || !uuid.test(instanceId) ||
        typeof publicKey !== "string" || !/^[A-Za-z0-9_-]{59}$/.test(publicKey) ||
        typeof proof !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(proof)) return reply.code(400).send();
    let key;
    try {
      key = createPublicKey({key:Buffer.from(publicKey,"base64url"),format:"der",type:"spki"});
    } catch { return reply.code(400).send(); }
    const payload = Buffer.from(["jadaptive.secure-relay.enrol.v1",instanceId,publicKey].join("\n"));
    if (key.asymmetricKeyType !== "ed25519" || !verify(null,payload,key,Buffer.from(proof,"base64url")) ||
        !await provider.enrol(instanceId,publicKey,bearer[1])) return reply.code(403).send();
    return reply.code(204).send();
  });
  app.post(prefix+"challenge", async (req,reply) => {
    const challenge = await relay.challenge(req.body?.instanceId);
    return challenge ? {challenge} : reply.code(403).send();
  });
  app.post(prefix+"ticket", async (req,reply) => {
    const {instanceId,challenge,signature} = req.body || {};
    const ticket = await relay.issue(instanceId,challenge,signature);
    return ticket ? {ticket} : reply.code(403).send();
  });
  app.server.on("upgrade",(req,socket,head) => {
    if (req.headers.host !== api.host || req.url !== socketPath || "origin" in req.headers || "sec-fetch-site" in req.headers ||
        !relay.limit("upgrade:"+socket.remoteAddress,60)) return socket.destroy();
    (async ()=>{
      if (provider.v2?.limit && !await provider.v2.limit("upgrade:"+socket.remoteAddress,60))
        return socket.destroy();
      await relay.upgrade(req,socket,head);
    })().catch(()=>socket.destroy());
  });
  app.get("/secure-relay.js",async (_,reply) => reply.type("application/javascript").send(bundle));
  app.get("/style.css",async (_,reply) => reply.type("text/css").send(css));
  async function guard(req,reply) {
    const id = await relay.owner(req.params.token);
    if (!id) return reply.code(404).send();
    if (!await provider.authorize(id,req.headers.authorization))
      return reply.header("WWW-Authenticate",'Basic realm="Secure Relay"').code(401).send();
  }
  app.get("/s/:token",{preHandler:guard}, async (_,reply) => reply.type("text/html").send(page));
  app.get("/s/:token/form",{preHandler:guard}, async req => relay.view(req.params.token));
  app.post("/s/:token/response",{preHandler:guard}, async (req,reply) => {
    if (req.headers.origin !== browser || req.headers["content-type"] !== "application/json")
      return reply.code(403).send();
    if (!await (provider.v2?.limit ?? relay.limit)("submit:"+req.ip,30)) return reply.code(429).send();
    const status = await relay.submit(req.params.token,req.body);
    return reply.code(status === "bad" ? 400 : status === "pending" ? 202 : 409).send({status});
  });
  return app;
}

module.exports = { server };
async function main() {
  process.umask(0o077);
  const env = process.env;
  const provider = await require("./storage").open(env);
  const sharedHost = env.RELAY_SHARED_HOST === "true";
  const gateway = env.RELAY_GATEWAY_HTTP === "true";
  if (gateway && (env.TLS_KEY || env.TLS_CERT)) throw Error("Conflicting TLS configuration");
  const app = server({provider,control:env.CONTROL_ORIGIN,sharedHost,gateway,
    browser:env.BROWSER_ORIGIN || (sharedHost ? env.CONTROL_ORIGIN : undefined),
    https:gateway ? undefined : {key:readFileSync(env.TLS_KEY),cert:readFileSync(env.TLS_CERT)}});
  await app.listen({host:env.RELAY_HOST || "127.0.0.1",port:8443});
  console.log("Relay listening on 8443");
  process.once("SIGTERM",async () => { await app.close(); await provider.close(); });
}
if (require.main === module) main().catch(()=>{ console.error("Relay startup failed"); process.exit(1); });
