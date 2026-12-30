// SPDX-License-Identifier: GPL-3.0-only
const crypto = require("node:crypto");
const { WebSocketServer, WebSocket } = require("ws");

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const capability = /^[a-zA-Z0-9_-]{43}$/;
const random = () => crypto.randomBytes(32).toString("base64url");
const digest = (value) => crypto.createHash("sha256").update(value, "utf8").digest("hex");
const suite = "X-Wing/HKDF-SHA256/AES-256-GCM";
const socketPath = "/api/v1/secure-relay/connect";
const maxBody = 16 * 1024;
const negativeReasons = new Set([
  "cancelled", "expired", "connection_failed", "connection_timeout",
  "authentication_failed", "rejected", "failed"
]);

function encode(field, bytes) {
  if (typeof field !== "string" || !/^[A-Za-z0-9_-]+$/.test(field)) return false;
  const decoded = Buffer.from(field, "base64url");
  return decoded.length === bytes && field === decoded.toString("base64url");
}

function plainText(value, max) {
  return typeof value === "string" && value.length <= max;
}

function safeForm(form) {
  if (!form || !plainText(form.title, 120) || !plainText(form.description, 2048)
      || !encode(form.publicKey, 1216) || typeof form.challenge !== "string" || !capability.test(form.challenge)
      || !Array.isArray(form.fields) || form.fields.length > 8) return null;
  const display = require("../secureRelay/display.cjs").checkedDisplay(form.display, form.description);
  if (form.display !== undefined && !display) return null;
  const fields = [];
  const idPattern = /^[a-z][a-z0-9_-]{0,31}$/;
  for (const item of form.fields) {
    if (!item || !plainText(item.label, 256) || typeof item.id !== "string" || !idPattern.test(item.id)
        || ["action", "cancel"].includes(item.id) || fields.some((field) => field.id === item.id)
        || !["text", "secret"].includes(item.type)) return null;
    fields.push({ id: item.id, label: item.label, type: item.type });
  }
  const actions = [];
  if (form.actions !== undefined) {
    if (!Array.isArray(form.actions) || form.actions.length > 8) return null;
    for (const item of form.actions) {
      if (!item || !plainText(item.label, 60) || !item.label.trim()
          || typeof item.id !== "string" || !idPattern.test(item.id)
          || actions.some((action) => action.id === item.id)) return null;
      const type = item.type ?? "primary";
      if (type !== "primary" && type !== "danger") return null;
      actions.push({ id: item.id, label: item.label, type });
    }
  }
  const links = [];
  if (form.links !== undefined) {
    if (!Array.isArray(form.links) || form.links.length > 3) return null;
    for (const link of form.links) {
      if (!link || !plainText(link.label, 80) || !link.label.trim() ||
          /[\p{Cc}\p{Cf}]/u.test(link.label) || !plainText(link.url, 4096) ||
          !/^https:\/\/[a-zA-Z0-9.-]+(?:\/|$)/.test(link.url) ||
          /[\s\\\p{Cc}\p{Cf}]/u.test(link.url)) return null;
      let url;
      try { url = new URL(link.url); } catch { return null; }
      if (url.username || url.password || url.hash || url.protocol !== "https:") return null;
      links.push({ label: link.label, url: url.href });
    }
  }
  if (form.wizard!==undefined) {
    if(fields.length || actions.length) return null;
    try { require("../forms/engine.cjs").compile(form.wizard); } catch { return null; }
  }
  return { ...(form.wizard ? {wizard:form.wizard} : {}), ...(display ? {display} : {}), ...(links.length ? { links } : {}), title: form.title, description: form.description, publicKey: form.publicKey,
    challenge: form.challenge, fields, actions, suite, version: 1 };
}

function createRelay({ origin, authenticate, permits, logger, mobile, workspaceOrigin, broker, sharedLimit, clock = Date.now }) {
  const websocket = new WebSocketServer({ noServer: true, maxPayload: maxBody, perMessageDeflate: false });
  const clients = new Map();
  const shares = new Map();
  // Only an authenticated inbox can redeem a notification id. Never store a raw link.
  const inboxKey = crypto.randomBytes(32);
  const link = id => crypto.createHmac("sha256", inboxKey).update(id).digest("base64url");
  function notify(share) {
    if (!share.recipient || state(share) !== "open") return;
    mobile.notify?.(share.recipient, share.mobileId, share.expires)
      .catch(() => logger?.warn?.("Secure Relay notification failed"));
  }
  const challenges = new Map();
  const tickets = new Map();
  const rates = new Map();

  function limit(key, limit) {
    const now = clock();
    const current = rates.get(key);
    if (!current || current.until <= now) {
      if (rates.size >= 8192 && !current) return false;
      rates.set(key, { count: 1, until: now + 60000 });
      return true;
    }
    return ++current.count <= limit;
  }

  function audit(event, share, status) {
    logger?.info?.({ event, trace: share.trace, status }, "Secure Relay state changed");
  }

  function state(share) {
    if (!share) return "invalid";
    if (["open", "pending"].includes(share.status) && share.expires <= clock()) {
      share.status = "expired";
      share.form = null;
      send(share.client, { type: "expired", id: share.id });
      audit("secure_relay_expired", share, "expired");
    }
    return share.status;
  }

  function lookup(token) {
    return typeof token === "string" && capability.test(token) ? shares.get(digest(token)) : null;
  }

  function send(client, message) {
    if (client.readyState !== WebSocket.OPEN || client.bufferedAmount > 64 * 1024) return false;
    client.send(JSON.stringify(message));
    return true;
  }

  const closing = new Set();
  function relinquish(client) {
    if (broker && !client.detached) {
      client.detached = true;
      const task = broker.detach(client.instanceId,client.connection).catch(()=>{});
      closing.add(task);
      task.finally(()=>closing.delete(task));
    }
    if (clients.get(client.instanceId) === client) clients.delete(client.instanceId);
    for (const share of shares.values()) {
      if (share.client === client && ["open", "pending"].includes(state(share))) {
        share.status = "unavailable";
        share.form = null;
      }
    }
  }

  const cleanup = setInterval(() => {
    const now = clock();
    for (const [key, share] of shares) {
      if (share.expires + 60000 <= now) shares.delete(key);
      else state(share);
    }
    for (const [key, item] of challenges) if (item.expires <= now) challenges.delete(key);
    for (const [key, item] of tickets) if (item.expires <= now) tickets.delete(key);
    for (const [key, item] of rates) if (item.until <= now) rates.delete(key);
    for (const client of clients.values()) {
      if (broker) broker.renew(client.instanceId,client.connection)
        .then(ok=>{ if (!ok) client.terminate(); }).catch(()=>client.terminate());
      if (!client.alive || client.authorizedUntil <= now) client.terminate();
      else {
        client.alive = false;
        client.ping();
      }
    }
  }, 15000);
  cleanup.unref();

  async function challenge(instanceId) {
    if (typeof instanceId !== "string" || !uuid.test(instanceId) || challenges.size >= 2048) return null;
    const identity = await authenticate(instanceId);
    if (!identity || !await permits(instanceId)) return null;
    const value = random();
    if (broker) return await broker.save("challenge",digest(value),instanceId) ? value : null;
    challenges.set(digest(value), { identity, instanceId, expires: clock() + 30000 });
    return value;
  }

  async function issue(instanceId, value, signature) {
    if (typeof value !== "string" || !capability.test(value) || !encode(signature, 64)) return null;
    const saved = broker && await broker.consume("challenge",digest(value));
    if (broker && (!saved || saved.source!==instanceId)) return null;
    const stored = broker ? saved && {identity:await authenticate(saved.source),instanceId,expires:+saved.expires}
      : challenges.get(digest(value));
    if (!stored?.identity || stored.instanceId !== instanceId || stored.expires <= clock()) return null;
    challenges.delete(digest(value));
    const proof = Buffer.from("jadaptive.secure-relay.proof.v1\n" + instanceId + "\n" + value);
    if (!crypto.verify(null, proof, stored.identity, Buffer.from(signature, "base64url"))
        || !await permits(instanceId) || tickets.size >= 2048) return null;
    const token = random();
    if (broker) return await broker.save("ticket",digest(token),instanceId) ? token : null;
    tickets.set(digest(token), { instanceId, expires: clock() + 30000 });
    return token;
  }

  async function upgrade(request, socket, head) {
    if (request.url !== socketPath) return false;
    const reject = () => socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
    const match = /^Relay ([A-Za-z0-9_-]{43})$/.exec(request.headers.authorization || "");
    if (!match) { reject(); return true; }
    const key = digest(match[1]);
    const saved = broker && await broker.consume("ticket",key);
    const ticket = broker ? saved && {instanceId:saved.source,expires:+saved.expires} : tickets.get(key);
    tickets.delete(key);
    if (!ticket || ticket.expires <= clock() || !await permits(ticket.instanceId) || clients.size >= 128) {
      reject(); return true;
    }
    const connection = random();
    if (broker) await broker.attach(ticket.instanceId,connection);
    websocket.handleUpgrade(request, socket, head, (client) => {
      const previous = clients.get(ticket.instanceId);
      if (previous) { relinquish(previous); previous.close(1000); }
      clients.set(ticket.instanceId, client);
      client.instanceId = ticket.instanceId;
      client.connection = connection;
      client.authorizedUntil = clock() + 15 * 60000;
      client.alive = true;
      client.on("pong", () => { client.alive = true; });
      client.on("error", () => client.terminate());
      // Drain an outcome sent immediately before the peer closes.
      client.on("close", () => frames.then(()=>relinquish(client)));
      // Serialise shares with withdrawals while identity lookup is in progress.
      let frames = Promise.resolve();
      client.on("message", (raw, binary) => {
        if (binary || !limit("node:" + ticket.instanceId, 120)) return client.close(1008);
        frames = frames.then(async () => {
          if (sharedLimit && !await sharedLimit("node:"+ticket.instanceId,120)) return client.close(1008);
          return handle(client, JSON.parse(raw.toString()));
        })
          .catch(() => client.close(1008));
      });
      send(client, { type: "connected", instanceId: ticket.instanceId, workspaceOrigin });
    });
    return true;
  }

  async function handle(client, message) {
    if (!message || typeof message.id !== "string" || !/^[a-zA-Z0-9_-]{1,64}$/.test(message.id)) return client.close(1008);
    if (!await permits(client.instanceId) || (broker && !await broker.connected(client.instanceId,client.connection))) return client.close(1008);
    if (clients.get(client.instanceId) !== client ||
        (client.readyState !== WebSocket.OPEN && message.type!=="outcome" && message.type!=="withdraw")) return;
    const owned = [...shares.values()].filter((share) => share.client === client && share.id === message.id);
    if (message.type === "share") {
      const form = safeForm(message.form);
      const rejectShare = (reason, detail = reason) => {
        logger?.warn?.({event:"secure_relay_rejected", trace:digest(message.id).slice(0,16),
          reason, detail}, "Secure Relay share rejected");
        send(client, {type:"rejected", id:message.id, reason});
      };
      if (!form) return rejectShare("invalid_form");
      if (owned.length) return rejectShare("duplicate_request");
      if (shares.size >= 2048) return rejectShare("relay_capacity");
      if ([...shares.values()].filter(s => s.client === client && s.form).length >= 32)
        return rejectShare("node_capacity");
      if (!Number.isInteger(message.ttl) || message.ttl < 5 || message.ttl > 300)
        return rejectShare("invalid_ttl");
      let recipient, version;
      if (message.profile !== undefined || message.serviceId !== undefined) {
        if (!mobile) return rejectShare("routing_unavailable");
        if (typeof message.profile !== "string" || !/^prf_[0-9a-f]{64}$/.test(message.profile))
          return rejectShare("invalid_routing", "invalid_profile");
        if (typeof message.serviceId !== "string" || !uuid.test(message.serviceId))
          return rejectShare("invalid_routing", "invalid_service");
        let detail = "profile_mismatch";
        try {
          const target = await mobile.recipient(client.instanceId, message.profile, message.serviceId,
            code => { detail = code; });
          if (!target) return rejectShare("recipient_unavailable", detail);
          recipient = target.account;
          version = await mobile.member(client.instanceId, recipient, target.version);
        } catch {
          return rejectShare("routing_unavailable");
        }
        if (!version) return rejectShare("membership_denied");
        if (clients.get(client.instanceId) !== client) return rejectShare("relay_replaced");
        if (client.readyState !== WebSocket.OPEN) return;
        if (shares.size >= 2048) return rejectShare("relay_capacity");
      }
      const mobileId = recipient ? random() : null;
      const token = mobileId ? link(mobileId) : random();
      const issued = clock();
      const limit = issued + message.ttl * 1000;
      if (message.deadline !== undefined && (!Number.isSafeInteger(message.deadline) || message.deadline <= issued))
        return rejectShare("invalid_ttl");
      const expires = Math.min(message.deadline ?? limit, limit);
      const share = { client, id: message.id, trace: digest(message.id).slice(0, 16),
        expires, status: "open", form, recipient, version, mobileId };
      if (broker && !await broker.publish(digest(token),share)) return rejectShare("relay_capacity");
      shares.set(digest(token), share);
      notify(share);
      audit("secure_relay_shared", share, "open");
      send(client, { type: "shared", id: message.id, url: origin + "/s/" + token, expires });
    } else if (message.type === "claimed") {
      // A verified alternate response won at the source. Stop browser input
      // while retaining the share for an SSH retry or final outcome.
      const share = owned[0];
      if (!share || state(share)!=="open" || message.challenge!==share.form.challenge) return;
      share.status = "pending";
      if (broker) await broker.outcome(share);
    } else if (message.type === "outcome") {
      const share = owned[0];
      if (!share || state(share) !== "pending") return;
      if (message.challenge !== share.form.challenge) return;
      if (message.outcome === "retry") {
        const form = safeForm(message.form);
        if (!form || form.challenge === share.form.challenge || form.publicKey === share.form.publicKey) {
          client.close(1008); return;
        }
        if (share.recipient && !await mobile.member(client.instanceId,share.recipient,share.version))
          return client.close(1008);
        if (state(share) !== "pending") return;
        share.form = form;
        share.status = "open";
        if (broker && !await broker.outcome(share)) return client.close(1008);
        notify(share);
      } else if (["complete", "rejected", "cancelled"].includes(message.outcome)) {
        if (message.reason !== undefined &&
            (message.outcome === "complete" || !negativeReasons.has(message.reason))) return;
        share.status = message.reason || message.outcome;
        share.form = null;
        if (broker) await broker.outcome(share);
        if (message.outcome !== "complete") audit("secure_relay_negative_outcome", share, share.status);
      }
    } else if (message.type === "withdraw") {
      const share = owned[0];
      if (!share || !["open", "pending"].includes(state(share))) return;
      if (message.reason !== undefined && !negativeReasons.has(message.reason)) return;
      share.status = message.reason || "cancelled";
      share.form = null;
      if (broker) await broker.outcome(share);
      audit("secure_relay_withdrawn", share, share.status);
    } else client.close(1008);
  }

  const remote = token=>typeof token==="string" && capability.test(token)
    ? broker.lookup(digest(token)) : Promise.resolve(null);
  async function submit(token, body) {
    const share = broker ? await remote(token) : lookup(token);
    const status = broker ? share?.status ?? "invalid" : state(share);
    if (status!=="open") return status==="pending" ? "duplicate" : status;
    if (!body || body.version !== 1 || body.suite !== suite || body.challenge !== share.form.challenge
        || !encode(body.kem, 1120) || !encode(body.nonce, 12)
        || !plainText(body.ciphertext, 12000) || !/^[A-Za-z0-9_-]{22,12000}$/.test(body.ciphertext)) return "bad";
    if (broker) {
      if (!await permits(share.source)) return "unavailable";
      const {challenge,kem,nonce,ciphertext} = body;
      return await broker.submit(share,{type:"submission",id:share.id,version:1,suite,
        challenge,kem,nonce,ciphertext}) ? "pending" : "duplicate";
    }
    if (!await permits(share.client.instanceId)) {
      share.client.close(1008); return "unavailable";
    }
    if (state(share) !== "open") return state(share) === "pending" ? "duplicate" : state(share);
    if (body.challenge !== share.form.challenge) return "bad";
    share.status = "pending";
    if (!send(share.client, { type: "submission", id: share.id, version: 1, suite,
      challenge: body.challenge, kem: body.kem, nonce: body.nonce, ciphertext: body.ciphertext })) {
      share.status = "unavailable";
      share.form = null;
    }
    return state(share);
  }

  // Mongo notifications accelerate delivery. Reconcile missed events while
  // sockets are live. A single conditional take prevents duplicate sends.
  const connections = ()=>[...clients.values()].map(c=>c.connection);
  async function deliver(key) {
    if (!clients.size || !shares.has(key)) return;
    const row = await broker.take(key,connections());
    if (!row) return;
    const share = shares.get(key);
    const client = clients.get(row.source);
    if (!client || client!==share?.client || client.connection!==row.connection ||
        state(share)!=="open" || share.form.challenge!==row.submission.challenge) return;
    try {
      if (!await permits(row.source) || !await broker.connected(row.source,row.connection))
        return client.terminate();
      if (state(share)!=="open" || client!==clients.get(row.source)) return;
      share.status = "pending";
      if (!send(client,row.submission)) client.terminate();
    } catch { client.terminate(); }
  }
  const stop = broker?.watch(key=>deliver(key).catch(()=>{}));
  let busy = false;
  const poll = broker && setInterval(async ()=>{
    if (!clients.size || busy) return;
    busy = true;
    try {
      for (const row of await broker.pending(connections())) await deliver(row._id);
    } catch { /* retry until lease expires */ }
    finally { busy = false; }
  },1500);
  poll?.unref();
  return {
    challenge, issue, upgrade, submit, limit,
    allows(token, sub, version) {
      if (broker) return remote(token).then(s=>!!s && (!s.recipient ||
        (s.recipient===sub && s.version===version)));
      const s = lookup(token);
      return !!s && (!s.recipient || (s.recipient === sub && s.version === version));
    },
    inbox(sub) {
      return [...shares.values()].filter(s => s.recipient && s.recipient === sub && state(s) === "open")
        .map(s => ({id:s.mobileId, expires:s.expires, instance:s.client.instanceId, version:s.version}));
    },
    redeem(sub, id) {
      if (typeof id !== "string" || !capability.test(id)) return null;
      const token = link(id);
      const s = lookup(token);
      return s && s.recipient === sub && state(s) === "open" ? token : null;
    },
    owner(token) {
      if (broker) return remote(token).then(row=>row?.source);
      const share = lookup(token);
      if (!share) return null;
      state(share);
      return share.client.instanceId;
    },
    async view(token) {
      if (broker) {
        const row = await remote(token);
        if (row?.status!=="open") return {status:row?.status ?? "invalid"};
        if (!await permits(row.source)) return {status:"unavailable"};
        return {status:"open",id:row.id,expires:+row.deadline,reminderScope:digest(row.source),form:row.form};
      }
      const share = lookup(token);
      if (state(share) === "open" && !await permits(share.client.instanceId)) {
        share.client.close(1008);
        return { status: "unavailable" };
      }
      const status = state(share);
      return status === "open" ? { status, id: share.id, expires: share.expires, reminderScope:digest(share.client.instanceId), form: share.form } : { status };
    },
    async close() {
      clearInterval(cleanup);
      clearInterval(poll);
      for (const client of clients.values()) {
        relinquish(client);
        client.terminate();
      }
      websocket.close();
      await stop?.();
      await Promise.all(closing);
    }
  };
}

module.exports = { createRelay, socketPath, uuid, maxBody };
