/*! SPDX-License-Identifier: Apache-2.0 */
import { sign } from "node:crypto";
import { WebSocket } from "ws";

import Forms from "../forms/engine.cjs";
export function wizardForm(wizard) {
  Forms.compile(wizard);
  return {fields:[],actions:[],wizard};
}

export class RelayClient {
  constructor(origin, instanceId, keyPair) {
    this.origin = new URL(origin);
    if (this.origin.protocol !== "https:") throw new Error("Relay control requires HTTPS");
    this.instanceId = instanceId;
    this.keyPair = keyPair;
  }

  async post(action, body, authorization) {
    const headers = { "Content-Type": "application/json" };
    if (authorization) headers.Authorization = authorization;
    const response = await fetch(new URL("/api/v1/secure-relay/" + action, this.origin),
      { method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(10000) });
    if (!response.ok) throw new Error("Relay " + action + " failed with HTTP " + response.status);
    return response.status === 204 ? null : response.json();
  }

  async enrol(accessToken) {
    const publicKey = this.keyPair.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
    const proof = sign(null, Buffer.from("jadaptive.secure-relay.enrol.v1\n" + this.instanceId + "\n" + publicKey),
      this.keyPair.privateKey).toString("base64url");
    await this.post("enrol", { instanceId: this.instanceId, publicKey, proof }, "Bearer " + accessToken);
  }

  async connect(onMessage) {
    const { instanceId } = this;
    const { challenge } = await this.post("challenge", { instanceId });
    const signature = sign(null, Buffer.from("jadaptive.secure-relay.proof.v1\n" + instanceId + "\n" + challenge),
      this.keyPair.privateKey).toString("base64url");
    const { ticket } = await this.post("ticket", { instanceId, challenge, signature });
    const destination = new URL("/api/v1/secure-relay/connect", this.origin);
    destination.protocol = "wss:";
    const socket = new WebSocket(destination, { headers: { Authorization: "Relay " + ticket },
      handshakeTimeout: 10000, maxPayload: 16384, perMessageDeflate: false });
    this.socket = socket;
    socket.on("message", (message) => onMessage(JSON.parse(message.toString())));
    return await new Promise((resolve, reject) => {
      socket.once("open", resolve);
      socket.on("error", reject);
    });
  }

  send(message) {
    if (this.socket?.readyState !== WebSocket.OPEN) throw new Error("Relay is disconnected");
    this.socket.send(JSON.stringify(message));
  }

  close() { this.socket?.close(); }
  get connected() { return this.socket?.readyState === WebSocket.OPEN; }
}
