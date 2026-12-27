/*! SPDX-License-Identifier: Apache-2.0 */
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";

export const suite = "X-Wing/HKDF-SHA256/AES-256-GCM";
const utf8 = new TextEncoder();
export const encode = (value) => btoa(String.fromCharCode(...value))
  .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
export const decode = (value) => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (byte) => byte.charCodeAt(0));

async function trafficKey(secret, id, challenge, publicKey, kem) {
  const aad = utf8.encode(JSON.stringify([1, suite, id, challenge, publicKey, kem]));
  const salt = await crypto.subtle.digest("SHA-256", aad);
  const keyMaterial = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8.encode("jadaptive.secure-relay.response.v1") },
    keyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  return { key, aad };
}

export const generate = () => xwing.keygen();

async function encapsulate(publicKey) {
  if (globalThis.SubtleCrypto?.supports?.("encapsulateBits", "MLKEM768-X25519")) {
    const key = await crypto.subtle.importKey("raw-public", publicKey, "MLKEM768-X25519", false, ["encapsulateBits"]);
    const result = await crypto.subtle.encapsulateBits("MLKEM768-X25519", key);
    return { sharedSecret: new Uint8Array(result.sharedKey), cipherText: new Uint8Array(result.ciphertext) };
  }
  return xwing.encapsulate(publicKey);
}

export async function encrypt(id, form, values) {
  if (form.version !== 1 || form.suite !== suite || decode(form.publicKey).length !== 1216) throw new Error("Unsupported encryption suite");
  const { sharedSecret, cipherText } = await encapsulate(decode(form.publicKey));
  const kem = encode(cipherText);
  const plaintext = utf8.encode(JSON.stringify(values));
  try {
    if (sharedSecret.length !== 32 || cipherText.length !== 1120) throw new Error("Invalid encapsulation");
    const { key, aad } = await trafficKey(sharedSecret, id, form.challenge, form.publicKey, kem);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, key, plaintext);
    return { version: 1, suite, challenge: form.challenge, kem, nonce: encode(nonce), ciphertext: encode(new Uint8Array(ciphertext)) };
  } finally {
    sharedSecret.fill(0);
    plaintext.fill(0);
  }
}

export async function decrypt(id, form, envelope, secretKey) {
  if (envelope.version !== 1 || envelope.suite !== suite || envelope.challenge !== form.challenge) throw new Error("Invalid response challenge");
  const kem = decode(envelope.kem);
  const nonce = decode(envelope.nonce);
  if (kem.length !== 1120 || nonce.length !== 12) throw new Error("Invalid encapsulation");
  const secret = xwing.decapsulate(kem, secretKey);
  try {
    const { key, aad } = await trafficKey(secret, id, form.challenge, form.publicKey, envelope.kem);
    const result = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, key, decode(envelope.ciphertext)));
    try { return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(result)); }
    finally { result.fill(0); }
  } finally { secret.fill(0); }
}
