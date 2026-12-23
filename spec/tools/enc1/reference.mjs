// Reference model of spec/candidate/session-encryption.md. Written from the
// text, not from an SDK; every random value is an argument.
import { isUtf8 } from "node:buffer";
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman } from "node:crypto";

export const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
export const unb64u = (text) => Buffer.from(text, "base64url");
const utf8 = (text) => Buffer.from(text, "utf8");
const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();

const PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI = Buffer.from("302a300506032b656e032100", "hex");
const ZERO_NONCE = Buffer.alloc(12);
export const MAX_HEADER_BLOCK = 16384;

export class Enc1Error extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

const privateKey = (seed) => createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: "der", type: "pkcs8" });

export function x25519Public(seed) {
  return createPublicKey(privateKey(seed)).export({ format: "der", type: "spki" }).subarray(-32);
}

export function x25519(seed, peer) {
  let shared;
  try {
    const publicKey = createPublicKey({ key: Buffer.concat([SPKI, peer]), format: "der", type: "spki" });
    shared = diffieHellman({ privateKey: privateKey(seed), publicKey });
  } catch {
    throw new Enc1Error("key_rejected"); // OpenSSL refuses an all-zero result itself
  }
  if (shared.every((b) => b === 0)) throw new Enc1Error("key_rejected");
  return shared;
}

// RFC 5869, one output block is enough: every key is 32 bytes.
export const hkdfExtract = (salt, ikm) => hmac(salt, ikm);
export const hkdfExpand32 = (prk, info) => hmac(prk, Buffer.concat([info, Buffer.from([1])]));

export function transcript({ aud, clientKid, requestSig, clientPublic, serverPublic, sid }) {
  return ["mcp-jack/enc1/transcript", aud, clientKid, b64u(requestSig), b64u(clientPublic), b64u(serverPublic), b64u(sid)].join("\n");
}

export function deriveSession(shared, transcriptText) {
  const prk = hkdfExtract(sha256(utf8(transcriptText)), shared);
  return { prk, c2s: hkdfExpand32(prk, utf8("mcp-jack/enc1/c2s")), s2c: hkdfExpand32(prk, utf8("mcp-jack/enc1/s2c")) };
}

export function aeadSeal(key, nonce, aad, plaintext) {
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

export function aeadOpen(key, nonce, aad, sealed) {
  if (sealed.length < 16) return null;
  const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  const body = sealed.subarray(0, -16);
  decipher.setAAD(aad, { plaintextLength: body.length });
  decipher.setAuthTag(sealed.subarray(-16));
  try {
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    return null;
  }
}

export function encodePlaintext(headers, body) {
  const block = utf8(JSON.stringify(headers));
  const length = Buffer.alloc(4);
  length.writeUInt32BE(block.length);
  return Buffer.concat([length, block, body]);
}

const TOKEN = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;
const VALUE = /^(?:[\x21-\x7e](?:[\t\x20-\x7e]*[\x21-\x7e])?)?$/;

// Section 4.1. Returns null for an invalid plaintext.
export function decodePlaintext(plaintext, direction) {
  if (plaintext.length < 4) return null;
  const length = plaintext.readUInt32BE(0);
  if (length > MAX_HEADER_BLOCK || length > plaintext.length - 4) return null;
  let headers;
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext.subarray(4, 4 + length));
    headers = JSON.parse(text);
  } catch {
    return null;
  }
  if (!Array.isArray(headers)) return null;
  const seen = new Set();
  for (const pair of headers) {
    if (!Array.isArray(pair) || pair.length !== 2 || pair.some((x) => typeof x !== "string")) return null;
    const [name, value] = pair;
    const allowed = (name.startsWith("mcp-") && name.length > 4) || (direction === "response" && name === "content-type");
    if (!allowed || !TOKEN.test(name) || !VALUE.test(value) || seen.has(name)) return null;
    seen.add(name);
  }
  return { headers, body: plaintext.subarray(4 + length) };
}

const requestKey = (c2s, mid) => hkdfExpand32(c2s, Buffer.concat([utf8("mcp-jack/enc1/request\n"), mid]));
const requestAad = (method, target, sid) => utf8(["mcp-jack/enc1/request", method, target, b64u(sid)].join("\n"));

export function sealRequest({ c2s, sid, mid, method, target, plaintext }) {
  const sealed = aeadSeal(requestKey(c2s, mid), ZERO_NONCE, requestAad(method, target, sid), plaintext);
  return Buffer.concat([utf8("JKE1"), sid, mid, sealed]);
}

// Section 6 steps 2-4 for one known session.
export function openRequest({ c2s, sid, method, target, envelope }) {
  if (method !== "POST" || envelope.length < 52) throw new Enc1Error("invalid_request");
  if (!envelope.subarray(4, 20).equals(sid)) throw new Enc1Error("encryption_session_unknown");
  const plaintext = aeadOpen(requestKey(c2s, envelope.subarray(20, 36)), ZERO_NONCE, requestAad(method, target, sid), envelope.subarray(36));
  const message = plaintext && decodePlaintext(plaintext, "request");
  if (!message) throw new Enc1Error("decryption_failed");
  return message;
}

const responseKey = (s2c, requestSig, rid) => hkdfExpand32(s2c, Buffer.concat([utf8("mcp-jack/enc1/response\n"), requestSig, rid]));
const responseAad = (status, sid) => utf8(["mcp-jack/enc1/response", String(status), b64u(sid)].join("\n"));

export function sealResponse({ s2c, sid, rid, requestSig, status, plaintext }) {
  return Buffer.concat([utf8("JKR1"), rid, aeadSeal(responseKey(s2c, requestSig, rid), ZERO_NONCE, responseAad(status, sid), plaintext)]);
}

// For a body that is neither empty nor a plain refusal of section 6.
export function openResponse({ s2c, sid, requestSig, status, envelope }) {
  if (!envelope.subarray(0, 4).equals(utf8("JKR1"))) throw new Enc1Error("encryption_plaintext_response");
  if (envelope.length < 36) throw new Enc1Error("encryption_bad_response");
  const plaintext = aeadOpen(responseKey(s2c, requestSig, envelope.subarray(4, 20)), ZERO_NONCE, responseAad(status, sid), envelope.subarray(20));
  const message = plaintext && decodePlaintext(plaintext, "response");
  if (!message) throw new Enc1Error("encryption_bad_response");
  return message;
}

export const streamKey = (s2c, requestSig, streamSid) =>
  hkdfExpand32(s2c, Buffer.concat([utf8("mcp-jack/enc1/stream\n"), requestSig, streamSid]));

function frameParams(seq) {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64BE(BigInt(seq), 4);
  return [nonce, utf8(`mcp-jack/enc1/stream\n${seq}`)];
}

export const sealFrame = (key, seq, data) => b64u(aeadSeal(key, ...frameParams(seq), data));

export function openFrame(key, seq, wire) {
  const sealed = unb64u(wire);
  const data = b64u(sealed) === wire ? aeadOpen(key, ...frameParams(seq), sealed) : null;
  // Section 4.4: nothing that 05 sections 2.9 and 2.10 forbid in a data value.
  if (!data || data.length === 0 || data.includes(0x0d) || !isUtf8(data)) throw new Enc1Error("encryption_bad_response");
  return data;
}
