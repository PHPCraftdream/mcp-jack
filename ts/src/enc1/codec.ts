/**
 * Key schedule, envelopes and stream values of spec/candidate/session-encryption.md
 * sections 3.2 and 4, on node:crypto only. Every random value is an argument.
 */
import { isUtf8 } from "node:buffer";
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman } from "node:crypto";
import { decodeBase64URL, encodeBase64URL } from "../core/encoding.js";

export const SUITE = "enc1";
export const ENCRYPTED_CONTENT_TYPE = "application/jack-encrypted";
export const MAX_LIFETIME_SECONDS = 3600;
export const KEY_BYTES = 32;
export const ID_BYTES = 16;
export const TAG_BYTES = 16;
export const REQUEST_MIN_BYTES = 52;
export const RESPONSE_MIN_BYTES = 36;
/** What a response envelope adds to a body at most: magic, rid, tag, length and header block. */
export const RESPONSE_OVERHEAD_BYTES = RESPONSE_MIN_BYTES + 4 + 16384;

const REQUEST_MAGIC = Buffer.from("JKE1", "ascii");
const RESPONSE_MAGIC = Buffer.from("JKR1", "ascii");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

export interface SessionKeys {
  readonly c2s: Buffer;
  readonly s2c: Buffer;
}

function privateKeyOf(seed: Uint8Array) {
  const der = Buffer.concat([PKCS8_PREFIX, seed]);
  try {
    return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } finally {
    der.fill(0);
  }
}

export function x25519PublicKey(seed: Uint8Array): Buffer {
  return Buffer.from(createPublicKey(privateKeyOf(seed)).export({ format: "der", type: "spki" }).subarray(-KEY_BYTES));
}

/** undefined for a peer key that yields the all-zero result, which both sides must reject. */
export function x25519(seed: Uint8Array, peer: Uint8Array): Buffer | undefined {
  if (peer.length !== KEY_BYTES) return undefined;
  let shared: Buffer;
  try {
    const publicKey = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, peer]), format: "der", type: "spki" });
    shared = diffieHellman({ privateKey: privateKeyOf(seed), publicKey });
  } catch {
    return undefined; // OpenSSL refuses an all-zero result itself
  }
  let bits = 0;
  for (const byte of shared) bits |= byte;
  return bits === 0 ? undefined : shared;
}

export interface Transcript {
  readonly aud: string;
  readonly clientKid: string;
  /** `sig` of the opening request, canonical base64url as sent. */
  readonly requestSig: string;
  readonly clientPublic: Uint8Array;
  readonly serverPublic: Uint8Array;
  readonly sid: Uint8Array;
}

export function transcript(t: Transcript): string {
  return ["mcp-jack/enc1/transcript", t.aud, t.clientKid, t.requestSig, encodeBase64URL(t.clientPublic),
    encodeBase64URL(t.serverPublic), encodeBase64URL(t.sid)].join("\n");
}

function hmac(key: Uint8Array, ...data: Uint8Array[]): Buffer {
  const mac = createHmac("sha256", key);
  for (const part of data) mac.update(part);
  return mac.digest();
}

// RFC 5869 with one output block: every key is 32 bytes.
const ONE = Uint8Array.of(1);
const expand = (prk: Uint8Array, label: string, ...context: Uint8Array[]): Buffer => hmac(prk, Buffer.from(label, "ascii"), ...context, ONE);

export function extract(shared: Uint8Array, transcriptText: string): Buffer {
  return hmac(createHash("sha256").update(transcriptText, "utf8").digest(), shared);
}

export function expandSessionKeys(prk: Uint8Array): SessionKeys {
  return { c2s: expand(prk, "mcp-jack/enc1/c2s"), s2c: expand(prk, "mcp-jack/enc1/s2c") };
}

/** The whole derivation of section 3.2; erases the intermediate secrets. */
export function deriveKeys(seed: Uint8Array, peer: Uint8Array, t: Transcript): SessionKeys | undefined {
  const shared = x25519(seed, peer);
  if (shared === undefined) return undefined;
  const prk = extract(shared, transcript(t));
  shared.fill(0);
  try {
    return expandSessionKeys(prk);
  } finally {
    prk.fill(0);
  }
}

const ZERO_NONCE = new Uint8Array(12);

function seal(key: Uint8Array, nonce: Uint8Array, aad: string, plaintext: Uint8Array): Buffer {
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(aad, "utf8"), { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function open(key: Uint8Array, nonce: Uint8Array, aad: string, sealed: Uint8Array): Buffer | undefined {
  if (sealed.length < TAG_BYTES) return undefined;
  const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: TAG_BYTES });
  const body = sealed.subarray(0, sealed.length - TAG_BYTES);
  decipher.setAAD(Buffer.from(aad, "utf8"), { plaintextLength: body.length });
  decipher.setAuthTag(sealed.subarray(sealed.length - TAG_BYTES));
  const head = decipher.update(body);
  try {
    return Buffer.concat([head, decipher.final()]);
  } catch {
    head.fill(0); // never hand out unauthenticated bytes
    return undefined;
  }
}

function startsWith(bytes: Uint8Array, magic: Buffer): boolean {
  return bytes.length >= magic.length && magic.equals(bytes.subarray(0, magic.length));
}

export const isRequestEnvelope = (body: Uint8Array): boolean => startsWith(body, REQUEST_MAGIC);
export const isResponseEnvelope = (body: Uint8Array): boolean => startsWith(body, RESPONSE_MAGIC);

/** The session id of a request envelope of at least the minimum length. */
export const requestSessionId = (envelope: Uint8Array): Uint8Array => envelope.subarray(4, 4 + ID_BYTES);

const requestAad = (method: string, target: string, sid: Uint8Array): string =>
  ["mcp-jack/enc1/request", method, target, encodeBase64URL(sid)].join("\n");

export interface RequestContext {
  readonly c2s: Uint8Array;
  readonly sid: Uint8Array;
  readonly method: string;
  readonly target: string;
}

export function sealRequest(context: RequestContext, mid: Uint8Array, plaintext: Uint8Array): Buffer {
  const key = expand(context.c2s, "mcp-jack/enc1/request\n", mid);
  try {
    return Buffer.concat([REQUEST_MAGIC, context.sid, mid,
      seal(key, ZERO_NONCE, requestAad(context.method, context.target, context.sid), plaintext)]);
  } finally {
    key.fill(0);
  }
}

/** The plaintext, or undefined when the envelope does not decrypt. */
export function openRequest(context: RequestContext, envelope: Uint8Array): Buffer | undefined {
  if (!isRequestEnvelope(envelope) || envelope.length < REQUEST_MIN_BYTES) return undefined;
  const key = expand(context.c2s, "mcp-jack/enc1/request\n", envelope.subarray(20, 36));
  try {
    return open(key, ZERO_NONCE, requestAad(context.method, context.target, context.sid), envelope.subarray(36));
  } finally {
    key.fill(0);
  }
}

export interface ResponseContext {
  readonly s2c: Uint8Array;
  readonly sid: Uint8Array;
  /** The 64 raw signature bytes of the request being answered. */
  readonly requestSig: Uint8Array;
  readonly status: number;
}

const responseAad = (context: ResponseContext): string =>
  ["mcp-jack/enc1/response", String(context.status), encodeBase64URL(context.sid)].join("\n");

export function sealResponse(context: ResponseContext, rid: Uint8Array, plaintext: Uint8Array): Buffer {
  const key = expand(context.s2c, "mcp-jack/enc1/response\n", context.requestSig, rid);
  try {
    return Buffer.concat([RESPONSE_MAGIC, rid, seal(key, ZERO_NONCE, responseAad(context), plaintext)]);
  } finally {
    key.fill(0);
  }
}

export function openResponse(context: ResponseContext, envelope: Uint8Array): Buffer | undefined {
  if (!isResponseEnvelope(envelope) || envelope.length < RESPONSE_MIN_BYTES) return undefined;
  const key = expand(context.s2c, "mcp-jack/enc1/response\n", context.requestSig, envelope.subarray(4, 20));
  try {
    return open(key, ZERO_NONCE, responseAad(context), envelope.subarray(20));
  } finally {
    key.fill(0);
  }
}

export const streamKey = (s2c: Uint8Array, requestSig: Uint8Array, streamSid: Uint8Array): Buffer =>
  expand(s2c, "mcp-jack/enc1/stream\n", requestSig, streamSid);

function frameNonce(seq: number): Buffer {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64BE(BigInt(seq), 4);
  return nonce;
}

const frameAad = (seq: number): string => `mcp-jack/enc1/stream\n${seq}`;

export const sealFrame = (key: Uint8Array, seq: number, data: Uint8Array): string =>
  encodeBase64URL(seal(key, frameNonce(seq), frameAad(seq), data));

/**
 * undefined for a value that is not canonical base64url, does not decrypt, or
 * holds what 05 sections 2.9 and 2.10 forbid: nothing, a raw CR (it would end a
 * line when re-emitted as SSE) or bytes that are not UTF-8.
 */
export function openFrame(key: Uint8Array, seq: number, wire: string): Buffer | undefined {
  let sealed: Uint8Array;
  try {
    sealed = decodeBase64URL(wire);
  } catch {
    return undefined;
  }
  const data = open(key, frameNonce(seq), frameAad(seq), sealed);
  return data === undefined || data.length === 0 || data.includes(0x0d) || !isUtf8(data) ? undefined : data;
}

/** The wire length of a data value of `bytes` decrypted bytes (section 4.4). */
export const encodedFrameBytes = (bytes: number): number => Math.ceil(((bytes + TAG_BYTES) * 4) / 3);
