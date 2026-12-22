/** Signing-string construction (spec 01 sections 3.1 and 5, spec 03 section 3.1): UTF-8 lines joined with LF, no trailing LF. */
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { bodyHash, decodeBase64URLFixed, encodeBase64URL, keyId } from "./encoding.js";

// The signing string is signed/verified over its UTF-8 encoding (TextEncoder);
// these builders stay string-level like Go.

/** RequestSigningString: the eight-line v1 request signing string "mcp-jack/v1/request", method, target, aud, kid, ts, nonce, body-hash (spec 01 section 3.1). */
export function requestSigningString(method: string, target: string, aud: string, kid: string, ts: number, nonce: string, body: Uint8Array): string {
  return [
    "mcp-jack/v1/request",
    method,
    target,
    aud,
    kid,
    String(ts),
    nonce,
    bodyHash(body),
  ].join("\n");
}

/** ResponseSigningString: the six-line v1 response signing string "mcp-jack/v1/response", status (decimal), request-sig, kid, ts, body-hash (spec 01 section 5). */
export function responseSigningString(status: number, requestSig: string, kid: string, ts: number, body: Uint8Array): string {
  return [
    "mcp-jack/v1/response",
    String(status),
    requestSig,
    kid,
    String(ts),
    bodyHash(body),
  ].join("\n");
}

/** RotateProofString: the five-line rotate proof string "mcp-jack/v1/rotate", aud, old kid, new kid, ts (spec 03 section 3.1). */
export function rotateProofString(aud: string, oldKid: string, newKid: string, ts: number): string {
  return ["mcp-jack/v1/rotate", aud, oldKid, newKid, String(ts)].join("\n");
}

/** EnrollProofString: the five-line enrollment proof string "mcp-jack/v1/enroll", aud, new kid, name, ts (spec 03 section 3.2). */
export function enrollProofString(aud: string, newKid: string, name: string, ts: number): string {
  return ["mcp-jack/v1/enroll", aud, newKid, name, String(ts)].join("\n");
}

/** The fixed Ed25519 PKCS#8 DER prefix; appending the 32-byte seed yields a valid private key. */
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/** The invite key pair of an invite code (spec 03 section 3.2). The code and this key are secrets: neither is ever sent. */
function inviteKey(code: string): { privateKey: KeyObject; publicKey: Uint8Array } {
  try {
    decodeBase64URLFixed(code, 32);
  } catch {
    throw new Error("jack: the invite code is not 32 bytes of canonical base64url");
  }
  const seed = createHash("sha256").update(["mcp-jack/v1/invite-key", code].join("\n")).digest();
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  // SPKI DER is a fixed header followed by the 32-byte raw key.
  const der = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  return { privateKey, publicKey: new Uint8Array(der.subarray(der.length - 32)) };
}

/** The stored id of an invite code: the key id of its invite public key. */
export function inviteIdOf(code: string): string {
  return keyId(inviteKey(code).publicKey);
}

/** The arguments that prove an invite code for one enrollment. */
export interface EnrollProof {
  readonly inviteKey: string;
  readonly inviteProof: string;
}

/** Proves the invite code for one enrollment (spec 03 section 3.2); ts must be the ts of the signed request. */
export function enrollProof(code: string, aud: string, newKid: string, name: string, ts: number): EnrollProof {
  const key = inviteKey(code);
  const text = Buffer.from(enrollProofString(aud, newKid, name, ts), "utf8");
  return {
    inviteKey: encodeBase64URL(key.publicKey),
    inviteProof: encodeBase64URL(sign(null, text, key.privateKey)),
  };
}
