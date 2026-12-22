/** The enrollment proof check shared by the verifier and the native tools (spec 03 section 3.2; Go server/internal/invite). */
import { BadBase64UrlError, decodeBase64URLFixed, keyId } from "../../core/encoding.js";
import { verify } from "../../core/ed25519.js";
import type { RawJsonNode } from "../../core/json-raw.js";
import { enrollProofString } from "../../core/signing.js";

/** The invite part of the jack.enroll arguments. */
export interface InviteProof {
  /** The id of the invite the submitted key names. */
  readonly inviteId: string;
  /** Whether the proof was made for this audience, key and time. */
  verifies(aud: string, kid: string, ts: number): boolean;
}

/** Reads the proof; checks the encodings only, so the caller can look the invite up before verifies(). */
export function parseInviteProof(args: ReadonlyMap<string, RawJsonNode>): InviteProof | undefined {
  const name = args.get("name")?.value;
  const key = bytesOf(args.get("invite_key")?.value, 32);
  const signature = bytesOf(args.get("invite_proof")?.value, 64);
  if (typeof name !== "string" || key === undefined || signature === undefined) return undefined;
  return {
    inviteId: keyId(key),
    verifies: (aud, kid, ts) => verify(key, new TextEncoder().encode(enrollProofString(aud, kid, name, ts)), signature),
  };
}

function bytesOf(value: unknown, length: number): Uint8Array | undefined {
  if (typeof value !== "string") return undefined;
  try {
    return decodeBase64URLFixed(value, length);
  } catch (err) {
    if (err instanceof BadBase64UrlError) return undefined;
    throw err;
  }
}
