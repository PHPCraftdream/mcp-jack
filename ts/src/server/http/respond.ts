/** The bytes jackFetchHandler puts on the wire: unsigned errors, signed answers (both profiles) and stream keys. */
import { sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { formatResponseAuth } from "../../core/auth-header.js";
import { encodeBase64URL, keyId } from "../../core/encoding.js";
import { validatePublicKey, verify as verifyEd25519 } from "../../core/ed25519.js";
import { responseSigningString } from "../../core/signing.js";
import { SIGNED_PLAINTEXT } from "../../enc1/hooks.js";
import { envelopeBodyText } from "../../modern/server.js";
import { ROTATION_MAX_TIMESTAMP } from "../../rotation/wire/record.js";
import type { RotationResponseAuthorization, RotationResponseKeyRequest } from "../../rotation/server/provider.js";
import type { StreamSigningKey } from "../../stream/signer.js";
import type { ResponseChannel } from "../encryption/gate.js";
import type { ResponseKeyProvider } from "./fetch.js";

/** Renders the rejection body of spec 01 section 4 (field order code,message like Go's structs). */
export function errorBody(code: string, message: string): Uint8Array {
  return new TextEncoder().encode(envelopeBodyText(code, message));
}

/**
 * Writes a Response with exactly the given headers and body. The Response
 * constructor throws for ANY body, even zero-length, on 204/205/304, so
 * those statuses (and empty bodies) get a null bodyInit.
 */
export function writeRaw(status: number, headers: Headers, body: Uint8Array, statusText = ""): Response {
  const out = new Headers(headers);
  out.delete("content-length");
  out.set("content-length", String(body.length));
  const bodyInit = status === 204 || status === 205 || status === 304 || body.length === 0 ? null : body;
  return new Response(bodyInit, { status, statusText, headers: out });
}

/** Writes an unsigned JSON error for requests that never reached authentication. */
export function writeError(status: number, code: string, message: string): Response {
  const headers = new Headers();
  headers.set("content-type", "application/json");
  return writeRaw(status, headers, errorBody(code, message));
}

/** The response-signing profile of one handler: exactly one of `rotation` and `priv` is set. */
export interface ResponseSigning {
  readonly rotation: ResponseKeyProvider | undefined;
  readonly priv: KeyObject | undefined;
  readonly kid: string;
  readonly clock: () => number;
}

export class Responder {
  readonly #signing: ResponseSigning;

  constructor(signing: ResponseSigning) {
    this.#signing = signing;
  }

  /**
   * Signs the response over its status, the request signature and the exact
   * body bytes that can be transmitted (spec 01 section 5). Fetch forbids
   * response bodies for 204/205/304, so normalize before static signing or
   * rotation authorization can observe the bytes. With a `channel` the body is
   * encrypted here, so the signature covers the envelope. The static profile
   * uses the INJECTED verifier clock; rotation uses its selected signer,
   * fresh-sample timestamp and final gate otherwise.
   */
  signed(status: number, headers: Headers, body: Uint8Array, requestSig: string, tool: string,
    channel: ResponseChannel | undefined, statusText = ""): Response {
    let transmitted = status === 204 || status === 205 || status === 304 ? new Uint8Array(0) : body;
    const plaintext = transmitted;
    if (channel !== undefined) {
      const sealed = channel.seal(status, headers, transmitted);
      if (sealed === undefined) {
        const replacement = new Headers();
        replacement.set("content-type", "application/json");
        return this.signed(500, replacement, errorBody("internal_error", "internal error"), requestSig, tool, channel);
      }
      transmitted = sealed;
    }
    const { rotation, priv, kid, clock } = this.#signing;
    // An unsigned refusal of an opened envelope carries no body: nothing leaves in the clear.
    const refuse = (): Response =>
      channel === undefined
        ? writeError(503, "rotation_state_unavailable", "response authorization unavailable")
        : writeRaw(503, new Headers(), new Uint8Array(0));
    if (rotation !== undefined) {
      return authorized(rotation, status, headers, transmitted, channel === undefined ? undefined : plaintext,
        requestSig, tool, statusText, refuse);
    }
    if (priv === undefined) {
      // Unreachable: the rotation profile owns every response when configured;
      // kept defensive like the zero-value checks of the Go adapter.
      return writeError(500, "internal_error", "internal error");
    }
    const now = clock();
    const signing = responseSigningString(status, requestSig, kid, now, transmitted);
    const sig = sign(null, Buffer.from(signing, "utf-8"), priv);
    headers.set("jack-auth", formatResponseAuth({ kid, ts: now, sig: encodeBase64URL(sig) }));
    return writeRaw(status, headers, transmitted, statusText);
  }
}

// Rotation profile (Go writeAuthorized): the signer is selected and the
// serving lease taken BEFORE the signature is computed; the one-shot final
// gate re-samples the clock and re-selects the signer, and any mismatch
// discards the computed signature. Every failure — authorization, signer
// callback, final gate — answers the same UNSIGNED 503: no retry, no other
// key, no unsigned answer that could pass for a signed success. The lease is
// held until the response is built (upstream bodies are buffered before
// signing, so no lock or lease logic ever blocks on network I/O).
function authorized(provider: ResponseKeyProvider, status: number, headers: Headers, body: Uint8Array, plaintext: Uint8Array | undefined,
  requestSig: string, tool: string, statusText: string, refuse: () => Response): Response {
  let authorization: RotationResponseAuthorization;
  try {
    const request: RotationResponseKeyRequest = { status, tool, requestSignature: requestSig, body,
      ...(plaintext === undefined ? {} : { [SIGNED_PLAINTEXT]: plaintext }) };
    authorization = provider.authorizeResponse(request);
  } catch {
    return refuse();
  }
  try {
    const signer = authorization.signer;
    const publicKey = signer.publicKey();
    // Authorization shape and pinned identity are re-checked here exactly
    // like Go authorizeResponse/responsePublicKey; provider details never leak.
    if (!Number.isSafeInteger(authorization.timestamp) || authorization.timestamp < 0 || authorization.timestamp > ROTATION_MAX_TIMESTAMP ||
      publicKey.length !== 32 || validatePublicKey(publicKey) !== null) {
      return refuse();
    }
    const responseKid = keyId(publicKey);
    const message = Buffer.from(responseSigningString(status, requestSig, responseKid, authorization.timestamp, body), "utf-8");
    const supplied = signer.sign(message);
    // Provider callback output is never trusted: length plus an independent
    // verification against the pinned identity (Go responseSignature).
    if (!(supplied instanceof Uint8Array) || supplied.length !== 64 || !verifyEd25519(publicKey, message, supplied)) {
      return refuse();
    }
    authorization.final();
    headers.set("jack-auth", formatResponseAuth({ kid: responseKid, ts: authorization.timestamp, sig: encodeBase64URL(supplied) }));
    return writeRaw(status, headers, body, statusText);
  } catch {
    return refuse();
  } finally {
    authorization.release();
  }
}

// Spec 05 3.1: the static profile signs a stream with the static server key
// and the raw public key bytes kept next to kid. The signer re-verifies every
// signature against that key, so this callback is never trusted either.
export function staticStreamKey(key: KeyObject, publicKey: Uint8Array): StreamSigningKey {
  return {
    sign: (message: Uint8Array): Uint8Array => new Uint8Array(sign(null, Buffer.from(message), key)),
    publicKey: (): Uint8Array => publicKey,
  };
}

// Spec 05 3.1/5.1: the rotation profile opens a stream through the same
// pipeline and checks as `authorized`. The open header is the response
// gate's only consumer, so final() runs before any stream byte. The stream
// releases the lease when it closes, so the store cannot be marked clean
// while a frame can still be signed; every failure releases it here and is
// the same undefined, which becomes the one unsigned 503.
export function openRotationStream(provider: ResponseKeyProvider, tool: string, requestSig: string): { readonly key: StreamSigningKey; readonly openerTs: number; readonly release: () => void } | undefined {
  let authorization: RotationResponseAuthorization;
  try {
    authorization = provider.authorizeResponse({ status: 200, tool, requestSignature: requestSig, body: new Uint8Array(0) });
  } catch {
    return undefined;
  }
  let opened = false;
  try {
    const signer = authorization.signer;
    const publicKey = signer.publicKey();
    // Authorization shape and pinned identity are re-checked exactly like
    // `authorized`; provider details never leak into a stream.
    if (!Number.isSafeInteger(authorization.timestamp) || authorization.timestamp < 0 || authorization.timestamp > ROTATION_MAX_TIMESTAMP ||
      publicKey.length !== 32 || validatePublicKey(publicKey) !== null) {
      return undefined;
    }
    const key: StreamSigningKey = {
      sign: (message: Uint8Array): Uint8Array => signer.sign(message),
      publicKey: (): Uint8Array => signer.publicKey(),
    };
    authorization.final();
    opened = true;
    return { key, openerTs: authorization.timestamp, release: () => authorization.release() };
  } catch {
    return undefined;
  } finally {
    if (!opened) authorization.release();
  }
}
