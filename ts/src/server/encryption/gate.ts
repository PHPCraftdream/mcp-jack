/**
 * Server side of enc1: the processing order of spec/candidate/session-encryption.md
 * section 6, `jack.session.open` (section 3) and the encryption of every answer.
 * The verifier calls `admit` once, after authentication, so an envelope costs one
 * signature check and one nonce.
 */
import { randomBytes } from "node:crypto";
import { decodeBase64URLFixed, encodeBase64URL } from "../../core/encoding.js";
import { Code, JackError } from "../../core/errors.js";
import { parseJsonRaw } from "../../core/json-raw.js";
import {
  ENCRYPTED_CONTENT_TYPE, ID_BYTES, KEY_BYTES, REQUEST_MIN_BYTES, SUITE, deriveKeys, isRequestEnvelope,
  openRequest, requestSessionId, sealFrame, sealResponse, streamKey, x25519PublicKey,
} from "../../enc1/codec.js";
import type { FrameSealer } from "../../enc1/hooks.js";
import type { EncryptionMode } from "../../enc1/mode.js";
import { decodePlaintext, encodePlaintext, innerName } from "../../enc1/plaintext.js";
import type { HeaderPairs } from "../../enc1/plaintext.js";
import { classifyBody } from "../internal/body.js";
import type { NativeCall, NativeResult, NativeTools, VerifyRequest } from "../verify.js";
import { SessionTable } from "./table.js";
import type { EncryptionLimits } from "./table.js";

export const TOOL_SESSION_OPEN = "jack.session.open";

/** What the verifier does with one authenticated request. */
export type Admission =
  | { readonly status: number; readonly code: string; readonly message: string }
  | { readonly request: VerifyRequest };

/** The encryption half of the answers to one opened envelope. */
export class ResponseChannel {
  readonly #s2c: Buffer;
  readonly #sid: Uint8Array;
  readonly #requestSig: Uint8Array;
  /** The decrypted request body and header view. */
  readonly body: Uint8Array;
  readonly headers: HeaderPairs;

  constructor(s2c: Buffer, sid: Uint8Array, requestSig: string, body: Uint8Array, headers: HeaderPairs) {
    this.#s2c = s2c;
    this.#sid = new Uint8Array(sid);
    this.#requestSig = decodeBase64URLFixed(requestSig, 64);
    this.body = body;
    this.headers = headers;
  }

  /**
   * Replaces `mcp-*` and `content-type` of `headers` and returns the bytes to
   * sign; undefined when the headers cannot be carried.
   */
  seal(status: number, headers: Headers, body: Uint8Array): Uint8Array | undefined {
    const inner: [string, string][] = [];
    for (const [name, value] of headers) {
      if (name.startsWith("mcp-") || (name === "content-type" && body.length > 0)) inner.push([name, value]);
    }
    for (const [name] of inner) headers.delete(name);
    headers.delete("content-type");
    // These statuses cannot carry a body; their headers must not travel outside either.
    if (status === 204 || status === 205 || status === 304 || (body.length === 0 && inner.length === 0)) return new Uint8Array(0);
    const plaintext = encodePlaintext(inner, body, "response");
    if (plaintext === undefined) return undefined;
    headers.set("content-type", ENCRYPTED_CONTENT_TYPE);
    try {
      return sealResponse({ s2c: this.#s2c, sid: this.#sid, requestSig: this.#requestSig, status }, randomBytes(ID_BYTES), plaintext);
    } finally {
      plaintext.fill(0);
    }
  }

  /** The sealer of one stream; it stays usable after `close`. */
  frames(streamSid: string): FrameSealer {
    const key = streamKey(this.#s2c, this.#requestSig, decodeBase64URLFixed(streamSid, ID_BYTES));
    let next = 0;
    let closed = false;
    return {
      seal: (seq, data) => {
        // The nonce is the sequence number: it is never used twice under one key.
        if (closed || seq < next) throw new Error("server: stream encryption sequence reused");
        next = seq + 1;
        return sealFrame(key, seq, Buffer.from(data, "utf8"));
      },
      close: () => {
        closed = true;
        key.fill(0);
      },
    };
  }

  close(): void {
    this.#s2c.fill(0);
  }
}

/** One per handler. */
export class ServerEncryption {
  readonly mode: EncryptionMode;
  readonly #table: SessionTable;

  constructor(mode: EncryptionMode, limits: EncryptionLimits | undefined) {
    this.mode = mode;
    this.#table = new SessionTable(limits);
  }

  /** `outer` are the received header instances of the request. */
  gate(outer: HeaderPairs): RequestGate {
    return new RequestGate(this.mode, this.#table, outer);
  }
}

/** One per request. */
export class RequestGate implements NativeTools {
  readonly #mode: EncryptionMode;
  readonly #table: SessionTable;
  readonly #outer: HeaderPairs;
  #requestSig = "";
  /** Set once an envelope was opened: from then on no answer may leave in the clear. */
  channel: ResponseChannel | undefined;

  constructor(mode: EncryptionMode, table: SessionTable, outer: HeaderPairs) {
    this.#mode = mode;
    this.#table = table;
    this.#outer = outer;
  }

  /** undefined lets a plain request continue unchanged. */
  admit(request: VerifyRequest, kid: string, requestSig: string, now: number): Admission | undefined {
    this.#requestSig = requestSig;
    const body = request.body;
    if (!isRequestEnvelope(body)) {
      if (this.#mode !== "required" || exempt(request)) return undefined;
      return { status: 403, code: Code.ENCRYPTION_REQUIRED, message: "the request must be encrypted" };
    }
    if (request.method !== "POST" || body.length < REQUEST_MIN_BYTES) {
      return { status: 400, code: Code.INVALID_REQUEST, message: "the encrypted request is malformed" };
    }
    const sid = requestSessionId(body);
    const keys = this.#table.keys(encodeBase64URL(sid), kid, now);
    if (keys === undefined) {
      return { status: 409, code: Code.ENCRYPTION_SESSION_UNKNOWN, message: "the encryption session is unknown" };
    }
    const plaintext = openRequest({ c2s: keys.c2s, sid, method: request.method, target: request.target }, body);
    keys.c2s.fill(0);
    const message = plaintext === undefined ? undefined : decodePlaintext(plaintext, "request");
    if (message === undefined) {
      keys.s2c.fill(0);
      return { status: 400, code: Code.DECRYPTION_FAILED, message: "the request does not decrypt" };
    }
    // Outer Mcp-* headers are not signed: only H speaks.
    const headers: [string, string][] = [];
    for (const [name, value] of this.#outer) {
      const lower = name.toLowerCase();
      if (!lower.startsWith("mcp-") && lower !== "content-type" && lower !== "content-length") headers.push([name, value]);
    }
    headers.push(["content-type", "application/json"]);
    for (const [name, value] of message.headers) if (innerName(name, "request")) headers.push([name, value]);
    this.channel = new ResponseChannel(keys.s2c, sid, requestSig, message.body, headers);
    return { request: { ...request, body: message.body, headers } };
  }

  /** `jack.session.open`; undefined inside an envelope, where the call is denied. */
  get tools(): NativeTools | undefined {
    return this.channel === undefined ? this : undefined;
  }

  call(c: NativeCall): NativeResult {
    const clientPublic = openArguments(c.arguments);
    const seed = randomBytes(KEY_BYTES);
    try {
      const serverPublic = x25519PublicKey(seed);
      const sid = randomBytes(ID_BYTES);
      const keys = deriveKeys(seed, clientPublic,
        { aud: c.aud, clientKid: c.kid, requestSig: this.#requestSig, clientPublic, serverPublic, sid });
      if (keys === undefined) throw new JackError(400, Code.KEY_REJECTED, "the public key is not acceptable");
      const id = encodeBase64URL(sid);
      if (!this.#table.add(id, c.caller?.name ?? c.kid, c.kid, keys, c.now)) {
        throw new JackError(429, Code.SESSION_LIMIT_EXCEEDED, "too many encryption sessions");
      }
      return { structured: { suite: SUITE, sid: id, public_key: encodeBase64URL(serverPublic), expires_in: this.#table.lifetimeSeconds } };
    } finally {
      seed.fill(0);
    }
  }
}

/** The two calls a `required` server answers unencrypted (section 5.3). */
function exempt(request: VerifyRequest): boolean {
  if (request.method !== "POST") return false;
  const message = classifyBody(request.body);
  return message?.method === "tools/call" && (message.tool === TOOL_SESSION_OPEN || message.tool === "jack.enroll");
}

function openArguments(raw: string | undefined): Uint8Array {
  const invalid = new JackError(400, Code.INVALID_PARAMS, "an argument is missing, mistyped or out of range");
  if (raw === undefined) throw invalid;
  try {
    const members = parseJsonRaw(raw).source.members;
    const publicKey = members?.get("public_key")?.value;
    if (members?.get("suite")?.value !== SUITE || typeof publicKey !== "string") throw invalid;
    return decodeBase64URLFixed(publicKey, KEY_BYTES);
  } catch {
    throw invalid;
  }
}
