/**
 * One encrypted request and the reading of its answer: verify first (the
 * caller), then decrypt, then parse (spec/candidate/session-encryption.md
 * sections 4 and 6).
 */
import { randomBytes } from "node:crypto";
import { decodeBase64URLFixed } from "../../core/encoding.js";
import { Code, JackError } from "../../core/errors.js";
import { ENCRYPTED_CONTENT_TYPE, ID_BYTES, SUITE, isResponseEnvelope, openFrame, openResponse, sealRequest, streamKey } from "../../enc1/codec.js";
import type { FrameOpener } from "../../enc1/hooks.js";
import { decodePlaintext, encodePlaintext } from "../../enc1/plaintext.js";
import type { HeaderPairs } from "../../enc1/plaintext.js";
import { validName } from "../../core/syntax.js";
import { classifyBody } from "../../server/internal/body.js";
import { parseErrorBody } from "../errors.js";
import type { SessionLease } from "./sessions.js";

/** A request this client cannot encrypt, refused before it is signed or sent. */
export function unencryptable(reason: string): JackError {
  return new JackError(0, Code.ENCRYPTION_REQUIRED, `jack client: the request cannot be encrypted: ${reason}`);
}

/** The two calls of section 5.3, read from the bytes about to be signed, never from a caller's hint. */
export function exemptCall(method: string, body: Uint8Array): boolean {
  if (method !== "POST") return false;
  const message = classifyBody(body);
  return message?.method === "tools/call" && isExemptCall(message.tool, body);
}

const ENROLLMENT_BYTES: { readonly [name: string]: number } = { public_key: 32, invite_key: 32, invite_proof: 64 };
const OPENING_BYTES: { readonly [name: string]: number } = { public_key: 32 };

/**
 * Params that hold an opening (section 3.1) or an enrollment (03 section 3.2) and nothing else, so that no other
 * content can leave under their names.
 */
function isExemptCall(tool: string, body: Uint8Array): boolean {
  const enrolling = tool === "jack.enroll";
  if (!enrolling && tool !== "jack.session.open") return false;
  const message = JSON.parse(new TextDecoder().decode(body)) as { id?: unknown; params: { [name: string]: unknown } };
  if (Object.keys(message).length !== 4 || !Number.isSafeInteger(message.id) || (message.id as number) < 0) return false;
  const { params } = message;
  const args = params["arguments"] as { [name: string]: unknown } | null | undefined;
  if (typeof args !== "object" || args === null || Object.keys(args).length !== (enrolling ? 4 : 2)) return false;
  if (Object.keys(params).some((name) => name !== "name" && name !== "arguments" && name !== "_meta")) return false;
  if ("_meta" in params && !isModernMeta(params["_meta"])) return false;
  if (enrolling ? typeof args["name"] !== "string" || !validName(args["name"]) : args["suite"] !== SUITE) return false;
  try {
    for (const [name, size] of Object.entries(enrolling ? ENROLLMENT_BYTES : OPENING_BYTES)) decodeBase64URLFixed(args[name] as string, size);
    return true;
  } catch {
    return false;
  }
}

/**
 * Keeps of the `Mcp-*` headers only those that describe the exempt call itself: nothing else of the caller, an MCP
 * session id least of all, may be readable (section 5.3).
 */
export function keepExemptHeaders(headers: Headers, body: Uint8Array): void {
  const own: { readonly [name: string]: (value: string) => boolean } = {
    "mcp-method": (value) => value === "tools/call",
    "mcp-name": (value) => value === classifyBody(body)?.tool,
    "mcp-protocol-version": (value) => /^\d{4}-\d{2}-\d{2}$/.test(value),
  };
  for (const [name, value] of [...headers]) {
    if (name.startsWith("mcp-") && own[name]?.(value) !== true) headers.delete(name);
  }
}

/** The `_meta` object the SDK itself sends with a call. */
function isModernMeta(value: unknown): boolean {
  if (typeof value !== "object" || value === null || Object.keys(value).length !== 2) return false;
  const meta = value as { [name: string]: unknown };
  const version = meta["io.modelcontextprotocol/protocolVersion"];
  const capabilities = meta["io.modelcontextprotocol/clientCapabilities"];
  return typeof version === "string" && validName(version) && typeof capabilities === "object" && capabilities !== null &&
    !Array.isArray(capabilities) && Object.keys(capabilities).length === 0;
}

/** The `Mcp-*` headers that move into `H`; throws when they cannot be carried. */
export function innerHeaders(headers: Headers, raw?: unknown): HeaderPairs {
  // A Headers object has already merged repeats, so they are counted on what the caller passed.
  if (raw !== null && typeof raw === "object" && !(raw instanceof Headers)) {
    const names = Array.isArray(raw)
      ? (raw as readonly (readonly string[])[]).map((pair) => pair[0] ?? "")
      : Symbol.iterator in raw ? [] : Object.keys(raw);
    const seen = new Set<string>();
    for (const name of names) {
      const lower = name.toLowerCase();
      if (!lower.startsWith("mcp-")) continue;
      if (seen.has(lower)) throw unencryptable("an Mcp-* header is repeated");
      seen.add(lower);
    }
  }
  const inner: [string, string][] = [];
  for (const [name, value] of headers) {
    if (name.startsWith("mcp-")) inner.push([name, value]);
  }
  if (encodePlaintext(inner, new Uint8Array(0), "request") === undefined) throw unencryptable("an Mcp-* header cannot be carried");
  return inner;
}

/** Removes what must not travel outside an envelope and names the outer content type. */
export function outerHeaders(headers: Headers): Headers {
  const out = new Headers(headers);
  for (const [name] of headers) {
    if (name.startsWith("mcp-")) out.delete(name);
  }
  out.delete("content-length");
  out.set("content-type", ENCRYPTED_CONTENT_TYPE);
  return out;
}

/** Refusals of steps 1-4 of section 6, sent before the server has the session. */
const PLAIN_REFUSALS: ReadonlySet<string> = new Set([
  `400 ${Code.INVALID_REQUEST}`, `400 ${Code.DECRYPTION_FAILED}`,
  "503 durability_unavailable", "503 state_changed", "503 capacity_exhausted", "503 clock_unsafe",
]);

/** An answer as the caller of an unencrypted request would have seen it. */
export interface OpenedResponse {
  readonly headers: Headers;
  readonly body: Uint8Array;
  /** True for a signed, plain `encryption_session_unknown`: the request was not executed. */
  readonly sessionUnknown: boolean;
}

export class RequestChannel {
  /** The bytes to sign and send. */
  readonly envelope: Uint8Array;
  readonly #sid: Uint8Array;
  readonly #s2c: Buffer;
  readonly #discard: () => void;

  private constructor(envelope: Uint8Array, sid: Uint8Array, s2c: Buffer, discard: () => void) {
    this.envelope = envelope;
    this.#sid = sid;
    this.#s2c = s2c;
    this.#discard = discard;
  }

  /** Seals one request under a fresh message id and erases the sending key. */
  static seal(lease: SessionLease, method: string, target: string, headers: HeaderPairs, body: Uint8Array): RequestChannel {
    const plaintext = encodePlaintext(headers, body, "request");
    if (plaintext === undefined) throw unencryptable("an Mcp-* header cannot be carried");
    const envelope = sealRequest({ c2s: lease.keys.c2s, sid: lease.sid, method, target }, randomBytes(ID_BYTES), plaintext);
    plaintext.fill(0);
    lease.keys.c2s.fill(0);
    return new RequestChannel(envelope, lease.sid, lease.keys.s2c, lease.discard);
  }

  /** `body` is the verified body of the answer to the request signed as `requestSig`. */
  open(requestSig: string, status: number, headers: Headers, body: Uint8Array): OpenedResponse {
    const out = new Headers(headers);
    for (const [name] of headers) {
      if (name.startsWith("mcp-")) out.delete(name);
    }
    if (body.length === 0) return { headers: out, body, sessionUnknown: false };
    if (!isResponseEnvelope(body)) {
      const code = parseErrorBody(body).code;
      const unknown = status === 409 && code === Code.ENCRYPTION_SESSION_UNKNOWN;
      if (!unknown && !PLAIN_REFUSALS.has(`${status} ${code}`)) {
        throw new JackError(0, Code.ENCRYPTION_PLAINTEXT_RESPONSE, "jack client: the answer is not encrypted");
      }
      if (unknown) this.#discard();
      return { headers: out, body, sessionUnknown: unknown };
    }
    const plaintext = openResponse({ s2c: this.#s2c, sid: this.#sid, requestSig: decodeBase64URLFixed(requestSig, 64), status }, body);
    const message = plaintext === undefined ? undefined : decodePlaintext(plaintext, "response");
    if (message === undefined) {
      throw new JackError(0, Code.ENCRYPTION_BAD_RESPONSE, "jack client: the encrypted answer does not decrypt");
    }
    out.delete("content-type");
    out.delete("content-length");
    for (const [name, value] of message.headers) out.set(name, value);
    return { headers: out, body: message.body, sessionUnknown: false };
  }

  /** The decryption of one stream opened by the request signed as `requestSig`. */
  frames(requestSig: string): FrameOpener {
    const s2c = Buffer.from(this.#s2c);
    const sig = decodeBase64URLFixed(requestSig, 64);
    let key: Buffer | undefined;
    return {
      start: (sid) => {
        key = streamKey(s2c, sig, decodeBase64URLFixed(sid, ID_BYTES));
        s2c.fill(0);
      },
      open: (seq, data) => (key === undefined ? undefined : openFrame(key, seq, data)?.toString("utf8")),
      close: () => {
        s2c.fill(0);
        key?.fill(0);
        key = undefined;
      },
    };
  }

  close(): void {
    this.#s2c.fill(0);
  }
}
