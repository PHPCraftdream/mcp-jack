/**
 * Encryption inside the signing transport: decides whether a request leaves
 * plain, encrypted or not at all, and opens the sessions it needs. The sessions
 * belong to one transport configuration object.
 */
import { JackError } from "../../core/errors.js";
import { isModernVersion } from "../../modern/values.js";
import { buildRequestMirrors } from "../../modern/request.js";
import { encryptionMode } from "../../enc1/mode.js";
import type { EncryptionMode } from "../../enc1/mode.js";
import type { HeaderPairs } from "../../enc1/plaintext.js";
import { RequestChannel, exemptCall, innerHeaders, unencryptable } from "./channel.js";
import { ClientSessions } from "./sessions.js";
import type { SendOpen } from "./sessions.js";

const stores = new WeakMap<object, { readonly mode: EncryptionMode; readonly sessions: ClientSessions }>();

/** The session store of a configuration object; undefined when encryption is off. Throws for an unknown mode. */
export function sessionsOf(config: { readonly encryption?: EncryptionMode }): { readonly mode: EncryptionMode; readonly sessions: ClientSessions } | undefined {
  const mode = encryptionMode(config.encryption, "jack client: encryption");
  if (mode === "off") return undefined;
  let store = stores.get(config);
  if (store === undefined || store.mode !== mode) stores.set(config, (store = { mode, sessions: new ClientSessions(mode) }));
  return store;
}

export interface Outbound {
  readonly method: string;
  readonly url: URL;
  readonly headers: Headers;
  /** The headers exactly as the caller passed them, when it did. */
  readonly rawHeaders: unknown;
  readonly body: Uint8Array;
}

/**
 * The sealed form of `request`, or undefined when it goes out in the clear.
 * Everything that refuses does so before the caller's key signs anything.
 */
export async function sealOutbound(
  store: { readonly mode: EncryptionMode; readonly sessions: ClientSessions },
  request: Outbound,
  who: { readonly aud: string; readonly kid: string },
  send: SendOpen,
  signal: AbortSignal | null | undefined,
): Promise<RequestChannel | undefined> {
  if (exemptCall(request.method, request.body)) return undefined;
  if (request.method !== "POST") {
    if (store.mode === "required" || store.sessions.opened) throw unencryptable(`${request.method} carries no encrypted body`);
    return undefined;
  }
  let inner: HeaderPairs | undefined;
  let refusal: JackError | undefined;
  try {
    inner = innerHeaders(request.headers, request.rawHeaders);
  } catch (error) {
    if (!(error instanceof JackError) || store.mode === "required") throw error;
    refusal = error;
  }
  const endpoint = new URL(request.url.href);
  endpoint.hash = "";
  const lease = await store.sessions.lease({ ...who, endpoint: endpoint.href, send, signal });
  if (lease === undefined) return undefined;
  if (inner === undefined) throw refusal as JackError;
  return RequestChannel.seal(lease, request.method, request.url.pathname + request.url.search, inner, request.body);
}

/**
 * The opening call in the era of the request that needs it (07 section 6 form).
 * The caller's other outer headers go with it, because a proxy may need them;
 * `Content-*`, `Jack-*` and `Mcp-*` are the call's own (section 3.1).
 */
export function openRequest(headers: Headers, args: { readonly public_key: string; readonly suite: string }): { body: Uint8Array; headers: Headers } {
  const version = headers.get("mcp-protocol-version");
  const params: { [name: string]: unknown } = { name: "jack.session.open", arguments: args };
  const out = new Headers();
  for (const [name, value] of headers) {
    if (!name.startsWith("content-") && !name.startsWith("jack-") && !name.startsWith("mcp-")) out.append(name, value);
  }
  out.set("content-type", "application/json");
  if (!out.has("accept")) out.set("accept", "application/json, text/event-stream");
  if (version !== null && !isModernVersion(version)) out.set("mcp-protocol-version", version);
  if (version !== null && isModernVersion(version)) {
    const mirrors = buildRequestMirrors({ version, method: "tools/call", params: { name: "jack.session.open" } });
    params["_meta"] = mirrors.meta;
    for (const [name, value] of mirrors.headers) out.set(name, value);
  }
  return { body: new TextEncoder().encode(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params })), headers: out };
}
