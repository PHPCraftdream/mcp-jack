/** One signed tools/call and the answer checks of spec/07-commands.md section 6. */
import { randomNonce, signRequest, verifyResponse } from "../../client/signing/auth.js";
import { RequestChannel } from "../../client/encryption/channel.js";
import { ClientSessions } from "../../client/encryption/sessions.js";
import type { SessionLease } from "../../client/encryption/sessions.js";
import { REDIRECT_STATUSES } from "../../client/transport/transport.js";
import { ENCRYPTED_CONTENT_TYPE, RESPONSE_OVERHEAD_BYTES } from "../../enc1/codec.js";
import { TOOL_ENROLL } from "../../server/verify.js";
import { parseRequestAuth } from "../../core/auth-header.js";
import { keyId } from "../../core/encoding.js";
import type { RawJsonNode } from "../../core/json-raw.js";
import { buildRequestMirrors } from "../../modern/request.js";
import { MODERN_MIN } from "../../modern/values.js";
import { parseStrict } from "../files/documents.js";
import type { Connection } from "../files/connection.js";
import { CommandError } from "../messages.js";
import { compactJson } from "../output.js";
import type { Json } from "../output.js";
import { MAX_RESPONSE_BYTES, post } from "./exchange.js";
import type { Reply } from "./exchange.js";

const LEGACY_VERSION = "2025-11-25";
// Objects and arrays of an answer; the outer object is level 1.
const MAX_ANSWER_LEVELS = 64;

export interface Sent {
  readonly reply: Reply;
  readonly requestSig: string;
  /** Set when the request left encrypted. */
  readonly channel: RequestChannel | undefined;
}

export function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}

/** The body and MCP headers of one tools/call in the form of 07 section 6. */
function toolCall(connection: Connection, tool: string, args: { readonly [name: string]: Json }): { body: Buffer; headers: Record<string, string> } {
  const params: { [name: string]: Json } = { name: tool, arguments: args };
  let headers: Record<string, string> = { "MCP-Protocol-Version": LEGACY_VERSION };
  if (connection.modern) {
    const mirrors = buildRequestMirrors({ version: MODERN_MIN, method: "tools/call", params: { name: tool } });
    params["_meta"] = mirrors.meta;
    headers = Object.fromEntries(mirrors.headers);
  }
  return { body: Buffer.from(compactJson({ jsonrpc: "2.0", id: 1, method: "tools/call", params }, true), "utf8"), headers };
}

const CONTENT: Readonly<Record<string, string>> = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };

/** One signed POST within the time the call has left. */
async function signedPost(connection: Connection, headers: Readonly<Record<string, string>>, body: Uint8Array, now: number,
  deadline: number, maxBytes?: number): Promise<{ reply: Reply; requestSig: string }> {
  const url = new URL(connection.endpoint);
  const target = url.pathname + url.search;
  const signature = signRequest(connection.signer, connection.aud, "POST", target, body, randomNonce(), now);
  const left = Math.max(1, Math.ceil(deadline - performance.now()));
  const reply = await post(url, target, { ...headers, "Jack-Auth": signature }, body, left, maxBytes);
  return { reply, requestSig: parseRequestAuth([signature]).sig };
}

/** The one opening request of a command; undefined when an `optional` command goes on unencrypted. */
async function openSession(connection: Connection, deadline: number): Promise<{ lease: SessionLease; close: () => void } | undefined> {
  const sessions = new ClientSessions(connection.encryption);
  try {
    const lease = await sessions.lease({ aud: connection.aud, kid: connection.signer.kid(), endpoint: connection.endpoint, serverKid: keyId(connection.serverKey),
      send: async (args) => {
        const call = toolCall(connection, "jack.session.open", args);
        const { reply, requestSig } = await signedPost(connection, { ...CONTENT, ...call.headers }, call.body, unixNow(), deadline);
        const { status, answer } = reply;
        if (status === undefined || answer === undefined || REDIRECT_STATUSES.has(status)) throw new CommandError("remote");
        verifyResponse(connection.serverKey, status, headerValues(answer.rawHeaders, "jack-auth"), requestSig, answer.body, unixNow(), 0);
        return { status, body: answer.body, requestSig };
      } });
    return lease === undefined ? undefined : { lease, close: () => sessions.close() };
  } catch {
    // Every failure of the opening ends the command; its own request is not sent.
    sessions.close();
    throw new CommandError("remote");
  }
}

export async function send(connection: Connection, tool: string, args: { readonly [name: string]: Json }, now = unixNow()): Promise<Sent> {
  const deadline = performance.now() + connection.timeoutMs;
  const call = toolCall(connection, tool, args);
  // Enrollment is always unencrypted: an unregistered key cannot open a session.
  const session = connection.encryption === "off" || tool === TOOL_ENROLL ? undefined : await openSession(connection, deadline);
  if (session === undefined) {
    return { ...(await signedPost(connection, { ...CONTENT, ...call.headers }, call.body, now, deadline)), channel: undefined };
  }
  try {
    const url = new URL(connection.endpoint);
    const inner = Object.entries(call.headers).map(([name, value]): [string, string] => [name.toLowerCase(), value]);
    const channel = RequestChannel.seal(session.lease, "POST", url.pathname + url.search, inner, call.body);
    const headers = { "Content-Type": ENCRYPTED_CONTENT_TYPE, Accept: CONTENT["Accept"] as string };
    return { ...(await signedPost(connection, headers, channel.envelope, now, deadline, MAX_RESPONSE_BYTES + RESPONSE_OVERHEAD_BYTES)), channel };
  } finally {
    session.close();
  }
}

/** The decrypted answer: the header lines of `H` replace the outer MCP headers and content type. */
function decrypted(channel: RequestChannel, requestSig: string, status: number, rawHeaders: readonly string[],
  body: Uint8Array): { rawHeaders: readonly string[]; body: Uint8Array } {
  const outer: [string, string][] = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) outer.push([rawHeaders[i] as string, rawHeaders[i + 1] as string]);
  const headers = new Headers();
  for (const [name, value] of outer) {
    if (name.toLowerCase() === "content-type") headers.append(name, value);
  }
  const opened = channel.open(requestSig, status, headers, body);
  if (opened.body === body) return { rawHeaders, body };
  const merged: string[] = [];
  for (const [name, value] of outer) {
    const lower = name.toLowerCase();
    if (!lower.startsWith("mcp-") && lower !== "content-type") merged.push(name, value);
  }
  for (const [name, value] of opened.headers) merged.push(name, value);
  return { rawHeaders: merged, body: opened.body };
}

function headerValues(rawHeaders: readonly string[], name: string): string[] {
  const values: string[] = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if ((rawHeaders[i] as string).toLowerCase() === name) values.push(rawHeaders[i + 1] as string);
  }
  return values;
}

const JSON_MEDIA_TYPE = /^[ \t]*application\/json[ \t]*(;[ \t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+=([!#$%&'*+.^_`|~0-9A-Za-z-]+|"([^"\\]|\\.)*")[ \t]*)?)*$/i;

/** The verified, and where encrypted decrypted, `structuredContent` of the one answer. */
export function structuredContent(connection: Connection, sent: Sent): ReadonlyMap<string, RawJsonNode> {
  const { status, answer: received } = sent.reply;
  if (status === undefined || received === undefined || REDIRECT_STATUSES.has(status)) throw new CommandError("remote");
  let answer: { readonly rawHeaders: readonly string[]; readonly body: Uint8Array } = received;
  try {
    try {
      verifyResponse(connection.serverKey, status, headerValues(received.rawHeaders, "jack-auth"), sent.requestSig, received.body, unixNow(), 0);
      if (sent.channel !== undefined) answer = decrypted(sent.channel, sent.requestSig, status, received.rawHeaders, received.body);
    } catch {
      throw new CommandError("remote");
    }
    if (answer.body.length > MAX_RESPONSE_BYTES) throw new CommandError("remote");
    if (status !== 200) throw new CommandError("status", status);
    const types = headerValues(answer.rawHeaders, "content-type");
    const versions = headerValues(answer.rawHeaders, "mcp-protocol-version");
    if (headerValues(answer.rawHeaders, "content-encoding").length !== 0 || types.length !== 1 || !JSON_MEDIA_TYPE.test(types[0] as string) ||
      versions.length > 1 || (versions.length === 1 && versions[0] !== (connection.modern ? MODERN_MIN : LEGACY_VERSION))) {
      throw new CommandError("protocol");
    }
    let root: RawJsonNode;
    try {
      root = parseStrict(answer.body, MAX_ANSWER_LEVELS);
    } catch {
      throw new CommandError("remote");
    }
    const message = root.members;
    const result = message?.get("result")?.members;
    const isError = result?.get("isError");
    const structured = result?.get("structuredContent")?.members;
    if (message === undefined || message.get("jsonrpc")?.value !== "2.0" || message.get("id")?.text !== "1" ||
      message.has("error") || (isError !== undefined && isError.value !== false) || structured === undefined) {
      throw new CommandError("remote");
    }
    return structured;
  } finally {
    answer.body.fill(0);
    sent.channel?.close();
  }
}

export async function call(connection: Connection, tool: string, args: { readonly [name: string]: Json }): Promise<ReadonlyMap<string, RawJsonNode>> {
  return structuredContent(connection, await send(connection, tool, args));
}
