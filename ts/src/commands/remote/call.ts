/** One signed tools/call and the answer checks of spec/07-commands.md section 6. */
import { randomNonce, signRequest, verifyResponse } from "../../client/signing/auth.js";
import { REDIRECT_STATUSES } from "../../client/transport/transport.js";
import { parseRequestAuth } from "../../core/auth-header.js";
import type { RawJsonNode } from "../../core/json-raw.js";
import { buildRequestMirrors } from "../../modern/request.js";
import { MODERN_MIN } from "../../modern/values.js";
import { parseStrict } from "../files/documents.js";
import type { Connection } from "../files/connection.js";
import { CommandError } from "../messages.js";
import { compactJson } from "../output.js";
import type { Json } from "../output.js";
import { post } from "./exchange.js";
import type { Reply } from "./exchange.js";

const LEGACY_VERSION = "2025-11-25";
// Objects and arrays of an answer; the outer object is level 1.
const MAX_ANSWER_LEVELS = 64;

export interface Sent {
  readonly reply: Reply;
  readonly requestSig: string;
}

export function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}

export async function send(connection: Connection, tool: string, args: { readonly [name: string]: Json }, now = unixNow()): Promise<Sent> {
  const params: { [name: string]: Json } = { name: tool, arguments: args };
  let headers: Record<string, string> = { "MCP-Protocol-Version": LEGACY_VERSION };
  if (connection.modern) {
    const mirrors = buildRequestMirrors({ version: MODERN_MIN, method: "tools/call", params: { name: tool } });
    params["_meta"] = mirrors.meta;
    headers = Object.fromEntries(mirrors.headers);
  }
  const body = Buffer.from(compactJson({ jsonrpc: "2.0", id: 1, method: "tools/call", params }, true), "utf8");
  const url = new URL(connection.endpoint);
  const target = url.pathname + url.search;
  const signature = signRequest(connection.signer, connection.aud, "POST", target, body, randomNonce(), now);
  const reply = await post(url, target, { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
    ...headers, "Jack-Auth": signature }, body, connection.timeoutMs);
  return { reply, requestSig: parseRequestAuth([signature]).sig };
}

function headerValues(rawHeaders: readonly string[], name: string): string[] {
  const values: string[] = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if ((rawHeaders[i] as string).toLowerCase() === name) values.push(rawHeaders[i + 1] as string);
  }
  return values;
}

const JSON_MEDIA_TYPE = /^[ \t]*application\/json[ \t]*(;[ \t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+=([!#$%&'*+.^_`|~0-9A-Za-z-]+|"([^"\\]|\\.)*")[ \t]*)?)*$/i;

/** The verified `structuredContent` of the one answer. */
export function structuredContent(connection: Connection, sent: Sent): ReadonlyMap<string, RawJsonNode> {
  const { status, answer } = sent.reply;
  if (status === undefined || answer === undefined || REDIRECT_STATUSES.has(status)) throw new CommandError("remote");
  try {
    try {
      verifyResponse(connection.serverKey, status, headerValues(answer.rawHeaders, "jack-auth"), sent.requestSig, answer.body, unixNow(), 0);
    } catch {
      throw new CommandError("remote");
    }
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
      message.has("error") || message.has("method") || (isError !== undefined && isError.value !== false) || structured === undefined) {
      throw new CommandError("remote");
    }
    return structured;
  } finally {
    answer.body.fill(0);
  }
}

export async function call(connection: Connection, tool: string, args: { readonly [name: string]: Json }): Promise<ReadonlyMap<string, RawJsonNode>> {
  return structuredContent(connection, await send(connection, tool, args));
}
