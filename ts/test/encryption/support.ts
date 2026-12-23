/**
 * Shared wiring of the enc1 tests: a real SDK server over node:http whose
 * handler can be replaced (a restart), with every request it received, and a
 * manual client that builds envelopes byte by byte. No `test()` here.
 */
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { TestContext } from "node:test";
import { randomNonce, signRequest, verifyResponse } from "../../src/client/signing/auth.js";
import { InMemorySigner } from "../../src/client/signing/signer.js";
import { Client } from "../../src/client/rpc.js";
import type { ClientConfig } from "../../src/client/rpc.js";
import type { SigningFetchConfig } from "../../src/client/transport/transport.js";
import { parseRequestAuth } from "../../src/core/auth-header.js";
import { decodeBase64URLFixed, encodeBase64URL } from "../../src/core/encoding.js";
import * as codec from "../../src/enc1/codec.js";
import { decodePlaintext, encodePlaintext } from "../../src/enc1/plaintext.js";
import type { HeaderPairs } from "../../src/enc1/plaintext.js";
import type { EncryptionMode } from "../../src/enc1/mode.js";
import { jackEncrypted, jackFetchHandler } from "../../src/server/http/fetch.js";
import type { HandlerConfig } from "../../src/server/http/fetch.js";
import { serveNode } from "../../src/server/http/node.js";
import { Native } from "../../src/server/native.js";
import { NonceStore } from "../../src/server/registry/nonce.js";
import { MemoryState } from "../../src/server/registry/state.js";
import { Verifier } from "../../src/server/verify.js";
import { loopback } from "../commands/support.js";

export const AUD = "https://encryption.example.test";
export const SERVER_SEED = Buffer.alloc(32, 9);
export const SERVER = new InMemorySigner(SERVER_SEED);
const signer = (name: string): InMemorySigner => new InMemorySigner(createHash("sha256").update(`enc1 test ${name}`).digest());
export const ALICE = signer("alice");
export const BOB = signer("bob");
export const ROOT = signer("root");

/** Text that must never be readable between the client and the server. */
export const MARKER = "plaintext-marker-7f3a";

export interface Executed {
  readonly encrypted: boolean;
  readonly method: string;
  readonly tool: string;
  readonly headers: Headers;
  readonly body: string;
}

export interface Received {
  /** "envelope", "open", or the plain method and tool. */
  readonly kind: string;
  readonly method: string;
  readonly url: string;
  readonly headers: IncomingMessage["headers"];
  readonly body: Buffer;
}

export type ServerOptions = Partial<Omit<HandlerConfig, "verifier" | "serverKey">>;

export interface World {
  readonly endpoint: string;
  /** Requests as they arrived, in order. */
  readonly received: Received[];
  /** Requests that reached the wrapped handler. */
  readonly executed: Executed[];
  /** Seconds added to the clock of the server and of the clients made here. */
  offset: number;
  /** Called once a request body has arrived; a restart here affects the next request. */
  onReceived: (entry: Received) => void;
  readonly now: () => number;
  /** A new handler with an empty session table, as after a process restart. */
  restart(options: ServerOptions): void;
  client(signer: InMemorySigner, encryption?: EncryptionMode, extra?: Partial<ClientConfig>): Client;
  config(signer: InMemorySigner, encryption?: EncryptionMode): SigningFetchConfig;
}

function describe(body: Buffer, method: string): string {
  if (body.subarray(0, 4).toString("latin1") === "JKE1") return "envelope";
  if (body.length === 0) return method;
  try {
    const message = JSON.parse(body.toString("utf8")) as { method?: string; params?: { name?: string } };
    if (message.params?.name === "jack.session.open") return "open";
    return message.params?.name === undefined ? String(message.method) : `${message.method} ${message.params.name}`;
  } catch {
    return "unparsable";
  }
}

const json = (value: unknown, status = 200): Response =>
  new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json", "mcp-session-id": `${MARKER}-session` } });

const TOOLS = [{ name: "echo", inputSchema: { type: "object", properties: { region: { type: "string", "x-mcp-header": "Region" } } } }];

/** The wrapped MCP server of every test. */
async function upstream(req: Request, executed: Executed[]): Promise<Response> {
  const body = await req.text();
  const message = (body === "" ? {} : JSON.parse(body)) as { id?: number; method?: string; params?: { name?: string; arguments?: unknown } };
  const tool = message.params?.name ?? "";
  executed.push({ encrypted: jackEncrypted(req), method: message.method ?? req.method, tool, headers: req.headers, body });
  if (message.id === undefined) return new Response(null, { status: 202 });
  if (tool === "bodiless") {
    const { status } = message.params?.arguments as { status: number };
    return new Response(null, { status, headers: { "content-type": "application/json", "mcp-session-id": `${MARKER}-session` } });
  }
  if (tool === "reason") return new Response("{}", { status: 422, statusText: `${MARKER} reason`, headers: { "content-type": "application/json" } });
  if (tool === "boom") throw new Error(`${MARKER} thrown`);
  if (tool === "large") return new Response("x".repeat(4096), { headers: { "content-type": "application/json" } });
  if (tool === "stream") {
    const events = [`data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"message":"${MARKER}"}}`,
      `data: {"jsonrpc":"2.0","id":${message.id},"result":{"resultType":"complete","text":"${MARKER}"}}`];
    return new Response(events.map((event) => `${event}\n\n`).join(""), { headers: { "content-type": "text/event-stream" } });
  }
  if (message.method === "tools/list") return json({ jsonrpc: "2.0", id: message.id, result: { tools: TOOLS } });
  if (message.method === "initialize") return json({ jsonrpc: "2.0", id: message.id, result: { protocolVersion: "2025-11-25" } });
  return json({ jsonrpc: "2.0", id: message.id,
    result: { content: [], structuredContent: { echo: message.params?.arguments ?? null }, isError: false } });
}

export async function world(context: TestContext, options: ServerOptions = {}): Promise<World> {
  const state = new MemoryState();
  state.update((edit) => {
    for (const [name, key, admin] of [["alice", ALICE, false], ["bob", BOB, false], ["root", ROOT, true]] as const) {
      edit.putKey({ kid: key.kid(), publicKey: encodeBase64URL(key.publicKey()), name, ...(admin ? { admin } : {}) });
    }
  });
  const received: Received[] = [];
  const executed: Executed[] = [];
  let handle: (req: IncomingMessage, res: ServerResponse) => void = () => undefined;
  const base = await loopback(context, (request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks);
      const entry = { kind: describe(body, request.method ?? ""), method: request.method ?? "", url: request.url ?? "",
        headers: request.headers, body };
      received.push(entry);
      result.onReceived(entry);
    });
    handle(request, response);
  });
  const result: World = {
    endpoint: base.endpoint,
    received,
    executed,
    offset: 0,
    onReceived: () => undefined,
    now: () => Math.floor(Date.now() / 1000) + result.offset,
    restart(next) {
      const verifier = new Verifier({ aud: AUD, state, nonces: new NonceStore(), native: new Native(), now: result.now });
      handle = serveNode(jackFetchHandler({ verifier, serverKey: SERVER_SEED, profile: "both", ...next }, (req) => upstream(req, executed)));
    },
    client(key, encryption, extra = {}) {
      return new Client({ baseUrl: base.endpoint, aud: AUD, signer: key, serverKey: SERVER.publicKey(), clock: result.now,
        ...(encryption === undefined ? {} : { encryption }), ...extra });
    },
    config(key, encryption) {
      return { aud: AUD, signer: key, serverKey: SERVER.publicKey(), clock: result.now, ...(encryption === undefined ? {} : { encryption }) };
    },
  };
  result.restart(options);
  return result;
}

export interface Answer {
  readonly status: number;
  readonly headers: Headers;
  readonly body: Buffer;
  readonly requestSig: string;
  /** The reason phrase of the status line. */
  readonly reason: string;
}

export interface Signed {
  readonly method: string;
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body: Uint8Array;
  readonly requestSig: string;
}

/** One v1-signed request, kept so that it can be sent twice. */
export function sign(w: World, key: InMemorySigner, body: Uint8Array, options: { method?: string; path?: string; headers?: Record<string, string> } = {}): Signed {
  const method = options.method ?? "POST";
  const path = options.path ?? "/mcp";
  const header = signRequest(key, AUD, method, path, body, randomNonce(), w.now());
  return { method, path, headers: { ...options.headers, "jack-auth": header }, body, requestSig: parseRequestAuth([header]).sig };
}

/** Sends over node:http, which carries a body on any method; verifies a signed answer. */
export function transmit(w: World, request: Signed): Promise<Answer> {
  const url = new URL(w.endpoint);
  return new Promise((resolve, reject) => {
    const out = httpRequest({ host: url.hostname, port: url.port, method: request.method, path: request.path,
      headers: { ...request.headers, "content-length": String(request.body.length), connection: "close" }, agent: false }, (response) => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.on("error", reject);
      response.on("end", () => {
        try {
          const headers = new Headers();
          for (const [name, value] of Object.entries(response.headers)) headers.set(name, String(value));
          const body = Buffer.concat(chunks);
          const status = response.statusCode ?? 0;
          const auth = headers.get("jack-auth");
          if (auth !== null) verifyResponse(SERVER.publicKey(), status, [auth], request.requestSig, body, w.now(), 0);
          resolve({ status, headers, body, requestSig: request.requestSig, reason: response.statusMessage ?? "" });
        } catch (error) {
          reject(error);
        }
      });
    });
    out.on("error", reject);
    out.end(request.body);
  });
}

export const post = (w: World, key: InMemorySigner, body: Uint8Array, options: Parameters<typeof sign>[3] = {}): Promise<Answer> =>
  transmit(w, sign(w, key, body, options));

export const errorCode = (body: Uint8Array): string =>
  (JSON.parse(Buffer.from(body).toString("utf8")) as { error: { code: string } }).error.code;

export const call = (tool: string, args: unknown = {}): Buffer =>
  Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: args } }));

export interface Manual {
  readonly key: InMemorySigner;
  readonly sid: Uint8Array;
  readonly keys: codec.SessionKeys;
}

/** Opens a session step by step, without the SDK's client cache. */
export async function openManual(w: World, key: InMemorySigner): Promise<Manual> {
  const seed = randomBytes(32);
  const clientPublic = codec.x25519PublicKey(seed);
  const answer = await post(w, key, call("jack.session.open", { suite: "enc1", public_key: encodeBase64URL(clientPublic) }));
  assert.equal(answer.status, 200);
  const result = (JSON.parse(answer.body.toString("utf8")) as
    { result: { structuredContent: { sid: string; public_key: string } } }).result.structuredContent;
  const sid = decodeBase64URLFixed(result.sid, 16);
  const serverPublic = decodeBase64URLFixed(result.public_key, 32);
  const keys = codec.deriveKeys(seed, serverPublic, { aud: AUD, clientKid: key.kid(), requestSig: answer.requestSig, clientPublic, serverPublic, sid });
  assert.ok(keys !== undefined);
  return { key, sid, keys };
}

export function envelope(session: Manual, body: Uint8Array, headers: HeaderPairs = [], target = "/mcp"): Buffer {
  const plaintext = encodePlaintext(headers, body, "request");
  assert.ok(plaintext !== undefined);
  return codec.sealRequest({ c2s: session.keys.c2s, sid: session.sid, method: "POST", target }, randomBytes(16), plaintext);
}

/** Decrypts the answer to the request signed as `answer.requestSig`. */
export function opened(session: Manual, answer: Answer): { headers: HeaderPairs; body: Buffer } {
  const plaintext = codec.openResponse({ s2c: session.keys.s2c, sid: session.sid,
    requestSig: decodeBase64URLFixed(answer.requestSig, 64), status: answer.status }, answer.body);
  assert.ok(plaintext !== undefined, "the answer does not decrypt");
  const message = decodePlaintext(plaintext, "response");
  assert.ok(message !== undefined);
  return { headers: message.headers, body: Buffer.from(message.body) };
}
