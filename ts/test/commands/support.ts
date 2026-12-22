/** Shared helpers of the management command tests: private temp directories, captured runs and a real SDK server. */
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, RequestListener, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { runCommand } from "../../src/commands/index.js";
import { encodeBase64URL, keyId } from "../../src/core/encoding.js";
import { jackFetchHandler } from "../../src/server/http/fetch.js";
import { serveNode } from "../../src/server/http/node.js";
import { Native } from "../../src/server/native.js";
import { NonceStore } from "../../src/server/registry/nonce.js";
import type { StateStore } from "../../src/server/registry/state.js";
import { Verifier } from "../../src/server/verify.js";
import { ClientUserKey } from "../../src/user-key/key.js";

export const AUD = "https://commands.example.test";

/** A private directory that the file rules accept, removed after the test. */
export function privateDirectory(context: TestContext): string {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "mcp-jack-commands-")));
  if (process.platform !== "win32") chmodSync(dir, 0o700);
  context.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

export function privateFile(path: string, content: string | Uint8Array): string {
  writeFileSync(path, content);
  if (process.platform !== "win32") chmodSync(path, 0o600);
  return path;
}

export interface Ran {
  readonly status: number;
  readonly out: string;
  readonly err: string;
}

export async function run(...args: string[]): Promise<Ran> {
  let out = "";
  let err = "";
  const status = await runCommand(args, { stdout: { write: (text) => { out += text; } }, stderr: { write: (text) => { err += text; } } });
  return { status, out, err };
}

/** Runs a command that must succeed and returns its output. */
export async function succeed(...args: string[]): Promise<string> {
  const ran = await run(...args);
  assert.deepEqual({ status: ran.status, err: ran.err }, { status: 0, err: "" }, args[0]);
  return ran.out;
}

export async function refused(message: string, ...args: string[]): Promise<void> {
  assert.deepEqual(await run(...args), { status: 1, out: "", err: `jack: ${message}\n` }, args[0]);
}

export interface Seen {
  readonly method: string;
  readonly url: string;
  readonly headers: IncomingMessage["headers"];
  body: Buffer;
}

export interface Loopback {
  readonly endpoint: string;
  readonly seen: Seen[];
}

export async function loopback(context: TestContext, listener: RequestListener): Promise<Loopback> {
  const seen: Seen[] = [];
  const server = createServer((request, response) => {
    const record: Seen = { method: request.method ?? "", url: request.url ?? "", headers: request.headers, body: Buffer.alloc(0) };
    seen.push(record);
    request.on("data", (chunk: Buffer) => { record.body = Buffer.concat([record.body, chunk]); });
    listener(request, response);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  context.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return { endpoint: `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`, seen };
}

export const SERVER_SEED = Buffer.alloc(32, 7);
export const SERVER_KEY = new ClientUserKey(SERVER_SEED);

export interface SdkServer extends Loopback {
  /** The next answers are lost after the server has handled the request. */
  drop: boolean;
}

/** A real SDK server serving both eras over node:http. */
export async function sdkServer(context: TestContext, state: StateStore): Promise<SdkServer> {
  const verifier = new Verifier({ aud: AUD, state, nonces: new NonceStore(), native: new Native(), now: () => Math.floor(Date.now() / 1000) });
  const handler = serveNode(jackFetchHandler({ verifier, serverKey: SERVER_SEED, profile: "both" },
    async () => new Response(null, { status: 404 })));
  const flags = { drop: false };
  const base = await loopback(context, (request: IncomingMessage, response: ServerResponse) => {
    if (flags.drop) {
      const lose = (): boolean => { request.socket.destroy(); return true; };
      response.write = lose;
      response.end = () => { lose(); return response; };
    }
    handler(request, response);
  });
  return Object.assign(flags, base);
}

/** Writes a client configuration and returns its path. */
export function clientConfig(dir: string, name: string, endpoint: string, keyFile: string, extra: Record<string, unknown> = {}): string {
  return privateFile(join(dir, name), JSON.stringify({ version: 1, endpoint, aud: AUD,
    server_public_key: encodeBase64URL(SERVER_KEY.publicKey()), server_kid: keyId(SERVER_KEY.publicKey()), key_file: keyFile,
    key_format: "raw-seed", call_timeout_ms: 30000, ...extra }));
}

export function seedKid(path: string): string {
  return new ClientUserKey(readFileSync(path)).kid();
}
