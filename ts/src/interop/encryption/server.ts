// The server program of interop/encryption/contract.md.
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import { DurableNonceAdmission } from "../../server/durable/admission.js";
import { DurableNonceStore } from "../../server/durable/store.js";
import { Native } from "../../server/native.js";
import { jackEncrypted, jackFetchHandler } from "../../server/http/fetch.js";
import { serveNode } from "../../server/http/node.js";
import { NonceStore } from "../../server/registry/nonce.js";
import { openFileState } from "../../server/registry/state-file.js";
import { Verifier } from "../../server/verify.js";
import { emit, fail, flags, modeOf } from "./common.js";

interface Message {
  readonly id?: unknown;
  readonly method?: string;
  readonly params?: { readonly name?: string; readonly arguments?: { readonly text?: string } };
}

const json = (status: number, value: unknown, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json", ...headers } });

async function handle(request: Request): Promise<Response> {
  const get = request.method === "GET";
  const message = (get ? {} : await request.json()) as Message;
  const executed = get ? "GET" : message.params?.name ?? message.method ?? "";
  emit({ executed, encrypted: jackEncrypted(request) });
  const text = message.params?.arguments?.text ?? "";
  if (get) return json(200, {});
  if (message.id === undefined) return new Response(null, { status: 202 });
  if (executed === "app.fail") return json(403, { error: { code: "application_denied", message: text } });
  if (executed === "app.unknown-session") return json(409, { error: { code: "encryption_session_unknown", message: "" } });
  if (executed === "app.stream") {
    const events = [{ jsonrpc: "2.0", method: "notifications/progress", params: { message: text } }, { jsonrpc: "2.0", id: message.id, result: { text } }];
    return new Response(events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join(""), { headers: { "content-type": "text/event-stream" } });
  }
  const seen = (name: string): string | null => request.headers.get(name);
  return json(200, { jsonrpc: "2.0", id: message.id, result: { content: [], structuredContent: {
    text, version: seen("mcp-protocol-version"), session: seen("mcp-session-id"), method: seen("mcp-method"), name: seen("mcp-name"),
  } } }, { "mcp-session-id": text });
}

const flag = flags();
const perKey = Number(flag("sessions-per-key", "0"));
const seconds = Number(flag("session-seconds", "0"));
const now = (): number => Math.floor(Date.now() / 1000);

/** The store at `path`, created on the first start. */
function openStore(path: string): DurableNonceStore {
  const options = { deploymentId: flag("aud"), window: 30 };
  if (!existsSync(path)) DurableNonceStore.initializeUnused(path, options);
  return DurableNonceStore.open(path, options);
}

const durableFile = flag("durable-file", "");
const store = durableFile === "" ? undefined : openStore(durableFile);
const verifier = new Verifier({ aud: flag("aud"), state: openFileState(flag("state")), native: new Native(), now,
  ...(store === undefined ? { nonces: new NonceStore() } : { durable: new DurableNonceAdmission({ store, now }), window: 30 }) });
const handler = jackFetchHandler({
  verifier, serverKey: Buffer.from(flag("server-seed-hex"), "hex"), profile: "both", streams: {}, encryption: modeOf(flag("encryption")),
  encryptionLimits: { ...(perKey > 0 ? { sessionsPerKey: perKey } : {}), ...(seconds > 0 ? { lifetimeSeconds: seconds } : {}) },
}, handle);
const server = createServer(serveNode(handler));
server.on("error", fail);
server.listen(0, "127.0.0.1", () => {
  const address = server.address();
  if (address === null || typeof address === "string") fail("listen failed");
  else emit({ ready: true, port: address.port });
});
process.stdin.on("end", () => {
  store?.close();
  process.exit(0);
});
process.stdin.resume();
