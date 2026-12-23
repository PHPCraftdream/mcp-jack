import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import {
  ClientUserKey, Native, NonceStore, Verifier, bootstrapAdmin, encodeBase64URL, jackFetchHandler, jackIdentity, openFileState,
  serveNode,
} from "mcp-jack";

/** Your MCP endpoint, unaware of signatures: only verified requests reach it. */
export async function mcpEndpoint(req: Request): Promise<Response> {
  const caller = jackIdentity(req); // read it from this very Request object
  const message = (await req.json()) as { id?: number | string; method: string; params?: { arguments?: unknown } };
  if (message.id === undefined) return new Response(null, { status: 202 }); // notification
  const result = message.method === "tools/list"
    ? { tools: [{ name: "echo", inputSchema: { type: "object", properties: { text: { type: "string" } } } }] }
    : { content: [], structuredContent: { caller: caller?.name ?? null, arguments: message.params?.arguments ?? null } };
  return Response.json({ jsonrpc: "2.0", id: message.id, result });
}

const files = (dir: string) => ({
  key: join(dir, "server.seed"), state: join(dir, "state.json"), invite: join(dir, "admin.invite"),
});
const now = () => Math.floor(Date.now() / 1000);

/** Run once, by hand. Keep `dir` private: it holds the server key, the registry and the invite. */
export function initServer(dir: string): void {
  const path = files(dir);
  if (Object.values(path).some((file) => existsSync(file))) throw new Error(`already initialized: ${dir}`);
  const seed = randomBytes(32);
  writeFileSync(path.key, seed, { mode: 0o600, flag: "wx" });
  // One-time invite of the first administrator, valid for 900 seconds; never log it.
  const invite = bootstrapAdmin(openFileState(path.state), now(), 900);
  writeFileSync(path.invite, invite, { mode: 0o600, flag: "wx" });
  // Clients pin this public value; hand it to them over a trusted channel.
  console.log("server public key:", encodeBase64URL(new ClientUserKey(seed).publicKey()));
}

/** The normal start: opens what `initServer` made and creates nothing. */
export function startServer(dir: string) {
  const path = files(dir);
  // openFileState takes a missing file for an empty registry, so check it first.
  if (!existsSync(path.state)) throw new Error(`no state file: ${path.state}`);
  const seed = readFileSync(path.key); // throws if the key is missing
  const state = openFileState(path.state);

  const verifier = new Verifier({ aud: "https://svc.example.test", state, nonces: new NonceStore(), native: new Native(), now });
  const handler = jackFetchHandler({ verifier, serverKey: seed, profile: "both" }, mcpEndpoint);
  return createServer(serveNode(handler)).listen(8080, "127.0.0.1");
}
