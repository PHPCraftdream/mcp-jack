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

/** Keep `dir` private: it holds the server key and the registry. */
export function startServer(dir: string) {
  const keyFile = join(dir, "server.seed");
  if (!existsSync(keyFile)) writeFileSync(keyFile, randomBytes(32), { mode: 0o600, flag: "wx" });
  const seed = readFileSync(keyFile);

  const state = openFileState(join(dir, "state.json"));
  const now = () => Math.floor(Date.now() / 1000);
  // First administrator: a one-time invite code, valid for 900 seconds.
  if (state.view().keys.length === 0 && !state.hasLiveInvite(now())) {
    console.log("admin invite code:", bootstrapAdmin(state, now(), 900));
  }
  // Clients pin this value; hand it to them over a trusted channel.
  console.log("server public key:", encodeBase64URL(new ClientUserKey(seed).publicKey()));

  const verifier = new Verifier({ aud: "https://svc.example.test", state, nonces: new NonceStore(), native: new Native(), now });
  const handler = jackFetchHandler({ verifier, serverKey: seed, profile: "both" }, mcpEndpoint);
  return createServer(serveNode(handler)).listen(8080, "127.0.0.1");
}
