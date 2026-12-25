/** The rotation HTTP client and the rotation response profile inside a session (spec section 7). */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { client, encodeBase64URL, jackFetchHandler, keyId, MemoryState, Native, NonceStore, rotation, serveNode,
  ServerKeyTool, Verifier } from "../../../src/index.js";
import type { EncryptionMode } from "../../../src/index.js";
import { STORE_PLATFORM } from "../../../src/internal/platform.js";
import { loopback } from "../../commands/support.js";

const signer = (name: string) => new client.InMemorySigner(createHash("sha256").update(`enc1 rotation ${name}`).digest());

async function setup(context: TestContext, encryption: EncryptionMode) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "mcp-jack-enc1-rotation-")));
  if (STORE_PLATFORM === "linux") chmodSync(dir, 0o700);
  let handle: (req: IncomingMessage, res: ServerResponse) => void = () => undefined;
  const bodies: Buffer[] = [];
  const base = await loopback(context, (request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => bodies.push(Buffer.concat(chunks)));
    handle(request, response);
  });
  const anchor = signer("anchor");
  const next = signer("next");
  const user = signer("user");
  const binding = { endpoint: base.endpoint, aud: "enc1-rotation" };
  const checkpoint = { ordinal: 0, hash: "-", kid: anchor.kid(), publicKeyB64u: encodeBase64URL(anchor.publicKey()), publishedAt: 0 };
  const options = { binding, checkpoint, window: 30, now: () => 1000 };
  const serverConfig = { ...options, anchorReference: "ref-0" };
  rotation.RotationServerStore.initializeUnused(join(dir, "ring"), serverConfig);
  const serverStore = rotation.RotationServerStore.open(join(dir, "ring"), serverConfig);
  const provider = new rotation.RotationServerProvider(serverStore, [{ reference: "ref-0", signer: anchor }, { reference: "ref-1", signer: next }]);
  const state = new MemoryState();
  state.update((edit) => edit.putKey({ kid: user.kid(), publicKey: encodeBase64URL(user.publicKey()), name: "user" }));
  const restart = (mode: EncryptionMode): void => {
    const verifier = new Verifier({ aud: binding.aud, state, nonces: new NonceStore(), native: new Native(),
      serverKeys: new ServerKeyTool(serverStore, provider), now: () => 1000 });
    handle = serveNode(jackFetchHandler({ verifier, rotationKeys: provider, encryption: mode }, async (req) =>
      new Response(await req.text(), { headers: { "content-type": "application/json" } })));
  };
  restart(encryption);
  rotation.RotationTrustStore.initializeUnused(join(dir, "trust"), options);
  const trust = rotation.RotationTrustStore.open(join(dir, "trust"), options);
  context.after(() => {
    trust.close();
    serverStore.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const sender = (mode: EncryptionMode) => new rotation.RotationHTTPClient(trust, user, 10000, { encryption: mode });
  const envelopes = (): number => bodies.filter((body) => body.subarray(0, 4).toString() === "JKE1").length;
  return { provider, next: keyId(next.publicKey()), trust, sender, restart, bodies, envelopes };
}

const ECHO = Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"note":"rotation-marker"}}}');

test("enc1 rotation: calls and a key refresh work inside a session", async (context) => {
  const env = await setup(context, "required");
  const sender = env.sender("required");
  const reply = await sender.call(ECHO);
  assert.equal(reply.status, 200);
  assert.deepEqual(Buffer.from(reply.body), ECHO);
  env.provider.announce("ref-1", env.next);
  const refreshed = await sender.refresh();
  assert.equal(refreshed.committed, true);
  assert.equal(refreshed.terminal.ordinal, 1);
  assert.equal(env.envelopes(), 2);
  assert.ok(env.bodies.every((body) => !body.includes("rotation-marker") && !body.includes("jack.server.key")));

  // A restarted server loses the session: one new opening, one resend.
  env.restart("required");
  env.bodies.length = 0;
  assert.equal((await sender.call(ECHO)).status, 200);
  assert.equal(env.bodies.length, 3);
  assert.equal(env.envelopes(), 2);
});

test("enc1 rotation: a required client sends nothing plain to a server without encryption", async (context) => {
  const env = await setup(context, "off");
  const required = env.sender("required");
  for (let i = 0; i < 2; i++) await assert.rejects(required.call(ECHO), { code: "encryption_unavailable" });
  assert.equal(env.bodies.length, 2);
  assert.ok(env.bodies.every((body) => body.includes("jack.session.open") && !body.includes("rotation-marker")));
  assert.equal((await env.sender("optional").call(ECHO)).status, 200);
  assert.throws(() => env.sender("on" as never), /encryption/);
});

test("enc1 rotation: an http endpoint on another host needs required encryption", (context) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "mcp-jack-enc1-port-")));
  if (STORE_PLATFORM === "linux") chmodSync(dir, 0o700);
  const anchor = signer("anchor");
  const options = { binding: { endpoint: "http://203.0.113.7:8080/mcp", aud: "enc1-rotation" }, window: 30, now: () => 1000,
    checkpoint: { ordinal: 0, hash: "-", kid: anchor.kid(), publicKeyB64u: encodeBase64URL(anchor.publicKey()), publishedAt: 0 } };
  rotation.RotationTrustStore.initializeUnused(join(dir, "trust"), options);
  const trust = rotation.RotationTrustStore.open(join(dir, "trust"), options);
  context.after(() => {
    trust.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const make = (encryption?: EncryptionMode) => () =>
    new rotation.RotationHTTPClient(trust, signer("user"), 10000, encryption === undefined ? {} : { encryption });
  for (const mode of [undefined, "off", "optional"] as const) assert.throws(make(mode), String(mode));
  assert.doesNotThrow(make("required"));
});
