/** Section 5.5: an encrypted port over plain HTTP needs the keys of both sides and no certificate. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { DestinationRefusedError } from "../../../src/client/errors.js";
import { Client } from "../../../src/client/rpc.js";
import { openSignedStream } from "../../../src/client/stream/session.js";
import { createSigningFetch } from "../../../src/client/transport/transport.js";
import { encodeBase64URL } from "../../../src/core/encoding.js";
import type { Signer } from "../../../src/client/index.js";
import { ALICE, BOB, MARKER, call, world } from "../support.js";

const REMOTE = "http://port.example.test:8080/mcp";

/** Leads the remote name to the server, after the SDK has signed and checked; counts what leaves. */
function remote(endpoint: string): { readonly fetchImpl: typeof fetch; readonly sent: string[] } {
  const sent: string[] = [];
  return { sent, fetchImpl: async (input, init) => {
    sent.push(String(input));
    const answer = await fetch(endpoint, init);
    return new Response(answer.body, { status: answer.status, headers: answer.headers });
  } };
}

function counting(): { readonly signer: Signer; readonly signs: () => number } {
  let signs = 0;
  return { signs: () => signs, signer: { kid: () => ALICE.kid(), publicKey: () => ALICE.publicKey(), sign: (message) => {
    signs++;
    return ALICE.sign(message);
  } } };
}

test("enc1 port: works over http without a certificate", async (context) => {
  const w = await world(context, { encryption: "required" });
  const { fetchImpl, sent } = remote(w.endpoint);
  const client = w.client(ALICE, "required", { baseUrl: REMOTE, fetchImpl });
  assert.deepEqual(await client.callTool("echo", { text: MARKER }), { echo: { text: MARKER } });
  assert.ok(sent.length === 2 && sent.every((url) => url === REMOTE));
  assert.deepEqual(w.received.map((r) => r.kind), ["open", "envelope"]);
  assert.ok(w.executed.length === 1 && w.executed[0]?.encrypted === true);
  for (const { headers, body } of w.received) assert.ok(!(JSON.stringify(headers) + body.toString("latin1")).includes(MARKER));
});

test("enc1 port: other modes and credential headers are refused before a signature", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const { fetchImpl, sent } = remote(w.endpoint);
  const { signer, signs } = counting();
  const headers = { "content-type": "application/json" };
  for (const encryption of [undefined, "off", "optional"] as const) {
    const config = { ...w.config(ALICE, encryption), signer };
    await assert.rejects(createSigningFetch(config, fetchImpl)(REMOTE, { method: "POST", headers, body: call("echo") }), DestinationRefusedError);
    await assert.rejects(openSignedStream(config, REMOTE, { method: "POST", headers, body: call("stream") }, fetchImpl), DestinationRefusedError);
    assert.throws(() => new Client({ ...config, baseUrl: REMOTE }), DestinationRefusedError);
  }
  const required = createSigningFetch({ ...w.config(ALICE, "required"), signer }, fetchImpl);
  for (const name of ["Authorization", "proxy-authorization", "Cookie"]) {
    const init = { method: "POST", headers: { ...headers, [name]: "secret" }, body: call("echo") };
    await assert.rejects(required(REMOTE, init), { code: "encryption_required" }, name);
  }
  assert.deepEqual([signs(), sent.length, w.received.length], [0, 0, 0]);
  // The same header is the caller's business where TLS or loopback protects it.
  const local = await required(w.endpoint, { method: "POST", headers: { ...headers, authorization: "secret" }, body: call("echo") });
  assert.equal(local.status, 200);
});

test("enc1 port: a wrong server key ends after the opening", async (context) => {
  const w = await world(context, { encryption: "required" });
  const { fetchImpl } = remote(w.endpoint);
  const client = w.client(ALICE, "required", { baseUrl: REMOTE, fetchImpl, serverKey: BOB.publicKey() });
  await assert.rejects(client.callTool("echo", { text: MARKER }), { code: "unknown_server_key" });
  assert.deepEqual(w.received.map((r) => r.kind), ["open"]);
  assert.equal(w.executed.length, 0);
});

const ENROLLMENT = { invite_key: encodeBase64URL(Buffer.alloc(32, 1)), invite_proof: encodeBase64URL(Buffer.alloc(64, 2)), name: "newbie",
  public_key: encodeBase64URL(Buffer.alloc(32, 3)) };

test("enc1 port: an enrollment needs no session, and only itself is readable", async (context) => {
  const w = await world(context, { encryption: "required" });
  const { fetchImpl } = remote(w.endpoint);
  const { signer, signs } = counting();
  const init = (body: string) => ({ method: "POST", body, headers: { "content-type": "application/json", "mcp-session-id": MARKER,
    "mcp-param-text": MARKER, "mcp-name": MARKER } });
  const enrollment = call("jack.enroll", ENROLLMENT).toString();
  for (const encryption of ["off", "optional"] as const) {
    const send = createSigningFetch({ ...w.config(ALICE, encryption), signer }, fetchImpl);
    await assert.rejects(send(REMOTE, init(enrollment)), DestinationRefusedError);
  }
  assert.deepEqual([signs(), w.received.length], [0, 0]);
  const required = createSigningFetch(w.config(ALICE, "required"), fetchImpl);
  // The key is registered already; only the way the call went matters.
  await required(REMOTE, init(enrollment));
  assert.deepEqual(w.received.map((r) => r.kind), ["tools/call jack.enroll"]);
  assert.ok(!JSON.stringify(w.received[0]?.headers).includes(MARKER));
  const message = JSON.parse(enrollment) as object;
  for (const other of [{ ...message, id: MARKER }, { ...message, note: MARKER }]) {
    await required(REMOTE, { ...init(JSON.stringify(other)), headers: { "content-type": "application/json" } });
    assert.equal(w.received.at(-1)?.kind, "envelope");
  }
});

test("enc1 port: the caller may reuse its buffer while a session is opened", async (context) => {
  const w = await world(context, { encryption: "required" });
  const { fetchImpl } = remote(w.endpoint);
  const body = new Uint8Array(call("echo", { text: "before" }));
  const send = createSigningFetch(w.config(ALICE, "required"), (input, init) => {
    body.fill(0x20);
    return fetchImpl(input, init);
  });
  assert.equal((await send(REMOTE, { method: "POST", headers: { "content-type": "application/json" }, body })).status, 200);
  assert.ok(w.executed[0]?.body.includes("before"));
});

test("enc1 port: a GET is answered here", async (context) => {
  const w = await world(context, { encryption: "required" });
  const { fetchImpl, sent } = remote(w.endpoint);
  assert.equal((await createSigningFetch(w.config(ALICE, "required"), fetchImpl)(REMOTE)).status, 405);
  assert.equal(sent.length, 0);
});
