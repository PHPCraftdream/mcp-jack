/** No silent downgrade (section 5.2), the single resend, the unencryptable requests and what a wire capture shows. */
import assert from "node:assert/strict";
import { createServer, connect } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import { test } from "node:test";
import { inspect } from "node:util";
import { formatResponseAuth, parseRequestAuth } from "../../src/core/auth-header.js";
import { encodeBase64URL } from "../../src/core/encoding.js";
import { responseSigningString } from "../../src/core/signing.js";
import { Client } from "../../src/client/rpc.js";
import { setSessionClockForTests } from "../../src/client/encryption/sessions.js";
import { ModernClient } from "../../src/client/modern.js";
import { createSigningFetch } from "../../src/client/transport/transport.js";
import { ALICE, AUD, BOB, MARKER, SERVER, world } from "./support.js";
import type { World } from "./support.js";

/** A signed answer made up in front of the server. */
function forged(init: RequestInit | undefined, status: number, code: string, key = SERVER): Response {
  const requestSig = parseRequestAuth([new Headers(init?.headers).get("jack-auth") as string]).sig;
  const body = Buffer.from(JSON.stringify({ error: { code, message: "forged" } }));
  const ts = Math.floor(Date.now() / 1000);
  const sig = key.sign(Buffer.from(responseSigningString(status, requestSig, key.kid(), ts, body)));
  return new Response(body, { status, headers: { "jack-auth": formatResponseAuth({ kid: key.kid(), ts, sig: encodeBase64URL(sig) }) } });
}

const INTERFERENCE: readonly (readonly [string, (init: RequestInit | undefined) => Response])[] = [
  ["an unsigned refusal", () => new Response('{"error":{"code":"operation_denied","message":""}}', { status: 403 })],
  ["a dropped connection", () => { throw new TypeError("fetch failed"); }],
  ["a wrongly signed refusal", (init) => forged(init, 403, "operation_denied", BOB)],
  ["another signed refusal", (init) => forged(init, 403, "admin_required")],
  ["a signed success without a session", (init) => forged(init, 200, "operation_denied")],
  ["a signed redirect", (init) => forged(init, 307, "operation_denied")],
];

for (const mode of ["optional", "required"] as const) {
  for (const [name, answer] of INTERFERENCE) {
    test(`enc1 downgrade: ${name} never makes a ${mode} client send plain content`, async (context) => {
      const sent: string[] = [];
      const fetchImpl: typeof fetch = async (_input, init) => {
        sent.push(Buffer.from((init?.body ?? new Uint8Array()) as Uint8Array).toString("utf8"));
        return answer(init);
      };
      const w = await world(context, { encryption: "optional" });
      const client = w.client(ALICE, mode, { fetchImpl });
      for (let i = 0; i < 2; i++) await assert.rejects(client.callTool("echo", { text: MARKER }));
      assert.equal(sent.length, 2);
      assert.ok(sent.every((body) => body.includes('"name":"jack.session.open"') && !body.includes(MARKER)), sent.join("\n"));
    });
  }
}

test("enc1 downgrade: after a session a signed refusal of the next opening is an error", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const client = w.client(ALICE, "optional");
  await client.callTool("echo");
  w.restart({ encryption: "off" });
  w.received.length = 0;
  // The envelope is refused as an unreadable body by the server that lost the feature.
  await assert.rejects(client.callTool("echo", { text: MARKER }), { code: "invalid_request" });
  w.restart({ encryption: "optional", encryptionLimits: {} });
  await client.callTool("echo");
  // A restart that still knows the feature loses the session; one that does not denies the next opening.
  let opened = 0;
  const forgetting = w.client(ALICE, "optional", { fetchImpl: async (input, init) => {
    const body = Buffer.from(init?.body as Uint8Array);
    if (body.subarray(0, 4).toString() === "JKE1") return forged(init, 409, "encryption_session_unknown");
    if (body.includes("jack.session.open") && opened++ > 0) return forged(init, 403, "operation_denied");
    return globalThis.fetch(input, init);
  } });
  w.received.length = 0;
  await assert.rejects(forgetting.callTool("echo", { text: MARKER }), { code: "encryption_unavailable" });
  await assert.rejects(forgetting.callTool("echo", { text: MARKER }), { code: "encryption_unavailable" });
  assert.deepEqual(w.received.map((entry) => entry.kind), ["open"]);
});

test("enc1: an optional client asks an off server again only after an hour", async (context) => {
  const w = await world(context, { encryption: "off" });
  let now = 1000;
  setSessionClockForTests(() => now);
  context.after(() => setSessionClockForTests(undefined));
  const client = w.client(ALICE, "optional");
  await client.callTool("echo");
  now += 3599_000;
  await client.callTool("echo");
  now += 2000;
  await client.callTool("echo");
  assert.deepEqual(w.received.map((entry) => entry.kind),
    ["open", "tools/call echo", "tools/call echo", "open", "tools/call echo"]);
});

test("enc1: a required client does not reuse the verdict of an off server as permission to send", async (context) => {
  const w = await world(context, { encryption: "off" });
  const client = w.client(ALICE, "required");
  for (let i = 0; i < 3; i++) await assert.rejects(client.callTool("echo", { text: MARKER }), { code: "encryption_unavailable" });
  assert.deepEqual(w.received.map((entry) => entry.kind), ["open", "open", "open"]);
  assert.equal(w.executed.length, 0);
});

test("enc1: a restart is answered by exactly one resend and one execution", async (context) => {
  const w = await world(context, { encryption: "required" });
  const client = w.client(ALICE, "required");
  await client.callTool("echo");
  w.restart({ encryption: "required" });
  w.received.length = 0;
  w.executed.length = 0;
  assert.deepEqual(await client.callTool("echo", { n: 2 }), { echo: { n: 2 } });
  assert.deepEqual(w.received.map((entry) => entry.kind), ["envelope", "open", "envelope"]);
  assert.equal(w.executed.length, 1);
  assert.notDeepEqual(w.received[0]!.body.subarray(20, 36), w.received[2]!.body.subarray(20, 36), "a fresh message id");
  assert.notEqual(w.received[0]!.headers["jack-auth"], w.received[2]!.headers["jack-auth"]);
});

test("enc1: a second unknown session is an error, not another resend", async (context) => {
  const w = await world(context, { encryption: "required" });
  let envelopes = 0;
  const client = w.client(ALICE, "required", { fetchImpl: async (input, init) => {
    if (Buffer.from(init?.body as Uint8Array).subarray(0, 4).toString() !== "JKE1") return globalThis.fetch(input, init);
    envelopes++;
    return forged(init, 409, "encryption_session_unknown");
  } });
  await assert.rejects(client.callTool("echo"), { status: 409, code: "encryption_session_unknown" });
  assert.equal(envelopes, 2);
  assert.equal(w.executed.length, 0);
});

test("enc1: a server that starts to require encryption ends the memory of not supported", async (context) => {
  const w = await world(context);
  const client = w.client(ALICE, "optional");
  await client.callTool("echo");
  w.restart({ encryption: "required" });
  w.received.length = 0;
  await assert.rejects(client.callTool("echo"), { status: 403, code: "encryption_required" });
  assert.equal(w.received.length, 1);
  await client.callTool("echo");
  assert.deepEqual(w.received.map((entry) => entry.kind), ["tools/call echo", "open", "envelope"]);
});

test("enc1: only an enrollment or an opening and nothing else goes out under their names", async (context) => {
  const w = await world(context, { encryption: "required" });
  const key = Buffer.alloc(32).toString("base64url");
  const exact = { invite_key: key, invite_proof: Buffer.alloc(64).toString("base64url"), name: "carol", public_key: key };
  const cases: [unknown, boolean][] = [
    [{ arguments: exact }, true],
    [{ arguments: { ...exact, note: MARKER } }, false],
    [{ arguments: { ...exact, name: `${MARKER} x` } }, false],
    [{ arguments: { ...exact, invite_proof: MARKER } }, false],
    [{ arguments: exact, note: MARKER }, false],
    [{ arguments: exact, _meta: { note: MARKER } }, false],
  ];
  const signing = createSigningFetch(w.config(ALICE, "required"));
  const opening = { suite: "enc1", public_key: key };
  cases.push([{ name: "jack.session.open", arguments: opening }, true],
    [{ name: "jack.session.open", arguments: { ...opening, note: MARKER } }, false],
    [{ name: "jack.session.open", arguments: { ...opening, public_key: MARKER } }, false]);
  for (const [params, plain] of cases) {
    w.received.length = 0;
    await signing(w.endpoint, { method: "POST", headers: [["content-type", "application/json"], ["mcp-session-id", MARKER]],
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "jack.enroll", ...(params as object) } }) });
    assert.equal(w.received.at(-1)?.kind !== "envelope", plain, JSON.stringify(params));
    assert.ok(w.received.every((entry) => !entry.body.includes(MARKER) && entry.headers["mcp-session-id"] === undefined));
  }
});

test("enc1: what cannot be encrypted is refused before it is signed or sent", async (context) => {
  const w = await world(context, { encryption: "optional" });
  let signatures = 0;
  const counted = { sign: (message: Uint8Array) => { signatures++; return ALICE.sign(message); },
    publicKey: () => ALICE.publicKey(), kid: () => ALICE.kid() };
  for (const mode of ["required", "optional"] as const) {
    const signing = createSigningFetch({ ...w.config(ALICE, mode), signer: counted });
    if (mode === "optional") await signing(w.endpoint, { method: "POST", body: "{}" });
    const before = [signatures, w.received.length];
    // An official MCP client ends its session on an error here, but not on 405.
    const get = await signing(w.endpoint);
    assert.deepEqual([get.status, get.headers.get("allow"), await get.text()],
      [405, "POST", '{"error":{"code":"encryption_required","message":"only a POST can be encrypted"}}']);
    assert.deepEqual([signatures, w.received.length], before);
    for (const headers of [[["Mcp-Name", "a"], ["mcp-name", "b"]], [["mcp-name", "é"]], [["mcp-", "x"]]] as [string, string][][]) {
      const count = [signatures, w.received.length];
      await assert.rejects(signing(w.endpoint, { method: "POST", headers, body: "{}" }), { code: "encryption_required" });
      if (mode === "required") assert.deepEqual([signatures, w.received.length], count);
    }
  }
  assert.ok(w.received.every((entry) => entry.kind === "open" || entry.kind === "envelope"));
});

test("enc1: errors and inspection show no key and no content", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const client = w.client(ALICE, "required");
  await client.callTool("echo", { text: MARKER });
  const dumps = [inspect(client, { depth: 8, showHidden: true }), inspect(createSigningFetch(w.config(ALICE, "required")), { depth: 8 })];
  for (const dump of dumps) assert.ok(!dump.includes("c2s") && !dump.includes("s2c") && !dump.includes(MARKER), dump);
  await assert.rejects(client.signedRequest("tools/call", '{"name":"echo"}', [["mcp-x", `${MARKER}é`]]),
    (error: unknown) => !inspect(error).includes(MARKER));
});

for (const era of ["legacy", "modern"] as const) {
  test(`enc1: the opening carries the caller's other headers and only its own Mcp-* (${era})`, async (context) => {
    const w = await world(context, { encryption: "optional" });
    const signing = createSigningFetch(w.config(ALICE, "required"));
    const version = era === "modern" ? "2026-07-28" : "2025-11-25";
    const meta = { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {} };
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", _meta: meta } });
    await signing(w.endpoint, { method: "POST", body, headers: { authorization: "Bearer proxy", "x-route": "a",
      accept: "application/json", "content-language": "en", "jack-extra": "1", "mcp-protocol-version": version,
      "mcp-method": "tools/call", "mcp-name": "echo", "mcp-param-region": "west", "mcp-session-id": "s-1" } });
    const open = w.received[0]!;
    assert.equal(open.kind, "open");
    assert.equal(open.headers["authorization"], "Bearer proxy");
    assert.equal(open.headers["x-route"], "a");
    assert.equal(open.headers["accept"], "application/json");
    assert.equal(open.headers["content-type"], "application/json");
    assert.equal(open.headers["content-language"], undefined);
    assert.equal(open.headers["jack-extra"], undefined);
    const mcp = Object.fromEntries(Object.entries(open.headers).filter(([name]) => name.startsWith("mcp-")));
    assert.deepEqual(mcp, era === "modern"
      ? { "mcp-protocol-version": version, "mcp-method": "tools/call", "mcp-name": "jack.session.open" }
      : { "mcp-protocol-version": version });
  });
}

test("enc1: a verified opening answer that cannot be used is encryption_bad_response", async (context) => {
  const w = await world(context, { encryption: "optional" });
  for (const status of [200, 202]) {
    const client = w.client(ALICE, "optional", { fetchImpl: async (_input, init) => forged(init, status, "operation_denied") });
    await assert.rejects(client.callTool("echo"), { code: "encryption_bad_response" }, String(status));
  }
});

/** A TCP relay that keeps both directions, like a proxy behind the TLS end. */
async function tap(context: { after(fn: () => void): void }, w: World): Promise<{ endpoint: string; bytes: () => string }> {
  const port = Number(new URL(w.endpoint).port);
  const captured: Buffer[] = [];
  const sockets: Socket[] = [];
  const relay = createServer((client) => {
    const server = connect(port, "127.0.0.1");
    sockets.push(client, server);
    for (const [from, to] of [[client, server], [server, client]] as const) {
      from.on("data", (chunk: Buffer) => { captured.push(chunk); to.write(chunk); });
      from.on("end", () => to.end());
      from.on("error", () => to.destroy());
    }
  });
  await new Promise<void>((resolve) => relay.listen(0, "127.0.0.1", resolve));
  context.after(() => {
    for (const socket of sockets) socket.destroy();
    relay.close();
  });
  return { endpoint: `http://127.0.0.1:${(relay.address() as AddressInfo).port}/mcp`, bytes: () => Buffer.concat(captured).toString("latin1") };
}

for (const mode of ["off", "required"] as const) {
  test(`enc1: a capture ${mode === "off" ? "of a plain exchange shows" : "of an encrypted exchange hides"} bodies, names and headers`, async (context) => {
    const w = await world(context, { encryption: "optional", streams: {} });
    const wire = await tap(context, w);
    const client = new Client({ baseUrl: wire.endpoint, aud: AUD, signer: ALICE, serverKey: SERVER.publicKey(), encryption: mode });
    const modern = new ModernClient(client, { era: "modern" });
    await modern.call("tools/call", { name: "echo", arguments: { region: MARKER } });
    const stream = createSigningFetch({ aud: AUD, signer: ALICE, serverKey: SERVER.publicKey(), encryption: mode, streams: {} });
    const meta = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} };
    const answer = await stream(wire.endpoint, { method: "POST",
      headers: { "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/call", "mcp-name": "stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "stream", _meta: meta } }) });
    assert.ok((await answer.text()).includes(MARKER));
    const seen = wire.bytes();
    // Era headers of the opening call stay visible; the calls of section 5.3 are plain.
    for (const secret of [MARKER, '"echo"', "mcp-param-region", "tools/list", "notifications/progress", '"name":"stream"']) {
      assert.equal(seen.toLowerCase().includes(secret.toLowerCase()), mode === "off", secret);
    }
  });
}
