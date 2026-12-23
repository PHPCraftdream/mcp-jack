/** The server's refusals of section 6 and the negative cases of section 9.3, with real signatures on every request. */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { RequestChannel } from "../../src/client/encryption/channel.js";
import { encodeBase64URL } from "../../src/core/encoding.js";
import * as codec from "../../src/enc1/codec.js";
import { fixture } from "../support/fixtures/index.js";
import { ALICE, BOB, MARKER, call, envelope, errorCode, openManual, opened, post, sign, transmit, world } from "./support.js";
import type { Answer } from "./support.js";

function plainRefusal(answer: Answer, status: number, code: string, what: string): void {
  assert.equal(answer.status, status, what);
  assert.ok(answer.headers.get("jack-auth") !== null, `${what}: signed`);
  assert.equal(errorCode(answer.body), code, what);
}

test("enc1: every changed envelope field, target, method and kid has its own code", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const session = await openManual(w, ALICE);
  const good = envelope(session, call("echo", { text: MARKER }));
  const flip = (index: number): Buffer => {
    const copy = Buffer.from(good);
    copy[index < 0 ? copy.length + index : index]! ^= 1;
    return copy;
  };
  const send = (body: Uint8Array, key = ALICE, options = {}): Promise<Answer> => post(w, key, body, options);

  const ok = await send(good);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("content-type"), "application/jack-encrypted");
  assert.ok(opened(session, ok).body.includes(MARKER));
  w.executed.length = 0;

  plainRefusal(await send(flip(0)), 400, "invalid_request", "magic");
  plainRefusal(await send(flip(4)), 409, "encryption_session_unknown", "sid");
  plainRefusal(await send(flip(20)), 400, "decryption_failed", "mid");
  plainRefusal(await send(flip(36)), 400, "decryption_failed", "ciphertext");
  plainRefusal(await send(flip(-1)), 400, "decryption_failed", "tag");
  plainRefusal(await send(good.subarray(0, -1)), 400, "decryption_failed", "truncated");
  plainRefusal(await send(good.subarray(0, 51)), 400, "invalid_request", "below the minimum");
  plainRefusal(await send(good, ALICE, { path: "/mcp?other=1" }), 400, "decryption_failed", "target");
  plainRefusal(await send(good, ALICE, { method: "GET" }), 400, "invalid_request", "method");
  plainRefusal(await send(good, BOB), 409, "encryption_session_unknown", "another kid");
  const badBlock = codec.sealRequest({ c2s: session.keys.c2s, sid: session.sid, method: "POST", target: "/mcp" }, randomBytes(16),
    Buffer.concat([Buffer.from([0, 0, 0, 14]), Buffer.from('[["host","x"]]{}')]));
  plainRefusal(await send(badBlock), 400, "decryption_failed", "forbidden inner header");
  assert.equal(w.executed.length, 0);
});

test("enc1: a replayed envelope is refused by the nonce check", async (context) => {
  const w = await world(context, { encryption: "required" });
  const session = await openManual(w, ALICE);
  const request = sign(w, ALICE, envelope(session, call("echo")));
  assert.equal((await transmit(w, request)).status, 200);
  const replay = await transmit(w, request);
  assert.equal(replay.status, 401);
  assert.equal(errorCode(replay.body), "replayed_nonce");
  assert.equal(w.executed.length, 1);
});

test("enc1: an answer cannot be moved to another request or status", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const session = await openManual(w, ALICE);
  const first = await post(w, ALICE, envelope(session, call("echo")));
  const second = await post(w, ALICE, envelope(session, call("echo")));
  const lease = { sid: session.sid, keys: { c2s: Buffer.from(session.keys.c2s), s2c: Buffer.from(session.keys.s2c) }, discard: () => undefined };
  const channel = RequestChannel.seal(lease, "POST", "/mcp", [], call("echo"));
  channel.open(first.requestSig, 200, new Headers(), first.body);
  for (const [requestSig, status] of [[second.requestSig, 200], [first.requestSig, 201]] as const) {
    assert.throws(() => channel.open(requestSig, status, new Headers(), first.body), { code: "encryption_bad_response" });
  }
  for (const [status, body] of [[200, Buffer.from('{"jsonrpc":"2.0"}')], [403, Buffer.from('{"error":{"code":"admin_required"}}')],
    [409, Buffer.from('{"error":{"code":"decryption_failed"}}')]] as const) {
    assert.throws(() => channel.open(first.requestSig, status, new Headers(), body), { code: "encryption_plaintext_response" });
  }
  // Refusals of the durable admission come before the session and stay plain.
  for (const code of ["durability_unavailable", "state_changed", "capacity_exhausted", "clock_unsafe"]) {
    const body = Buffer.from(JSON.stringify({ error: { code } }));
    assert.deepEqual(channel.open(first.requestSig, 503, new Headers(), body).body, body);
    assert.throws(() => channel.open(first.requestSig, 403, new Headers(), body), { code: "encryption_plaintext_response" });
  }
});

test("enc1: all-zero X25519 results and wrong arguments open nothing", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const vectors = fixture("candidate/session-encryption-vectors.json") as unknown as { rejected_public_keys: string[] };
  const open = (args: unknown): Promise<Answer> => post(w, ALICE, call("jack.session.open", args));
  for (const key of vectors.rejected_public_keys) plainRefusal(await open({ suite: "enc1", public_key: key }), 400, "key_rejected", key);
  const valid = encodeBase64URL(codec.x25519PublicKey(randomBytes(32)));
  for (const args of [{}, { suite: "enc1" }, { public_key: valid }, { suite: "enc2", public_key: valid }, { suite: "enc1", public_key: "AAAA" },
    { suite: "enc1", public_key: 7 }]) {
    plainRefusal(await open(args), 400, "invalid_params", JSON.stringify(args));
  }
});

test("enc1: the handler's reason phrase does not leave the envelope", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const plain = await post(w, ALICE, call("reason"));
  assert.deepEqual([plain.status, plain.reason], [422, `${MARKER} reason`]);
  const session = await openManual(w, ALICE);
  const answer = await post(w, ALICE, envelope(session, call("reason")));
  assert.equal(answer.status, 422);
  assert.ok(!answer.reason.includes(MARKER), answer.reason);
});

test("enc1: inside an envelope every answer is encrypted, errors included", async (context) => {
  const w = await world(context, { encryption: "optional", maxResponseBytes: 1024 });
  const session = await openManual(w, ALICE);
  const through = async (body: Uint8Array, headers: [string, string][] = []): Promise<{ status: number; text: string }> => {
    const answer = await post(w, ALICE, envelope(session, body, headers));
    assert.equal(answer.headers.get("mcp-session-id"), null);
    assert.ok(!answer.body.includes(MARKER));
    return { status: answer.status, text: opened(session, answer).body.toString("utf8") };
  };
  const expect = async (body: Uint8Array, status: number, part: string, headers: [string, string][] = []): Promise<void> => {
    const answer = await through(body, headers);
    assert.equal(answer.status, status, part);
    assert.ok(answer.text.includes(part), answer.text);
  };
  await expect(call("jack.session.open", {}), 403, "operation_denied");
  await expect(call("jack.admin.user.list"), 403, "admin_required");
  await expect(call("boom"), 500, "internal_error");
  await expect(call("stream"), 501, "streaming_unsupported");
  await expect(call("large"), 502, "response_too_large");
  await expect(Buffer.from("{"), 400, "invalid_request");
  // An era refusal of the modern profile, decided on the headers of H.
  await expect(call("echo"), 400, "-32020", [["mcp-protocol-version", "2026-07-28"]]);
});

test("enc1: a 204, 205 or 304 is an empty body and its Mcp-* headers are dropped", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const session = await openManual(w, ALICE);
  for (const status of [204, 205, 304]) {
    const answer = await post(w, ALICE, envelope(session, call("bodiless", { status })));
    assert.equal(answer.status, status);
    assert.ok(answer.headers.get("jack-auth") !== null, "signed");
    assert.equal(answer.body.length, 0);
    assert.equal(answer.headers.get("mcp-session-id"), null);
    assert.equal(answer.headers.get("content-type"), null);
    const reply = await w.client(ALICE, "required").signedRequest("tools/call", JSON.stringify({ name: "bodiless", arguments: { status } }));
    assert.equal(reply.status, status);
    assert.equal(reply.bodyText, "");
  }
});

test("enc1: outer Mcp-* headers are discarded in favour of H", async (context) => {
  const w = await world(context, { encryption: "required" });
  const session = await openManual(w, ALICE);
  const meta = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} };
  const body = Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", _meta: meta } }));
  const inner: [string, string][] = [["mcp-protocol-version", "2026-07-28"], ["mcp-method", "tools/call"], ["mcp-name", "echo"]];
  const outer = { "mcp-protocol-version": "2025-11-25", "mcp-method": "ping", "mcp-name": "other", "mcp-session-id": "forged" };
  const answer = await post(w, ALICE, envelope(session, body, inner), { headers: outer });
  assert.equal(answer.status, 200);
  const seen = w.executed[0]!.headers;
  assert.equal(seen.get("mcp-name"), "echo");
  assert.equal(seen.get("mcp-protocol-version"), "2026-07-28");
  assert.equal(seen.get("mcp-session-id"), null);
  assert.equal(seen.get("content-type"), "application/json");
});

test("enc1: mode off answers exactly like a server without the feature", async (context) => {
  const plain = await world(context);
  const off = await world(context, { encryption: "off" });
  for (const body of [call("jack.session.open", { suite: "enc1" }), Buffer.concat([Buffer.from("JKE1"), Buffer.alloc(60)])]) {
    const [a, b] = [await post(plain, ALICE, body), await post(off, ALICE, body)];
    assert.equal(a.status, b.status);
    assert.deepEqual(a.body, b.body);
    assert.deepEqual([...a.headers.keys()], [...b.headers.keys()]);
  }
});

test("enc1: required refuses every plain request except the two exempt calls", async (context) => {
  const w = await world(context, { encryption: "required" });
  for (const [body, method] of [[call("echo"), "POST"], [Buffer.from('{"jsonrpc":"2.0","method":"notifications/x"}'), "POST"],
    [Buffer.from("not json"), "POST"], [Buffer.alloc(0), "GET"]] as const) {
    plainRefusal(await post(w, ALICE, body, { method }), 403, "encryption_required", body.toString());
  }
  // Exempt: it reaches the native tool, which judges it.
  plainRefusal(await post(w, ALICE, call("jack.enroll")), 409, "key_exists", "enroll");
  assert.equal(w.executed.length, 0);
});

test("enc1: unknown modes and limits are construction errors", async (context) => {
  const w = await world(context);
  assert.throws(() => w.client(ALICE, "on" as never), /encryption/);
  assert.throws(() => w.restart({ encryption: "Required" as never }), /encryption/);
  for (const encryptionLimits of [{ lifetimeSeconds: 0 }, { lifetimeSeconds: 3601 }, { sessionsPerKey: 0 }, { totalSessions: 1.5 }]) {
    assert.throws(() => w.restart({ encryption: "optional", encryptionLimits }), /encryptionLimits/);
  }
});
