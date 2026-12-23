/** Session life: expiry, renewal, limits, eviction, concurrent opening and a cancelled opener. */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { setSessionClockForTests } from "../../src/client/encryption/sessions.js";
import { InMemorySigner } from "../../src/client/signing/signer.js";
import { createSigningFetch } from "../../src/client/transport/transport.js";
import { ALICE, BOB, ROOT, call, envelope, errorCode, openManual, post, world } from "./support.js";

const kinds = (entries: readonly { kind: string }[]): string[] => entries.map((entry) => entry.kind);

function sessionClock(context: TestContext): { now: number } {
  const clock = { now: 5_000 };
  setSessionClockForTests(() => clock.now);
  context.after(() => setSessionClockForTests(undefined));
  return clock;
}

test("enc1: an expired session is unknown to the server", async (context) => {
  const w = await world(context, { encryption: "optional", encryptionLimits: { lifetimeSeconds: 100 } });
  const session = await openManual(w, ALICE);
  w.offset = 90;
  assert.equal((await post(w, ALICE, envelope(session, call("echo")))).status, 200);
  w.offset = 100;
  assert.equal(errorCode((await post(w, ALICE, envelope(session, call("echo")))).body), "encryption_session_unknown");
});

test("enc1: a clock step back does not revive a session", async (context) => {
  const w = await world(context, { encryption: "optional", encryptionLimits: { lifetimeSeconds: 100 } });
  const session = await openManual(w, ALICE);
  // Another request moves the verifier's effective time past the expiry; the session is not looked up.
  w.offset = 110;
  await post(w, BOB, call("echo"));
  w.offset = 90;
  assert.equal(errorCode((await post(w, ALICE, envelope(session, call("echo")))).body), "encryption_session_unknown");
});

test("enc1: the client renews before the lifetime runs out", async (context) => {
  const clock = sessionClock(context);
  const w = await world(context, { encryption: "optional", encryptionLimits: { lifetimeSeconds: 600 } });
  const client = w.client(ALICE, "required");
  await client.callTool("echo");
  clock.now += 560_000;
  await client.callTool("echo");
  clock.now += 11_000; // 571 of 600 seconds: inside the renewal margin
  await client.callTool("echo");
  assert.deepEqual(kinds(w.received), ["open", "envelope", "envelope", "open", "envelope"]);
});

test("enc1: the oldest session of a key is dropped, and other keys keep theirs", async (context) => {
  const w = await world(context, { encryption: "optional", encryptionLimits: { sessionsPerKey: 2 } });
  const other = await openManual(w, BOB);
  const sessions = [await openManual(w, ALICE), await openManual(w, ALICE), await openManual(w, ALICE)];
  const statuses = [];
  for (const session of sessions) statuses.push((await post(w, ALICE, envelope(session, call("echo")))).status);
  assert.deepEqual(statuses, [409, 200, 200]);
  assert.equal((await post(w, BOB, envelope(other, call("echo")))).status, 200);
});

test("enc1: a full table refuses another key with 429 and keeps serving", async (context) => {
  const w = await world(context, { encryption: "optional", encryptionLimits: { totalSessions: 2, sessionsPerKey: 1 } });
  const alice = w.client(ALICE, "required");
  await alice.callTool("echo");
  await w.client(BOB, "required").callTool("echo");
  w.received.length = 0;
  await assert.rejects(w.client(ROOT, "required").callTool("echo"), { status: 429, code: "session_limit_exceeded" });
  assert.deepEqual(kinds(w.received), ["open"]);
  await alice.callTool("echo");
  // A key at its own limit replaces its session even when the table is full.
  await openManual(w, BOB);
});

test("enc1: a rotated key does not raise the session limit of its user", async (context) => {
  const w = await world(context, { encryption: "required", encryptionLimits: { totalSessions: 3, sessionsPerKey: 2 } });
  let key = ALICE;
  for (let i = 0; i < 4; i++) {
    await openManual(w, key);
    await openManual(w, key);
    const next = new InMemorySigner(randomBytes(32));
    await w.client(key, "required").rotateKey(next);
    key = next;
  }
  await openManual(w, BOB);
});

test("enc1: a session belongs to the audience and server key it was opened under", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const config = { ...w.config(ALICE, "required") };
  const signing = createSigningFetch(config);
  const init = { method: "POST", headers: [["content-type", "application/json"]] as [string, string][], body: call("echo") };
  assert.equal((await signing(w.endpoint, init)).status, 200);
  w.received.length = 0;
  // The answer to the new opening does not verify under the other key.
  config.serverKey = BOB.publicKey();
  await assert.rejects(signing(w.endpoint, init));
  assert.deepEqual(kinds(w.received), ["open"]);
});

test("enc1: a removed key cannot use its session", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const alice = w.client(ALICE, "required");
  await alice.callTool("echo");
  await w.client(ROOT, "required").adminUserRevoke(ALICE.kid());
  await assert.rejects(alice.callTool("echo"), { status: 401 });
});

test("enc1: concurrent first requests share one opening, one per signer", async (context) => {
  const w = await world(context, { encryption: "optional" });
  const client = w.client(ALICE, "required");
  await Promise.all([client.callTool("echo"), client.callTool("echo"), client.callTool("echo"),
    client.callWith("echo", {}, BOB)]);
  assert.equal(kinds(w.received).filter((kind) => kind === "open").length, 2);
  assert.equal(w.executed.length, 4);
});

test("enc1: a cancelled opener does not break the opening another caller waits for", async (context) => {
  const w = await world(context, { encryption: "optional" });
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let started!: () => void;
  const opening = new Promise<void>((resolve) => { started = resolve; });
  let opens = 0;
  let aborted = false;
  const signing = createSigningFetch(w.config(ALICE, "required"), async (input, init) => {
    if (Buffer.from(init?.body as Uint8Array).includes("jack.session.open")) {
      opens++;
      init?.signal?.addEventListener("abort", () => { aborted = true; });
      started();
      await held;
    }
    return globalThis.fetch(input, init);
  });
  const controller = new AbortController();
  const first = signing(w.endpoint, { method: "POST", body: call("echo"), signal: controller.signal });
  const second = signing(w.endpoint, { method: "POST", body: call("echo") });
  await opening;
  controller.abort();
  await assert.rejects(first, { name: "AbortError" });
  release();
  assert.equal((await second).status, 200);
  assert.equal(opens, 1);
  assert.equal(aborted, false);
});

test("enc1: an opening nobody waits for is aborted and not reused", async (context) => {
  const w = await world(context, { encryption: "optional" });
  let started!: () => void;
  const opening = new Promise<void>((resolve) => { started = resolve; });
  let opens = 0;
  const signing = createSigningFetch(w.config(ALICE, "required"), (input, init) => {
    if (Buffer.from(init?.body as Uint8Array).includes("jack.session.open") && opens++ === 0) {
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        started();
      });
    }
    return globalThis.fetch(input, init);
  });
  const controller = new AbortController();
  const first = signing(w.endpoint, { method: "POST", body: call("echo"), signal: controller.signal });
  await opening;
  controller.abort();
  await assert.rejects(first, { name: "AbortError" });
  assert.equal((await signing(w.endpoint, { method: "POST", body: call("echo") })).status, 200);
  assert.equal(opens, 2);
});
