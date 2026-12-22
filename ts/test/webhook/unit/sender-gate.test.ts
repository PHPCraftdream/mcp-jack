import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { test } from "node:test";
import { WebhookSender } from "../../../src/webhook/sender/delivery.js";
import { eventMessage } from "../../../src/webhook/sender/message.js";
import { HardenedTransport } from "../../../src/webhook/ssrf/client.js";
import type { HardenedRequest } from "../../../src/webhook/ssrf/client.js";
import { EndpointVerifier, VerificationCache } from "../../../src/webhook/verification/routes.js";
import { utf8 } from "../support/vectors.js";

const NOW = 1767225600;
const NONCE = "KfROIaIYzOA4LouilLN_Jw";
const PAIR = { principal: "alice", canonicalUrl: "https://hooks.example.test/hooks/alice" };
const TARGET = {
  subscriptionId: "sub_0123456789abcdef",
  principal: PAIR.principal,
  callbackUrl: PAIR.canonicalUrl,
  secrets: [{ secret: new Uint8Array(32), current: true }],
};
const now = () => NOW;
const randomBytes = (length: number) => new Uint8Array(length);

function recordingTransport(answer: (request: HardenedRequest) => { status: number; body?: Uint8Array }) {
  const seen: HardenedRequest[] = [];
  const transport = new HardenedTransport({
    resolver: { async resolve() { return ["93.184.216.34"]; } },
    dialer: async (_target, request) => {
      seen.push(request);
      const { status, body = new Uint8Array(0) } = answer(request);
      return { status, headers: {}, body };
    },
  });
  return { transport, seen };
}

function setup() {
  const { transport, seen } = recordingTransport((request) => {
    if (request.method === "GET") return { status: 404 };
    // A matching echo would verify the pair; use an echo of the wrong nonce to exercise refusal.
    return { status: 200, body: utf8(JSON.stringify({ challenge: "A".repeat(22) })) };
  });
  const cache = new VerificationCache({ now });
  const verifier = new EndpointVerifier({ transport, cache, now, nonceSource: () => NONCE });
  const options = { transport, verifier, now, randomBytes };
  const sender = new WebhookSender(options);
  return { cache, sender, seen, options };
}

function sampleEvent() {
  return eventMessage(utf8(JSON.stringify({
    eventId: "evt_1",
    name: "incident.created",
    timestamp: "2026-01-01T00:00:00Z",
    data: {},
  })), randomBytes);
}

test("sender posts only a challenge before verification and delivers the same event once verified", async () => {
  const { cache, sender, seen } = setup();
  const message = sampleEvent();
  const refused = await sender.deliver(TARGET, message);
  assert.equal(refused.gate, "send-challenge");
  assert.equal(refused.accepted, false);
  assert.equal(refused.lastError, "challenge_failed");
  const posts = seen.filter((request) => request.method === "POST");
  assert.equal(posts.length, 1);
  const challengeBody = posts[0]?.body;
  if (challengeBody === undefined) throw new Error("Missing verification POST body");
  assert.deepEqual(JSON.parse(Buffer.from(challengeBody).toString("utf8")), {
    type: "verification",
    challenge: NONCE,
  });

  cache.set(PAIR, NOW + 3600);
  seen.length = 0;
  const delivered = await sender.deliver(TARGET, message);
  assert.equal(delivered.accepted, true);
  assert.equal(delivered.gate, "deliver");
  assert.deepEqual(seen.map((request) => request.method), ["POST"]);
  assert.deepEqual(seen[0]?.body, message.body);
});

test("sender forwards exact webhook header names to the injected dialer before the wire", async () => {
  const { transport, seen } = recordingTransport(() => ({ status: 200 }));
  const verifier = new EndpointVerifier({ transport, allowlist: [PAIR.canonicalUrl], now, nonceSource: () => NONCE });
  const sender = new WebhookSender({
    transport,
    verifier,
    now,
    randomBytes,
    jack: {
      aud: "https://svc.example.test",
      signingKey: { kid: "test", publicKey: new Uint8Array(32), sign: () => new Uint8Array(64) },
    },
  });
  const message = sampleEvent();

  assert.equal((await sender.deliver(TARGET, message)).accepted, true);
  const request = seen[0];
  if (request === undefined) throw new Error("Missing delivery request");
  // Pre-wire header record seen by the injected dialer; wire spelling is not asserted here because the test cannot capture raw bytes.
  assert.deepEqual(Object.keys(request.headers).sort(), [
    "Jack-Webhook-Auth",
    "X-MCP-Subscription-Id",
    "content-type",
    "webhook-id",
    "webhook-signature",
    "webhook-timestamp",
  ].sort());
});

test("sender refuses an oversized event without making any request", async () => {
  const { sender, seen } = setup();
  const message = eventMessage(new Uint8Array(262145), randomBytes);
  const result = await sender.deliver(TARGET, message);
  assert.equal(result.gate, "refuse");
  assert.equal(result.attempts, 0);
  assert.equal(result.lastError, "http_4xx");
  assert.deepEqual(seen, []);
});

test("sender construction requires an endpoint verifier", () => {
  assert.throws(() => new WebhookSender({} as never), /requires an EndpointVerifier/);
});

test("sender construction enforces the protocol body ceiling", () => {
  const { options } = setup();
  assert.throws(
    () => new WebhookSender({ ...options, maxBodyBytes: 262145 }),
    /maxBodyBytes must be an integer from 0 through 262144/,
  );
  assert.doesNotThrow(() => new WebhookSender({ ...options, maxBodyBytes: 262144 }));
});

test("sender does not start another attempt after sleeping past the retry deadline", async () => {
  let clock = NOW;
  const now = () => clock;
  const { transport, seen } = recordingTransport(() => ({ status: 503 }));
  const cache = new VerificationCache({ now });
  cache.set(PAIR, NOW + 3600);
  const verifier = new EndpointVerifier({ transport, cache, now, nonceSource: () => NONCE });
  const sender = new WebhookSender({
    transport, verifier, now, randomBytes,
    sleep: async () => { clock = NOW + 901; },
  });
  const message = sampleEvent();
  const { accepted, gate, attempts, lastError } = await sender.deliver(TARGET, message);
  assert.deepEqual({ accepted, gate, attempts, lastError }, {
    accepted: false, gate: "deliver", attempts: 1, lastError: "timeout",
  });
  assert.deepEqual(seen.map((request) => request.method), ["POST"]);
  assert.deepEqual(seen[0]?.body, message.body);
});

test("sender delivery calls the public gate and withholds the event when the challenge fails", async () => {
  const { sender, seen } = setup();
  const originalGate = sender.gate.bind(sender);
  let gateCalls = 0;
  sender.gate = async (target, message) => {
    gateCalls += 1;
    return originalGate(target, message);
  };
  const message = sampleEvent();
  const outcome = await sender.deliver(TARGET, message);
  assert.ok(gateCalls >= 1);
  assert.equal(outcome.gate, "send-challenge");
  const posts = seen.filter((request) => request.method === "POST");
  assert.equal(posts.length, 1);
  assert.equal(posts.some(({ body }) => body !== undefined && Buffer.from(body).equals(message.body)), false);
});

test("sender stops retrying once the verified pair expires", async () => {
  let clock = NOW;
  const now = () => clock;
  const { transport, seen } = recordingTransport(() => ({ status: 503 }));
  const cache = new VerificationCache({ now });
  cache.set(PAIR, NOW + 45);
  const verifier = new EndpointVerifier({ transport, cache, now, nonceSource: () => NONCE });
  const sender = new WebhookSender({
    transport, verifier, now, randomBytes,
    sleep: async () => { clock = NOW + 60; },
  });
  const target = { ...TARGET, verificationExpiresAt: NOW + 45 };
  const message = sampleEvent();
  const { webhookId, attempts, accepted, lastError, status, gate } = await sender.deliver(target, message);
  assert.deepEqual({ webhookId, attempts, accepted, lastError, status, gate }, {
    webhookId: message.webhookId, attempts: 1, accepted: false, lastError: "challenge_failed", status: null, gate: "refuse",
  });
  assert.deepEqual(seen.map((request) => request.method), ["POST"]);
  assert.deepEqual(seen[0]?.body, message.body);
  assert.equal(seen.length, 1);
});

test("sender re-checks the pair before the first attempt", async () => {
  const { transport, seen } = recordingTransport(() => ({ status: 200 }));
  const cache = new VerificationCache({ now });
  const verifier = new EndpointVerifier({ transport, allowlist: [PAIR.canonicalUrl], cache, now, nonceSource: () => NONCE });
  const sender = new WebhookSender({ transport, verifier, now, randomBytes });
  const target = { ...TARGET, verificationExpiresAt: NOW };
  const message = sampleEvent();
  const { attempts, accepted, lastError, gate } = await sender.deliver(target, message);
  assert.deepEqual({ attempts, accepted, lastError, gate }, {
    attempts: 0, accepted: false, lastError: "challenge_failed", gate: "refuse",
  });
  assert.deepEqual(seen, []);
});

test("sender asks an unavailable endpoint for its challenge again and keeps the message", async () => {
  for (const recovers of [true, false]) {
    let clock = NOW;
    const now = () => clock;
    const sleeps: number[] = [];
    let challenges = 0;
    const message = sampleEvent();
    const { transport, seen } = recordingTransport((request) => {
      if (request.method === "GET") return { status: 404 };
      if (request.body !== undefined && Buffer.from(request.body).equals(message.body)) return { status: 200 };
      challenges += 1;
      if (recovers && challenges === 2) return { status: 200, body: utf8(JSON.stringify({ challenge: NONCE })) };
      return { status: 503 };
    });
    const verifier = new EndpointVerifier({ transport, now, nonceSource: () => NONCE });
    const sender = new WebhookSender({
      transport, verifier, now, randomBytes,
      sleep: async (ms) => { sleeps.push(ms / 1000); clock += ms / 1000; },
    });
    const outcome = await sender.deliver(TARGET, message);
    const events = seen.filter(({ body }) => body !== undefined && Buffer.from(body).equals(message.body)).length;
    if (recovers) {
      assert.deepEqual([outcome.accepted, outcome.attempts, events, challenges], [true, 1, 1, 2]);
      assert.deepEqual(sleeps, [30]);
    } else {
      assert.deepEqual([outcome.accepted, outcome.attempts, events, challenges], [false, 0, 0, 4]);
      assert.equal(outcome.lastError, "challenge_failed");
    }
  }
});

test("sender does not retry a challenge refused by the address policy", async () => {
  let resolves = 0;
  const transport = new HardenedTransport({
    resolver: { async resolve() { resolves += 1; return ["10.0.0.5"]; } },
    dialer: async () => { throw new Error("must not dial"); },
  });
  const verifier = new EndpointVerifier({ transport, now, nonceSource: () => NONCE });
  const sender = new WebhookSender({
    transport, verifier, now, randomBytes,
    sleep: async () => { throw new Error("must not wait"); },
  });
  const outcome = await sender.deliver(TARGET, sampleEvent());
  assert.equal(outcome.lastError, "challenge_failed");
  assert.ok(resolves > 0);
});
