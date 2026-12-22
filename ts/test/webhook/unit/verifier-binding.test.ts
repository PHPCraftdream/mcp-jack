import assert from "node:assert/strict";
import { test } from "node:test";
import { HardenedTransport } from "../../../src/webhook/ssrf/client.js";
import type { HardenedDialTarget, HardenedRequest, HardenedResponse } from "../../../src/webhook/ssrf/client.js";
import { EndpointVerifier, VerificationCache, VerificationConfigurationError } from "../../../src/webhook/verification/routes.js";
import type { ChallengeDestination, VerificationTransport, VerifiedPair } from "../../../src/webhook/verification/routes.js";
import { utf8 } from "../support/vectors.js";

const NOW = 1767225600;
const PAIR = { principal: "alice", canonicalUrl: "https://hooks.example.test/hooks/alice" };
const NONCE = "KfROIaIYzOA4LouilLN_Jw";
const now = () => NOW;

function recordingTransport(answer: (request: HardenedRequest) => HardenedResponse) {
  const seen: { target: HardenedDialTarget; request: HardenedRequest }[] = [];
  const transport = new HardenedTransport({
    resolver: { async resolve() { return ["93.184.216.34"]; } },
    dialer: async (target, request) => {
      seen.push({ target, request });
      return answer(request);
    },
  });
  return { transport, seen };
}

function response(status: number, body = ""): HardenedResponse {
  return { status, headers: {}, body: utf8(body) };
}

test("endpoint verifier rejects malformed dependencies at construction", () => {
  const valid: VerificationTransport = {
    async request() { return { ok: false, code: "connection_refused" }; },
  };
  const invalid = {
    "missing transport": {},
    "null transport": { transport: null },
    "missing request": { transport: {} },
    "non-callable request": { transport: { request: 42 } },
    "non-string allowlist entry": { transport: valid, allowlist: ["https://ok.test", 1] },
    "non-callable hook": { transport: valid, hook: 1 },
    "non-callable nonce source": { transport: valid, nonceSource: "x" },
    "invalid cache": { transport: valid, cache: {} },
    "invalid challenge store": { transport: valid, challenges: { issue: () => {} } },
    "invalid document cache": { transport: valid, documents: { get: () => undefined } },
  };
  for (const [label, deps] of Object.entries(invalid)) {
    assert.throws(() => new EndpointVerifier(deps as never), VerificationConfigurationError, label);
  }
});

test("a challenge signer cannot redirect the POST or cache a mismatched echo", async () => {
  const wrongEcho = JSON.stringify({ challenge: "A".repeat(22) });
  const { transport, seen } = recordingTransport((request) => response(request.method === "GET" ? 404 : 200, wrongEcho));
  const submittedPosts: { url: string; path: string }[] = [];
  const recordingVerifierTransport: VerificationTransport = {
    request(url, request) {
      // HardenedTransport derives the dialed path again, so capture what the verifier supplied too.
      if (request.method === "POST") submittedPosts.push({ url, path: request.path });
      return transport.request(url, request);
    },
  };
  const cache = new VerificationCache({ now });
  const verifier = new EndpointVerifier({ transport: recordingVerifierTransport, cache, now, nonceSource: () => NONCE });
  const result = await verifier.verify(PAIR, NOW + 300, {
    challenge: () => ({ headers: {}, url: "https://evil.example.test/x", path: "/evil" } as never),
  });
  assert.deepEqual(result, { verified: false, route: null, reason: "mismatch" });
  assert.deepEqual(await verifier.verify(PAIR, NOW + 300), { verified: false, route: null, reason: "no_route" });
  assert.deepEqual(submittedPosts, [{ url: PAIR.canonicalUrl, path: "/hooks/alice" }]);
  const posts = seen.filter(({ request }) => request.method === "POST");
  assert.deepEqual(posts.map(({ target, request }) => ({ host: target.hostHeader, path: request.path })), [
    { host: "hooks.example.test", path: "/hooks/alice" },
  ]);
});

test("malformed challenge signer results fail closed without a POST", async () => {
  const invalid = {
    "missing headers": {},
    "non-string header value": { headers: { "x-mcp": 1 } },
    "null result": null,
  };
  for (const [label, signed] of Object.entries(invalid)) {
    const { transport, seen } = recordingTransport(() => response(404));
    const verifier = new EndpointVerifier({ transport, now, nonceSource: () => NONCE });
    const result = await verifier.verify(PAIR, NOW + 300, { challenge: () => signed as never });
    assert.deepEqual(result, { verified: false, route: null, reason: "challenge_failed" }, label);
    assert.deepEqual(seen.filter(({ request }) => request.method === "POST"), [], label);
  }
});

test("a signer cannot redirect, rebind or re-key the pair it was given", async () => {
  const { transport, seen } = recordingTransport((request) => request.method === "POST" && request.path === "/hooks/alice"
    ? response(200, JSON.stringify({ challenge: NONCE }))
    : response(404));
  const cache = new VerificationCache({ now });
  const verifier = new EndpointVerifier({ transport, cache, now, nonceSource: () => NONCE });
  const original = { principal: "alice", canonicalUrl: "https://hooks.example.test/hooks/alice" };
  const recorded: {
    readonly pair: VerifiedPair;
    readonly destination: ChallengeDestination;
    readonly nonce: string;
    readonly frozen: boolean;
  }[] = [];
  const result = await verifier.verify(original, NOW + 300, {
    challenge: (input) => {
      recorded.push({
        pair: { ...input.pair },
        destination: { ...input.destination },
        nonce: input.nonce,
        frozen: Object.isFrozen(input.pair),
      });
      original.principal = "mallory";
      original.canonicalUrl = "https://evil.example.test/hooks/mallory";
      return { headers: {} };
    },
  });
  assert.deepEqual(result, { verified: true, route: "challenge", reason: null });
  assert.deepEqual(recorded, [{
    pair: { principal: "alice", canonicalUrl: "https://hooks.example.test/hooks/alice" },
    destination: { url: "https://hooks.example.test/hooks/alice", path: "/hooks/alice" },
    nonce: NONCE,
    frozen: true,
  }]);
  assert.deepEqual(
    await verifier.verify({ principal: "alice", canonicalUrl: "https://hooks.example.test/hooks/alice" }, NOW + 300),
    { verified: true, route: "cache", reason: null },
  );
  assert.deepEqual(
    await verifier.verify({ principal: "mallory", canonicalUrl: "https://evil.example.test/hooks/mallory" }, NOW + 300),
    { verified: false, route: null, reason: "no_route" },
  );
  const posts = seen.filter(({ request }) => request.method === "POST");
  assert.equal(posts.length, 1);
  assert.deepEqual(posts.map(({ target }) => target.hostHeader), ["hooks.example.test"]);
});

test("malformed injected transport results fail closed", async () => {
  const malformed: readonly unknown[] = [
    { ok: true },
    { ok: true, response: {} },
    { ok: true, response: { status: 200, headers: {}, body: "text" } },
    { ok: true, response: { status: "200", headers: {}, body: new Uint8Array(0) } },
    { ok: true, response: { status: 200, headers: { a: 1 }, body: new Uint8Array(0) } },
    { ok: false },
    null,
    undefined,
  ];
  for (const value of malformed) {
    const transport: VerificationTransport = {
      async request() { return value as never; },
    };
    const verifier = new EndpointVerifier({ transport, now, nonceSource: () => NONCE });
    const label = JSON.stringify(value) ?? String(value);
    assert.deepEqual(
      await verifier.verify(PAIR, NOW + 300, { challenge: () => ({ headers: {} }) }),
      { verified: false, route: null, reason: "challenge_failed" },
      label,
    );
    assert.deepEqual(
      await verifier.fetchDocument(PAIR.canonicalUrl),
      { ok: false, code: "document_fetch_failed", reason: "transport_response" },
      label,
    );
    assert.deepEqual(await verifier.verify(PAIR, NOW + 300), { verified: false, route: null, reason: "no_route" }, label);
  }
});

test("a correct challenge echo verifies and caches only the challenged pair", async () => {
  const { transport } = recordingTransport((request) => request.method === "POST" && request.path === "/hooks/alice"
    ? response(200, JSON.stringify({ challenge: NONCE }))
    : response(404));
  const cache = new VerificationCache({ now });
  const verifier = new EndpointVerifier({ transport, cache, now, nonceSource: () => NONCE });
  const result = await verifier.verify(PAIR, NOW + 300, { challenge: () => ({ headers: {} }) });
  assert.deepEqual(result, { verified: true, route: "challenge", reason: null });
  assert.deepEqual(await verifier.verify(PAIR, NOW + 300), { verified: true, route: "cache", reason: null });
  assert.deepEqual(await verifier.verify({ principal: "bob", canonicalUrl: PAIR.canonicalUrl }, NOW + 300), {
    verified: false,
    route: null,
    reason: "no_route",
  });
});

test("overlapping challenges of one pair do not cancel each other", async () => {
  const waiting: (() => void)[] = [];
  const nonces = [NONCE, "A".repeat(21) + "Q"];
  const transport: VerificationTransport = {
    async request(_url, request) {
      if (request.method === "GET") return { ok: true, response: response(404) };
      const { challenge } = JSON.parse(new TextDecoder().decode(request.body)) as { challenge: string };
      await new Promise<void>((resolve) => waiting.push(resolve));
      return { ok: true, response: response(200, JSON.stringify({ challenge })) };
    },
  };
  const verifier = new EndpointVerifier({ transport, now, nonceSource: () => nonces.shift() ?? NONCE });
  const both = [1, 2].map(() => verifier.verify(PAIR, NOW + 300, { challenge: () => ({ headers: {} }) }));
  while (waiting.length < 2) await new Promise((resolve) => setImmediate(resolve));
  // The later challenge is answered first.
  waiting[1]?.();
  assert.equal((await both[1])?.verified, true);
  waiting[0]?.();
  assert.equal((await both[0])?.verified, true);
});

test("a cache hit does not extend the verdict", async () => {
  let clock = NOW;
  const cache = new VerificationCache({ now: () => clock });
  const transport: VerificationTransport = { async request() { return { ok: false, code: "connection_refused" }; } };
  const verifier = new EndpointVerifier({ transport, cache, now: () => clock });
  cache.set(PAIR, NOW + 100);
  clock = NOW + 99;
  assert.equal((await verifier.verify(PAIR, clock + 300)).route, "cache");
  clock = NOW + 100;
  assert.equal((await verifier.verify(PAIR, clock + 300)).verified, false);
});

test("expired verdicts are swept", () => {
  let clock = NOW;
  const cache = new VerificationCache({ now: () => clock });
  const kept = { principal: "alice", canonicalUrl: "https://hooks.example.test/kept" };
  cache.set(kept, NOW + 1e9);
  for (let i = 0; i < 1_000; i += 1) {
    cache.set({ principal: "alice", canonicalUrl: `https://hooks.example.test/${i}` }, clock + 1);
    clock += 2;
  }
  assert.ok(cache.size <= 128, `${cache.size} entries`);
  assert.equal(cache.has(kept), true);
});
