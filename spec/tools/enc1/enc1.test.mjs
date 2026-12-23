import assert from "node:assert/strict";
import { test } from "node:test";
import * as ref from "./reference.mjs";
import { buildVectors } from "./vectors.mjs";

const hex = (text) => Buffer.from(text.replace(/\s/g, ""), "hex");
const v = buildVectors();
const un = ref.unb64u;
const code = (run) => {
  try {
    run();
  } catch (error) {
    return error.code;
  }
  return undefined;
};

test("RFC 7748 section 6.1: X25519", () => {
  const alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  assert.equal(ref.x25519(alice, bobPublic).toString("hex"), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
});

test("RFC 5869 appendix A.1: HKDF-SHA-256", () => {
  const prk = ref.hkdfExtract(hex("000102030405060708090a0b0c"), Buffer.alloc(22, 0x0b));
  assert.equal(prk.toString("hex"), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
  assert.equal(ref.hkdfExpand32(prk, hex("f0f1f2f3f4f5f6f7f8f9")).toString("hex"), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
});

test("RFC 8439 section 2.8.2: ChaCha20-Poly1305", () => {
  const plaintext = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const key = Buffer.from(Array.from({ length: 32 }, (_, i) => 0x80 + i));
  const sealed = ref.aeadSeal(key, hex("070000004041424344454647"), hex("50515253c0c1c2c3c4c5c6c7"), plaintext);
  assert.equal(sealed.subarray(-16).toString("hex"), "1ae10b594f09e26a7e902ecbd0600691");
});

test("both sides derive the same session", () => {
  const s = v.session;
  for (const [own, peer] of [[s.client_private, s.server_public], [s.server_private, s.client_public]]) {
    const keys = ref.deriveSession(ref.x25519(un(own), un(peer)), s.transcript);
    assert.equal(ref.b64u(keys.c2s), s.k_c2s);
    assert.equal(ref.b64u(keys.s2c), s.k_s2c);
  }
  assert.notEqual(s.k_c2s, s.k_s2c);
});

test("low-order public keys are rejected", () => {
  for (const key of v.rejected_public_keys) assert.equal(code(() => ref.x25519(un(v.session.client_private), un(key))), "key_rejected", key);
});

test("plaintext cases", () => {
  for (const c of v.plaintext) {
    for (const direction of ["request", "response"]) {
      assert.equal(ref.decodePlaintext(un(c.plaintext), direction) !== null, c[direction], `${c.name} ${direction}`);
    }
  }
});

test("request and response cases", () => {
  const keys = { c2s: un(v.session.k_c2s), s2c: un(v.session.k_s2c), sid: un(v.session.sid) };
  const check = (c, open) => {
    if (c.error) return assert.equal(code(open), c.error, c.name);
    const message = open();
    assert.deepEqual(message.headers, c.headers, c.name);
    assert.equal(ref.b64u(message.body), c.body, c.name);
  };
  for (const c of v.request.open) check(c, () => ref.openRequest({ ...keys, method: c.method, target: c.target, envelope: un(c.envelope) }));
  for (const c of v.response.open) {
    check(c, () => ref.openResponse({ ...keys, requestSig: un(c.request_sig), status: c.status, envelope: un(c.envelope) }));
  }
});

test("stream cases", () => {
  const key = un(v.stream.key);
  for (const c of v.stream.seal) assert.equal(ref.b64u(ref.openFrame(key, c.seq, c.wire)), c.data);
  for (const c of v.stream.open_errors) assert.equal(code(() => ref.openFrame(key, c.seq, c.wire)), c.error, c.name);
});
