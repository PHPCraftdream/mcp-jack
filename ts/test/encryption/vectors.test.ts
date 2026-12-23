/** Every shared vector of spec/fixtures/candidate/session-encryption-vectors.json against the SDK codec. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeBase64URL, encodeBase64URL } from "../../src/core/encoding.js";
import * as codec from "../../src/enc1/codec.js";
import { decodePlaintext, encodePlaintext } from "../../src/enc1/plaintext.js";
import { fixture } from "../support/fixtures/index.js";

interface OpenCase { name: string; envelope: string; error?: string; headers?: [string, string][]; body?: string }
interface Vectors {
  session: Record<"aud" | "client_kid" | "request_sig" | "client_private" | "client_public" | "server_private" | "server_public" |
    "sid" | "shared" | "transcript" | "prk" | "k_c2s" | "k_s2c", string>;
  rejected_public_keys: string[];
  plaintext: { name: string; plaintext: string; request: boolean; response: boolean }[];
  request: { seal: { method: string; target: string; mid: string; plaintext: string; envelope: string }[];
    open: (OpenCase & { method: string; target: string })[] };
  response: { seal: { request_sig: string; status: number; rid: string; plaintext: string; envelope: string }[];
    open: (OpenCase & { request_sig: string; status: number })[] };
  stream: { request_sig: string; stream_sid: string; key: string; seal: { seq: number; data: string; wire: string }[];
    open_errors: { name: string; seq: number; wire: string }[] };
}

const vectors = fixture("candidate/session-encryption-vectors.json") as unknown as Vectors;
const bytes = (text: string): Buffer => Buffer.from(decodeBase64URL(text));
const session = vectors.session;
const sid = bytes(session.sid);
const c2s = bytes(session.k_c2s);
const s2c = bytes(session.k_s2c);

test("enc1 vectors: key derivation", () => {
  const clientSeed = bytes(session.client_private);
  const serverSeed = bytes(session.server_private);
  assert.equal(encodeBase64URL(codec.x25519PublicKey(clientSeed)), session.client_public);
  assert.equal(encodeBase64URL(codec.x25519PublicKey(serverSeed)), session.server_public);
  for (const [seed, peer] of [[clientSeed, session.server_public], [serverSeed, session.client_public]] as const) {
    const shared = codec.x25519(seed, bytes(peer));
    assert.ok(shared !== undefined);
    assert.equal(encodeBase64URL(shared), session.shared);
  }
  const transcript = { aud: session.aud, clientKid: session.client_kid, requestSig: session.request_sig,
    clientPublic: bytes(session.client_public), serverPublic: bytes(session.server_public), sid };
  assert.equal(codec.transcript(transcript), session.transcript);
  assert.equal(encodeBase64URL(codec.extract(bytes(session.shared), session.transcript)), session.prk);
  const keys = codec.deriveKeys(clientSeed, bytes(session.server_public), transcript);
  assert.ok(keys !== undefined);
  assert.equal(encodeBase64URL(keys.c2s), session.k_c2s);
  assert.equal(encodeBase64URL(keys.s2c), session.k_s2c);
});

test("enc1 vectors: every low-order public key is rejected", () => {
  assert.ok(vectors.rejected_public_keys.length > 0);
  for (const key of vectors.rejected_public_keys) assert.equal(codec.x25519(bytes(session.client_private), bytes(key)), undefined, key);
});

for (const entry of vectors.plaintext) {
  test(`enc1 vectors: plaintext ${entry.name}`, () => {
    for (const direction of ["request", "response"] as const) {
      assert.equal(decodePlaintext(bytes(entry.plaintext), direction) !== undefined, entry[direction], direction);
    }
  });
}

test("enc1 vectors: request seal", () => {
  for (const entry of vectors.request.seal) {
    const context = { c2s, sid, method: entry.method, target: entry.target };
    assert.equal(encodeBase64URL(codec.sealRequest(context, bytes(entry.mid), bytes(entry.plaintext))), entry.envelope);
    const message = decodePlaintext(bytes(entry.plaintext), "request");
    assert.ok(message !== undefined);
    assert.equal(encodeBase64URL(encodePlaintext(message.headers, message.body, "request") as Buffer), entry.plaintext);
  }
});

for (const entry of vectors.request.open) {
  test(`enc1 vectors: request ${entry.name}`, () => {
    const envelope = bytes(entry.envelope);
    // The server's order: shape, session, then decryption and format.
    const open = (): { code: string } | { headers: unknown; body: string } => {
      if (entry.method !== "POST" || envelope.length < codec.REQUEST_MIN_BYTES) return { code: "invalid_request" };
      if (!sid.equals(codec.requestSessionId(envelope))) return { code: "encryption_session_unknown" };
      const plaintext = codec.openRequest({ c2s, sid, method: entry.method, target: entry.target }, envelope);
      const message = plaintext === undefined ? undefined : decodePlaintext(plaintext, "request");
      return message === undefined ? { code: "decryption_failed" } : { headers: message.headers, body: encodeBase64URL(message.body) };
    };
    assert.deepEqual(open(), entry.error === undefined ? { headers: entry.headers, body: entry.body } : { code: entry.error });
  });
}

test("enc1 vectors: response seal", () => {
  for (const entry of vectors.response.seal) {
    const context = { s2c, sid, requestSig: bytes(entry.request_sig), status: entry.status };
    assert.equal(encodeBase64URL(codec.sealResponse(context, bytes(entry.rid), bytes(entry.plaintext))), entry.envelope);
  }
});

for (const entry of vectors.response.open) {
  test(`enc1 vectors: response ${entry.name}`, () => {
    const envelope = bytes(entry.envelope);
    const open = (): { code: string } | { headers: unknown; body: string } => {
      if (!codec.isResponseEnvelope(envelope)) return { code: "encryption_plaintext_response" };
      const plaintext = codec.openResponse({ s2c, sid, requestSig: bytes(entry.request_sig), status: entry.status }, envelope);
      const message = plaintext === undefined ? undefined : decodePlaintext(plaintext, "response");
      return message === undefined ? { code: "encryption_bad_response" } : { headers: message.headers, body: encodeBase64URL(message.body) };
    };
    assert.deepEqual(open(), entry.error === undefined ? { headers: entry.headers, body: entry.body } : { code: entry.error });
  });
}

test("enc1 vectors: stream frames", () => {
  const key = codec.streamKey(s2c, bytes(vectors.stream.request_sig), bytes(vectors.stream.stream_sid));
  assert.equal(encodeBase64URL(key), vectors.stream.key);
  for (const entry of vectors.stream.seal) {
    assert.equal(codec.sealFrame(key, entry.seq, bytes(entry.data)), entry.wire, String(entry.seq));
    assert.deepEqual(codec.openFrame(key, entry.seq, entry.wire), bytes(entry.data), String(entry.seq));
  }
  for (const name of ["raw-cr", "invalid-utf8"]) assert.ok(vectors.stream.open_errors.some((entry) => entry.name === name), name);
  for (const entry of vectors.stream.open_errors) assert.equal(codec.openFrame(key, entry.seq, entry.wire), undefined, entry.name);
});
