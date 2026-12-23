/** Fuzzing of the enc1 envelope, plaintext and frame parsers from the shared vectors. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeBase64URL } from "../../../src/core/encoding.js";
import * as codec from "../../../src/enc1/codec.js";
import { decodePlaintext, encodePlaintext } from "../../../src/enc1/plaintext.js";
import { fixture } from "../../support/fixtures/index.js";
import { mutateBytes, random, runProperty, settings, spliceBytes } from "../helper.js";

interface Vectors {
  session: { sid: string; k_c2s: string; k_s2c: string };
  plaintext: { plaintext: string }[];
  request: { seal: { method: string; target: string; envelope: string }[] };
  response: { seal: { request_sig: string; status: number; envelope: string }[] };
  stream: { key: string; seal: { seq: number; wire: string }[] };
}

const vectors = fixture("candidate/session-encryption-vectors.json") as unknown as Vectors;
const bytes = (text: string): Buffer => Buffer.from(decodeBase64URL(text));

function mutant(corpus: readonly Buffer[], next: () => number): Uint8Array {
  const pick = (): Buffer => corpus[Math.floor(next() * corpus.length)]!;
  let value: Uint8Array = pick();
  if (next() < 0.2) value = spliceBytes(value, pick(), next() * value.length);
  for (let i = Math.floor(next() * 3); i >= 0; i--) value = mutateBytes(value, next);
  return value;
}

test("fuzz enc1 plaintext parser", () => {
  const { seed, iterations } = settings();
  const next = random(seed);
  const corpus = vectors.plaintext.map((entry) => bytes(entry.plaintext));
  for (let i = 0; i < iterations; i++) {
    const input = mutant(corpus, next);
    runProperty(seed, i, Buffer.from(input).toString("base64url"), () => {
      for (const direction of ["request", "response"] as const) {
        const message = decodePlaintext(input, direction);
        if (message === undefined) continue;
        // What was accepted is what an SDK could have sent: it survives a round trip.
        for (const [name, value] of message.headers) {
          assert.ok(name.startsWith("mcp-") || (direction === "response" && name === "content-type"), name);
          assert.ok(!/[\r\n\0]/.test(value));
        }
        const again = encodePlaintext(message.headers, message.body, direction);
        // Compact JSON is never longer than the block it was read from.
        assert.ok(again !== undefined);
        assert.deepEqual(decodePlaintext(again, direction)?.headers, message.headers);
      }
    });
  }
});

test("fuzz enc1 envelope parsers", () => {
  const { seed, iterations } = settings();
  const next = random(seed);
  const sid = bytes(vectors.session.sid);
  const request = vectors.request.seal[0]!;
  const response = vectors.response.seal[0]!;
  const corpus = [bytes(request.envelope), bytes(response.envelope), Buffer.from("JKE1"), Buffer.from("JKR1")];
  for (let i = 0; i < iterations; i++) {
    const input = mutant(corpus, next);
    runProperty(seed, i, Buffer.from(input).toString("base64url"), () => {
      const asRequest = codec.openRequest({ c2s: bytes(vectors.session.k_c2s), sid, method: request.method, target: request.target }, input);
      // Authenticated: only the untouched envelope opens (the sid bytes are checked before, by lookup).
      if (asRequest !== undefined) {
        assert.deepEqual(Buffer.from(input.subarray(20)), corpus[0]!.subarray(20));
      }
      const asResponse = codec.openResponse({ s2c: bytes(vectors.session.k_s2c), sid, requestSig: bytes(response.request_sig),
        status: response.status }, input);
      if (asResponse !== undefined) assert.deepEqual(Buffer.from(input), corpus[1]);
    });
  }
});

test("fuzz enc1 stream values", () => {
  const { seed, iterations } = settings();
  const next = random(seed);
  const key = bytes(vectors.stream.key);
  const corpus = vectors.stream.seal.map((entry) => Buffer.from(entry.wire));
  const wires = new Map(vectors.stream.seal.map((entry) => [entry.seq, entry.wire]));
  for (let i = 0; i < iterations; i++) {
    const entry = vectors.stream.seal[Math.floor(next() * vectors.stream.seal.length)]!;
    const input = Buffer.from(mutant(corpus, next)).toString("latin1");
    runProperty(seed, i, input, () => {
      if (codec.openFrame(key, entry.seq, input) !== undefined) assert.equal(input, wires.get(entry.seq));
    });
  }
});
