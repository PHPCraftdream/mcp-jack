/** Encrypted s1 streams (section 4.4): what travels, and what a changed or oversize value does. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { randomBytes } from "node:crypto";
import { decodeBase64URLFixed, encodeBase64URL } from "../../src/core/encoding.js";
import * as codec from "../../src/enc1/codec.js";
import { FRAME_OPENER, FRAME_SEALER } from "../../src/enc1/hooks.js";
import { RequestChannel } from "../../src/client/encryption/channel.js";
import { StreamSigner } from "../../src/stream/signer.js";
import { StreamVerifier } from "../../src/stream/verify.js";
import { ResponseChannel } from "../../src/server/encryption/gate.js";
import { SERVER } from "./support.js";

const NOW = 1_700_000_000;
const requestSig = encodeBase64URL(randomBytes(64));
const s2c = randomBytes(32);
const sid = randomBytes(16);
const streamSid = encodeBase64URL(randomBytes(16));

function server() {
  const channel = new ResponseChannel(Buffer.from(s2c), sid, requestSig, new Uint8Array(0), []);
  const sealer = channel.frames(streamSid);
  channel.close(); // the stream keeps its own key
  return { sealer, signer: new StreamSigner({ key: SERVER, requestSig, sid: streamSid, openerTs: NOW, [FRAME_SEALER]: sealer }) };
}

function client(frameMaxBytes = 1024) {
  const channel = RequestChannel.seal({ sid, keys: { c2s: randomBytes(32), s2c: Buffer.from(s2c) }, discard: () => undefined },
    "POST", "/mcp", [], new Uint8Array(0));
  const opener = channel.frames(requestSig);
  channel.close();
  return new StreamVerifier({ resolveKey: (kid) => (kid === SERVER.kid() ? { kid, publicKey: SERVER.publicKey() } : undefined),
    now: () => NOW, requestSig, frameMaxBytes, [FRAME_OPENER]: opener });
}

function run(build: (signer: StreamSigner) => Uint8Array[], frameMaxBytes?: number) {
  const { signer } = server();
  const verifier = client(frameMaxBytes);
  const frames = build(signer);
  verifier.open(200, [["content-type", "text/event-stream"], ["jack-auth", signer.openAuthValue()]]);
  try {
    for (const frame of frames) verifier.push(frame, 1);
  } catch {
    // the terminal carries the code
  }
  return { result: verifier.end(1), frames };
}

test("enc1 stream: values are encrypted on the wire and decrypted after verification", () => {
  const data = '{"a":\n"secret-marker"}';
  const { result, frames } = run((signer) => [signer.frame(data, NOW).bytes, signer.end(NOW).bytes]);
  assert.deepEqual(result, { messages: [data], terminal: { state: "ok" } });
  assert.ok(!Buffer.from(frames[0]!).includes("secret-marker"));
  assert.match(Buffer.from(frames[1]!).toString(), /^event: jack-end\ndata:\n/);
  const key = codec.streamKey(s2c, decodeBase64URLFixed(requestSig, 64), decodeBase64URLFixed(streamSid, 16));
  const wire = /^data: (.*)$/m.exec(Buffer.from(frames[0]!).toString())![1]!;
  assert.equal(codec.openFrame(key, 0, wire)?.toString(), data);
});

test("enc1 stream: the signal is encrypted and recognised after decryption", () => {
  const { result, frames } = run((signer) => [signer.signal("stream_frame_too_large", 1024, NOW).bytes, signer.end(NOW).bytes]);
  assert.ok(!Buffer.from(frames[0]!).includes("stream_error"));
  assert.deepEqual(result.terminal, { state: "error", code: "stream_frame_too_large", framesVerified: 1 });
});

test("enc1 stream: frameMaxBytes limits the decrypted value", () => {
  const exact = "x".repeat(1024);
  assert.deepEqual(run((signer) => [signer.frame(exact, NOW).bytes, signer.end(NOW).bytes], 1024).result.messages, [exact]);
  const over = run((signer) => [signer.frame(`${exact}x`, NOW).bytes], 1024).result;
  assert.deepEqual(over.messages, []);
  assert.equal(over.terminal.state === "error" && over.terminal.code, "stream_frame_too_large");
});

test("enc1 stream: a signed value that does not decrypt ends the stream", () => {
  const plain = new StreamSigner({ key: SERVER, requestSig, sid: streamSid, openerTs: NOW });
  const verifier = client();
  verifier.open(200, [["content-type", "text/event-stream"], ["jack-auth", plain.openAuthValue()]]);
  assert.throws(() => verifier.push(plain.frame("{}", NOW).bytes, 1), { code: "encryption_bad_response" });
});

for (const [what, value] of [["empty", Buffer.alloc(0)], ["with a raw CR", Buffer.from("a\rdata: forged")],
  ["not UTF-8", Buffer.from([0x22, 0xff, 0x22])]] as const) {
  test(`enc1 stream: a decrypted value that is ${what} never reaches the re-emitted events`, () => {
    const { signer } = server();
    const key = codec.streamKey(s2c, decodeBase64URLFixed(requestSig, 64), decodeBase64URLFixed(streamSid, 16));
    const raw = new StreamSigner({ key: SERVER, requestSig, sid: streamSid, openerTs: NOW });
    const verifier = client();
    verifier.open(200, [["content-type", "text/event-stream"], ["jack-auth", signer.openAuthValue()]]);
    const frame = raw.frame(codec.sealFrame(key, 0, value), NOW);
    assert.throws(() => verifier.push(frame.bytes, 1), { code: "encryption_bad_response" });
  });
}

test("enc1 stream: a sequence number is never encrypted twice", () => {
  const { sealer } = server();
  sealer.seal(0, "a");
  assert.throws(() => sealer.seal(0, "b"), /reused/);
  sealer.close();
  assert.throws(() => sealer.seal(1, "c"), /reused/);
});
