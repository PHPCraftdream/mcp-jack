/**
 * Spec 05 section 6.3: a timed close appends the `events/stream` result unless
 * the last message already answers the request. The Go and Rust tests use the
 * same table.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeBase64URL } from "../../../src/core/encoding.js";
import { StreamPump } from "../../../src/stream/pipeline.js";
import { StreamSigner } from "../../../src/stream/signer.js";
import { verifySignedStream } from "../../../src/stream/verify.js";
import { fixtureNow, seedSignerByName } from "../../support/client-harness.js";

const RESULT = '{"jsonrpc":"2.0","id":1,"result":{}}';
const NOTE = '{"jsonrpc":"2.0","method":"notifications/events/active"}';
const APPENDED =
  '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":1}}}';
const DURATION_MS = 12_345;

const answer = (id: string): string => '{"jsonrpc":"2.0","id":' + id + ',"result":{}}';

/** name, handler messages, whether the close appends, the request id lexeme (default 1). */
const CASES: readonly (readonly [string, readonly string[], boolean, string?])[] = [
  ["same string id", [answer('"a"')], false, '"a"'],
  ["escaped spelling of the id", [answer('"\\u0061"')], true, '"a"'],
  ["neighbouring large integer id", [answer("9007199254740993")], true, "9007199254740992"],
  ["final", [RESULT], false],
  ["final then notification", [RESULT, NOTE], true],
  ["null result", ['{"jsonrpc":"2.0","id":1,"result":null}'], false],
  ["null method", ['{"jsonrpc":"2.0","id":1,"result":{},"method":null}'], true],
  ["foreign id", ['{"jsonrpc":"2.0","id":2,"result":{}}'], true],
  ["result and error", ['{"jsonrpc":"2.0","id":1,"result":{},"error":null}'], true],
  ["neither", ['{"jsonrpc":"2.0","id":1}'], true],
];

for (const [name, messages, appends, requestIdText = "1"] of CASES) {
  test(`stream server: timed close after ${name}`, { timeout: 30_000 }, async () => {
    const key = seedSignerByName("svc");
    const requestSig = encodeBase64URL(new Uint8Array(64));
    const signer = new StreamSigner({ key, requestSig, sid: encodeBase64URL(new Uint8Array(16)), openerTs: fixtureNow, status: 200 });
    let expire: (() => void) | undefined;
    const pump = new StreamPump({
      signer,
      limits: { frameMaxBytes: 4096, maxStreamDurationMs: DURATION_MS },
      now: (): number => fixtureNow,
      requestIdText,
      completion: (): string => APPENDED,
      schedule: (callback, delayMs): unknown => {
        if (delayMs === DURATION_MS) expire = callback;
        return callback;
      },
      cancelSchedule: (): void => undefined,
    });
    const source = new ReadableStream<Uint8Array>({
      start(controller): void {
        for (const message of messages) {
          controller.enqueue(new TextEncoder().encode(`data: ${message}\n\n`));
        }
      },
    });
    const reader = pump.pump(source).getReader();
    const chunks: { bytes: Uint8Array; arrivedAtMs: number }[] = [];
    const take = async (): Promise<boolean> => {
      const step = await reader.read();
      if (step.done) return false;
      chunks.push({ bytes: step.value, arrivedAtMs: 0 });
      return true;
    };
    for (let i = 0; i < messages.length; i++) {
      assert.ok(await take());
    }
    assert.ok(expire !== undefined, "the duration timer is armed");
    expire();
    while (await take()) {
      // drain the close
    }
    const result = verifySignedStream({
      status: 200,
      headers: [["content-type", "text/event-stream"], ["jack-auth", pump.openAuthValue]],
      resolveKey: (kid) => ({ kid, publicKey: key.publicKey() }),
      now: (): number => fixtureNow,
      requestSig,
      chunks,
    });
    assert.deepEqual(result.messages, appends ? [...messages, APPENDED] : [...messages]);
    assert.deepEqual(result.terminal, { state: "ok" });
  });
}

test("stream verify: completion needs this request's id lexeme and a verified end frame", () => {
  const key = seedSignerByName("svc");
  const requestSig = encodeBase64URL(new Uint8Array(64));
  const signer = new StreamSigner({ key, requestSig, sid: encodeBase64URL(new Uint8Array(16)), openerTs: fixtureNow, status: 200 });
  const open = signer.openAuthValue();
  const message = { bytes: signer.frame(answer("9007199254740993"), fixtureNow).bytes, arrivedAtMs: 0 };
  const end = { bytes: signer.end(fixtureNow).bytes, arrivedAtMs: 0 };
  const complete = (requestIdText: string, chunks: readonly (typeof end)[]): boolean | undefined => verifySignedStream({
    status: 200,
    headers: [["content-type", "text/event-stream"], ["jack-auth", open]],
    resolveKey: (kid) => ({ kid, publicKey: key.publicKey() }),
    now: (): number => fixtureNow,
    requestSig,
    requestIdText,
    chunks,
  }).mcpComplete;
  assert.equal(complete("9007199254740993", [message, end]), true);
  assert.equal(complete("9007199254740992", [message, end]), false, "another request's response");
  assert.equal(complete("9007199254740993", [message]), false, "no jack-end");
});
