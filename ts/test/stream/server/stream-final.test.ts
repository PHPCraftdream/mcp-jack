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

const CASES: readonly (readonly [string, readonly string[], boolean])[] = [
  ["final", [RESULT], false],
  ["final then notification", [RESULT, NOTE], true],
  ["null result", ['{"jsonrpc":"2.0","id":1,"result":null}'], false],
  ["null method", ['{"jsonrpc":"2.0","id":1,"result":{},"method":null}'], true],
  ["foreign id", ['{"jsonrpc":"2.0","id":2,"result":{}}'], true],
  ["result and error", ['{"jsonrpc":"2.0","id":1,"result":{},"error":null}'], true],
  ["neither", ['{"jsonrpc":"2.0","id":1}'], true],
];

for (const [name, messages, appends] of CASES) {
  test(`stream server: timed close after ${name}`, { timeout: 30_000 }, async () => {
    const key = seedSignerByName("svc");
    const requestSig = encodeBase64URL(new Uint8Array(64));
    const signer = new StreamSigner({ key, requestSig, sid: encodeBase64URL(new Uint8Array(16)), openerTs: fixtureNow, status: 200 });
    let expire: (() => void) | undefined;
    const pump = new StreamPump({
      signer,
      limits: { frameMaxBytes: 4096, maxStreamDurationMs: DURATION_MS },
      now: (): number => fixtureNow,
      requestId: 1,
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
