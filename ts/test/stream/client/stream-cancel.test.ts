/**
 * Stopping a verified stream (spec 05 sections 3.7, 4.4 and 4.5): every stop
 * path wakes both views, settles `done`, releases the body and drops listeners.
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { setPumpClockForTests } from "../../../src/client/stream/pump.js";
import { openSignedStream } from "../../../src/client/stream/session.js";
import type { SignedStreamSession, StreamClientOptions } from "../../../src/client/stream/session.js";
import { parseRequestAuth } from "../../../src/core/auth-header.js";
import { encodeBase64URL } from "../../../src/core/encoding.js";
import { StreamVerifyError } from "../../../src/stream/codes.js";
import { StreamSigner } from "../../../src/stream/signer.js";
import { fixtureAud, fixtureNow, seedSignerByName } from "../../support/client-harness.js";

const svcSigner = seedSignerByName("svc");
const clientSigner = seedSignerByName("alice");
const TIMEOUT = { timeout: 10_000 };

const message = (index: number): string => `{"jsonrpc":"2.0","method":"notifications/${index}"}`;

interface Opened {
  readonly session: SignedStreamSession;
  readonly caller: AbortController;
  readonly source: { cancelled: boolean; signal: AbortSignal | undefined };
}

interface OpenOptions {
  readonly frames?: number;
  readonly end?: boolean;
  readonly close?: boolean;
  readonly cancelNeverSettles?: boolean;
  readonly streams?: StreamClientOptions;
}

/** A stream of `frames` messages whose fetch ignores the signal, so only the pump can react to it. */
async function open(options: OpenOptions = {}): Promise<Opened> {
  const caller = new AbortController();
  const source: Opened["source"] = { cancelled: false, signal: undefined };
  const fetchImpl = async (_input: string | Request | URL, init?: RequestInit): Promise<Response> => {
    source.signal = init?.signal ?? undefined;
    const authValue = new Headers(init?.headers).get("jack-auth");
    assert.ok(authValue !== null);
    const signer = new StreamSigner({
      key: svcSigner,
      requestSig: parseRequestAuth([authValue]).sig,
      sid: encodeBase64URL(new Uint8Array(randomBytes(16))),
      openerTs: fixtureNow,
      status: 200,
    });
    const frames = Array.from({ length: options.frames ?? 0 }, (_, index) => signer.frame(message(index), fixtureNow).bytes);
    if (options.end === true) frames.push(signer.end(fixtureNow).bytes);
    const body = new ReadableStream<Uint8Array>({
      start(controller): void {
        for (const frame of frames) controller.enqueue(frame);
        if (options.close === true) controller.close();
      },
      cancel(): Promise<void> | void {
        source.cancelled = true;
        if (options.cancelNeverSettles === true) return new Promise<void>(() => undefined);
      },
    });
    return new Response(body, { status: 200, headers: { "content-type": "text/event-stream", "jack-auth": signer.openAuthValue() } });
  };
  const session = await openSignedStream(
    { aud: fixtureAud, signer: clientSigner, serverKey: svcSigner.publicKey(), clock: (): number => fixtureNow, ...options.streams },
    "https://mcp.test/mcp",
    { method: "POST", signal: caller.signal },
    fetchImpl,
  );
  return { session, caller, source };
}

const truncated = (err: unknown): boolean => err instanceof StreamVerifyError && err.code === "stream_truncated";

/** Keeps the loop alive while a test waits, so a hang ends at the test timeout. */
async function alive(run: () => Promise<void>): Promise<void> {
  const keepAlive = setInterval(() => undefined, 1_000);
  try {
    await run();
  } finally {
    clearInterval(keepAlive);
  }
}

async function readEvents(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<number> {
  let count = 0;
  while (!(await reader.read()).done) count += 1;
  return count;
}

test("stream cancel: an outside abort wakes a pump that waits for its first view", TIMEOUT, () =>
  alive(async () => {
    const { session, caller, source } = await open({ frames: 1 });
    caller.abort();
    const result = await session.done;
    assert.equal(result.terminal.state, "error");
    assert.equal(source.cancelled, true);
  }));

test("stream cancel: an outside abort wakes a pump parked at the queue bound", TIMEOUT, () =>
  alive(async () => {
    const { session, caller, source } = await open({ frames: 20 });
    const messages = session.messages();
    assert.equal((await messages.next()).done, false);
    caller.abort();
    await session.done;
    assert.equal(source.cancelled, true);
  }));

for (const how of ["session.cancel()", "an outside abort"] as const) {
  test(`stream cancel: ${how} ends pending reads of both views`, TIMEOUT, () =>
    alive(async () => {
      const { session, caller, source } = await open();
      const sse = session.sse().getReader().read();
      const next = session.messages().next();
      const settled = Promise.all([assert.rejects(sse, truncated), assert.rejects(next, truncated)]);
      if (how === "session.cancel()") await session.cancel();
      else caller.abort();
      await settled;
      await session.done;
      assert.equal(source.cancelled, true);
    }));
}

test("stream cancel: done settles although the source cancel never does", TIMEOUT, () =>
  alive(async () => {
    const { session } = await open({ cancelNeverSettles: true });
    void session.cancel();
    assert.equal((await session.done).terminal.state, "error");
  }));

test("stream cancel: a normal end drops the caller-signal listener", TIMEOUT, () =>
  alive(async () => {
    const { session, caller, source } = await open({ frames: 1, end: true, close: true });
    assert.equal(await readEvents(session.sse().getReader()), 1);
    assert.deepEqual((await session.done).terminal, { state: "ok" });
    caller.abort();
    assert.equal(source.signal?.aborted, false, "the finished stream no longer listens to the caller");
  }));

test("stream cancel: silence after jack-end stays a success and closes the body", TIMEOUT, () =>
  alive(async () => {
    setPumpClockForTests(() => 0); // the outcome cannot depend on real elapsed time
    try {
      const { session, source } = await open({ frames: 1, end: true, streams: { streamIdleMs: 20 } });
      assert.equal(await readEvents(session.sse().getReader()), 1);
      assert.deepEqual((await session.done).terminal, { state: "ok" });
      assert.equal(source.cancelled, true);
    } finally {
      setPumpClockForTests(undefined);
    }
  }));

test("stream cancel: time parked before a cancel is not server silence", TIMEOUT, () =>
  alive(async () => {
    let clock = 0;
    setPumpClockForTests(() => clock);
    try {
      const { session } = await open();
      clock = 1_000_000;
      await session.cancel();
      assert.deepEqual((await session.done).terminal, { state: "error", code: "stream_truncated", framesVerified: 0 });
    } finally {
      setPumpClockForTests(undefined);
    }
  }));

for (const consumed of [0, 1]) {
  test(`stream cancel: messages() left after ${consumed} values does not stall sse()`, TIMEOUT, () =>
    alive(async () => {
      const { session } = await open({ frames: 20, end: true, close: true });
      const sse = session.sse().getReader();
      const first = sse.read();
      const messages = session.messages();
      for (let i = 0; i < consumed; i++) await messages.next();
      await messages.return?.();
      assert.equal((await first).done, false);
      assert.equal(await readEvents(sse), 19);
      assert.deepEqual((await session.done).terminal, { state: "ok" });
    }));
}

test("stream cancel: return() ends a next() that is still waiting", TIMEOUT, () =>
  alive(async () => {
    const { session } = await open();
    const messages = session.messages();
    const pending = messages.next();
    const returned = messages.return?.();
    assert.equal((await pending).done, true);
    await returned;
    await session.cancel();
  }));
