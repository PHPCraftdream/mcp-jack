/*
 * 05 3.7: the client leaves before the handler returns, or a started stream body fails on a live
 * socket. Every wait ends on a condition; nothing here depends on timing.
 */
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { createServer, request as httpRequest } from "node:http";
import type { IncomingMessage, RequestListener, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { encodeBase64URL } from "../../../src/core/encoding.js";
import { serveNode } from "../../../src/server/http/node.js";
import { jackStream, resolveStreamOptions, startSignedStream, StreamAdmission } from "../../../src/server/http/stream.js";
import { fixtureNow, seedSignerByName } from "../../support/client-harness.js";
import { authOf, newStreamServer, parseFrames, readAll, signedPost, sseResponse } from "../support/stream-harness.js";
import type { StreamHarness } from "../support/stream-harness.js";

const noop = (): void => {};
const SSE = { headers: { "content-type": "text/event-stream" } };

function deferred(): { readonly promise: Promise<void>; readonly resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}

const aborted = (signal: AbortSignal): Promise<void> => new Promise((resolve) => {
  if (signal.aborted) resolve();
  else signal.addEventListener("abort", () => resolve(), { once: true });
});

async function withServer(listener: RequestListener, run: (port: number) => Promise<void>): Promise<void> {
  const server = createServer(listener);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    await run((server.address() as AddressInfo).port);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/** The one slot of this identity takes another stream. */
async function assertSlotFree(harness: StreamHarness): Promise<void> {
  harness.setNext(async () => sseResponse([], { stayOpen: true }));
  const response = await harness.handler(signedPost({ jackAccept: "s1" }).request);
  assert.equal(response.status, 200, "the single slot is free again");
  assert.ok(authOf(response) !== undefined);
  await response.body?.cancel();
}

test("stream server: the fetch adapter takes nothing for a response that comes after the abort", { timeout: 30_000 }, async () => {
  const harness = newStreamServer({ streams: { maxConcurrentStreams: 1 } });
  const client = new AbortController();
  const cancelled = deferred();
  harness.setNext(async () => {
    client.abort();
    return sseResponse([], { stayOpen: true, onCancel: cancelled.resolve });
  });
  const signed = signedPost({ jackAccept: "s1" });
  const response = await harness.handler(new Request(signed.request.url, {
    method: "POST", headers: signed.request.headers, body: signed.body, signal: client.signal,
  }));
  await cancelled.promise;
  assert.equal(response.body, null, "no stream is built");
  assert.ok(!authOf(response), "no key signs an answer nobody reads");
  await assertSlotFree(harness);
});

test("stream server: a fetch abort ends a started stream nobody cancels, and frees the slot", { timeout: 30_000 }, async () => {
  const harness = newStreamServer({ streams: { maxConcurrentStreams: 1 } });
  const client = new AbortController();
  const cancelled = deferred();
  harness.setNext(async () => sseResponse(['data: {"jsonrpc":"2.0","method":"notifications/events/active"}\n\n'],
    { stayOpen: true, onCancel: cancelled.resolve }));
  const signed = signedPost({ jackAccept: "s1" });
  const request = new Request(signed.request.url, {
    method: "POST", headers: signed.request.headers, body: signed.body, signal: client.signal,
  });
  const response = await harness.handler(request);
  assert.equal(response.status, 200);
  client.abort();
  assert.ok(request.signal.aborted);
  await assertSlotFree(harness);
  await cancelled.promise;
  assert.ok(parseFrames(await readAll(response)).every((frame) => frame.kind !== "jack-end"), "no end frame for a gone client");
});

test("stream server: the slot and the key lease of an aborted stream are released once", { timeout: 30_000 }, async () => {
  const abort = new AbortController();
  const admission = new StreamAdmission(1);
  let released = 0;
  const response = startSignedStream({
    options: resolveStreamOptions(undefined),
    admission,
    identity: "alice",
    sid: encodeBase64URL(new Uint8Array(16)),
    rpcId: "1",
    abort,
    handlerResponse: new Response(new ReadableStream<Uint8Array>(), SSE),
    body: new Uint8Array(0),
    clock: () => fixtureNow,
    requestSig: encodeBase64URL(new Uint8Array(64)),
    tool: "",
    openKey: () => ({ key: seedSignerByName("svc"), openerTs: fixtureNow, release: () => { released += 1; } }),
    refuseLimit: () => new Response(null, { status: 429 }),
    refuseRotation: () => new Response(null, { status: 503 }),
  });
  abort.abort();
  assert.equal(released, 1);
  assert.ok(admission.acquire("alice") !== undefined, "the slot is free");
  const reader = (response.body as ReadableStream<Uint8Array>).getReader();
  assert.equal((await reader.read()).done, true, "not a byte follows the abort");
  await reader.cancel();
  assert.equal(released, 1);
});

test("stream server: the node adapter cancels a silent body returned after the disconnect", { timeout: 30_000 }, async () => {
  const req = new EventEmitter() as IncomingMessage;
  Object.assign(req, { headers: { "content-length": "0" }, rawHeaders: [], url: "/mcp", method: "POST", complete: true });
  const res = new EventEmitter() as ServerResponse;
  Object.assign(res, { destroyed: false, writableEnded: false });
  const entered = deferred();
  const gate = deferred();
  const cancelled = deferred();
  serveNode(async () => {
    entered.resolve();
    await gate.promise;
    return new Response(new ReadableStream<Uint8Array>({ cancel: cancelled.resolve }), SSE);
  })(req, res);
  req.emit("end");
  await entered.promise;
  Object.assign(res, { destroyed: true });
  res.emit("close");
  gate.resolve();
  await cancelled.promise;
});

test("stream server: a disconnect before the handler returns frees the single slot", { timeout: 30_000 }, async () => {
  const harness = newStreamServer({ streams: { maxConcurrentStreams: 1 } });
  const entered = deferred();
  const cancelled = deferred();
  harness.setNext(async (req) => {
    const signal = jackStream(req)?.signal;
    assert.ok(signal !== undefined);
    entered.resolve();
    await aborted(signal);
    return sseResponse([], { stayOpen: true, onCancel: cancelled.resolve });
  });
  await withServer(serveNode(harness.handler), async (port) => {
    const signed = signedPost({ jackAccept: "s1" });
    const headers: Record<string, string> = {};
    signed.request.headers.forEach((value: string, name: string) => { headers[name] = value; });
    headers["content-length"] = String(Buffer.byteLength(signed.body, "utf-8"));
    const client = httpRequest({ host: "127.0.0.1", port, path: "/mcp", method: "POST", headers, agent: false });
    client.on("error", noop);
    client.end(signed.body);
    await entered.promise;
    client.destroy();
    await cancelled.promise;
    await assertSlotFree(harness);
  });
});

test("stream server: the node adapter ends the response when the body fails on a live socket", { timeout: 30_000 }, async () => {
  const delivered = deferred();
  const source = new ReadableStream<Uint8Array>({
    start(controller): void {
      controller.enqueue(new TextEncoder().encode("data: one\n\n"));
      void delivered.promise.then(() => controller.error(new Error("source failed")));
    },
  });
  await withServer(serveNode(async () => new Response(source, SSE)), async (port) => {
    const client = httpRequest({ host: "127.0.0.1", port, path: "/mcp", method: "POST", agent: false });
    client.on("error", noop);
    let received = "";
    const closed = deferred();
    client.on("response", (res) => {
      res.on("error", noop);
      res.on("data", (chunk: Buffer) => {
        received += chunk.toString("utf-8");
        delivered.resolve();
      });
      res.on("close", closed.resolve);
    });
    client.end();
    await closed.promise;
    assert.equal(received, "data: one\n\n", "the response ends where it broke, with nothing added");
  });
});

test("stream server: the node adapter drops the socket when the stream headers cannot be written", { timeout: 30_000 }, async () => {
  const req = new EventEmitter() as IncomingMessage;
  Object.assign(req, { headers: { "content-length": "0" }, rawHeaders: [], url: "/mcp", method: "POST", complete: true });
  const res = new EventEmitter() as ServerResponse;
  const destroyed = deferred();
  Object.assign(res, {
    destroyed: false, writableEnded: false, setHeader: noop,
    flushHeaders: (): void => { throw new Error("headers refused"); },
    destroy: destroyed.resolve,
  });
  serveNode(async () => new Response(new ReadableStream<Uint8Array>(), SSE))(req, res);
  req.emit("end");
  await destroyed.promise;
});
