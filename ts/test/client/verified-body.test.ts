/** A verified RPC response is collected once: the client takes the transport's bytes. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { newFixtureClient, newTestServer, rpcResultBody, seedSignerByName } from "../support/client-harness.js";

test("the client does not read the verified Response a second time", async () => {
  const server = newTestServer();
  server.handle = (auth) => server.writeSignedJSON(auth, 200, rpcResultBody('{"ok":true}'));
  const client = newFixtureClient(server, seedSignerByName("alice"), "AAAAAAAAAAAAAAAAAAAAAA");
  const body = Object.getOwnPropertyDescriptor(Response.prototype, "body");
  assert.ok(body?.get !== undefined);
  const get = body.get;
  const read = new Set<Response>();
  Object.defineProperty(Response.prototype, "body", {
    ...body,
    get(this: Response): unknown {
      read.add(this);
      return get.call(this);
    },
  });
  try {
    assert.deepEqual(await client.callTool("echo"), { ok: true });
  } finally {
    Object.defineProperty(Response.prototype, "body", body);
  }
  assert.equal(read.size, 1, "only the received response is read, not the verified copy");
});
