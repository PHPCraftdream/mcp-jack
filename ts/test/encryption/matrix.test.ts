/** Every pair of client and server modes over real sockets (section 5.1): JSON, native, notification, errors, both eras and streams. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { HTTPError } from "../../src/client/errors.js";
import { ModernClient } from "../../src/client/modern.js";
import { openSignedStream } from "../../src/client/stream/session.js";
import { createSigningFetch } from "../../src/client/transport/transport.js";
import { JackError } from "../../src/core/errors.js";
import type { EncryptionMode } from "../../src/enc1/mode.js";
import { buildRequestMirrors } from "../../src/modern/request.js";
import { ALICE, BOB, MARKER, world } from "./support.js";
import type { World } from "./support.js";

const MODES: readonly EncryptionMode[] = ["off", "optional", "required"];

/** The table of section 5.1. */
function expected(client: EncryptionMode, server: EncryptionMode): "plain" | "encrypted" | "refused-by-server" | "refused-by-client" {
  if (client === "off") return server === "required" ? "refused-by-server" : "plain";
  if (server === "off") return client === "required" ? "refused-by-client" : "plain";
  return "encrypted";
}

const hasCode = (code: string) => (error: unknown): boolean =>
  (error instanceof JackError || error instanceof HTTPError) && error.code === code;

/** A modern tools/call that opts in to a stream. */
function streamInit(): { method: string; headers: [string, string][]; body: string } {
  const mirrors = buildRequestMirrors({ version: "2026-07-28", method: "tools/call", params: { name: "stream" } });
  return { method: "POST", headers: [["content-type", "application/json"], ...mirrors.headers.map(([n, v]): [string, string] => [n, v])],
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "stream", _meta: mirrors.meta } }) };
}

async function collect(w: World, client: EncryptionMode): Promise<string[]> {
  const session = await openSignedStream(w.config(ALICE, client), w.endpoint, streamInit());
  const out: string[] = [];
  for await (const message of session.messages()) out.push(message);
  assert.deepEqual((await session.done).terminal, { state: "ok" });
  return out;
}

for (const clientMode of MODES) {
  for (const serverMode of MODES) {
    const outcome = expected(clientMode, serverMode);
    test(`enc1 matrix: ${clientMode} client, ${serverMode} server is ${outcome}`, async (context) => {
      const w = await world(context, { encryption: serverMode, streams: {} });
      const client = w.client(ALICE, clientMode);

      if (outcome === "refused-by-server" || outcome === "refused-by-client") {
        const code = outcome === "refused-by-server" ? "encryption_required" : "encryption_unavailable";
        await assert.rejects(client.callTool("echo", { text: MARKER }), hasCode(code));
        await assert.rejects(client.whoAmI(), hasCode(code));
        await assert.rejects(collect(w, clientMode), outcome === "refused-by-client" ? hasCode(code) : /not an s1 response/);
        assert.equal(w.executed.length, 0);
        if (outcome === "refused-by-client") assert.ok(w.received.every((entry) => entry.kind === "open"), "nothing else was sent");
        return;
      }
      const encrypted = outcome === "encrypted";

      // POST with a JSON answer, legacy era.
      assert.deepEqual(await client.callTool("echo", { text: MARKER }), { echo: { text: MARKER } });
      // Native tool.
      assert.equal((await client.whoAmI()).name, "alice");
      // Notification with 202.
      assert.equal((await client.signedNotify("notifications/initialized", "{}")).status, 202);
      // Signed error answers keep their status and code.
      await assert.rejects(client.adminUserList(), (error: unknown) => error instanceof HTTPError && error.status === 403 && error.code === "admin_required");
      await assert.rejects(client.callTool("jack.nope"), hasCode("operation_denied"));
      const refused = await client.signedRequest("tools/call", '{"name":"boom"}').then((reply) => reply.status, () => "unsigned");
      assert.equal(refused, encrypted ? 500 : "unsigned");

      // Modern era: mirrored headers, an x-mcp-header argument and the era probe.
      for (const era of ["modern", "auto"] as const) {
        const modern = new ModernClient(w.client(BOB, clientMode), { era });
        assert.deepEqual(await modern.call("tools/call", { name: "echo", arguments: { region: MARKER } }), { echo: { region: MARKER } });
        const last = w.executed[w.executed.length - 1]!;
        assert.equal(last.headers.get("mcp-param-region"), MARKER);
        assert.equal(last.headers.get("mcp-name"), "echo");
        assert.equal(last.encrypted, encrypted);
      }

      // Streams through both client doors.
      const messages = await collect(w, clientMode);
      assert.equal(messages.length, 2);
      assert.ok(messages.every((message) => message.includes(MARKER)));
      const fetch = createSigningFetch({ ...w.config(ALICE, clientMode), streams: {} });
      const init = streamInit();
      const response = await fetch(w.endpoint, init);
      assert.equal(await response.text(), messages.map((message) => `event: message\ndata: ${message}\n\n`).join(""));

      // Without opting in, a stream is the signed 501.
      assert.equal((await client.signedRequest("tools/call", '{"name":"stream"}').catch(() => ({ status: 0 }))).status, 501);

      assert.ok(w.executed.every((entry) => entry.encrypted === encrypted), "the handler sees how each request arrived");
      const kinds = w.received.map((entry) => entry.kind);
      assert.equal(kinds.includes("envelope"), encrypted);
      if (encrypted) assert.ok(kinds.every((kind) => kind === "envelope" || kind === "open"), kinds.join());
      else assert.ok(!kinds.includes("envelope"));
    });
  }
}
