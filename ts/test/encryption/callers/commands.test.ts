/** The management commands with the `encryption` member of the client configuration (07 sections 5 and 6). */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { InMemorySigner } from "../../../src/client/signing/signer.js";
import { encodeBase64URL, keyId } from "../../../src/core/encoding.js";
import { privateDirectory, privateFile, run, succeed } from "../../commands/support.js";
import { AUD, ROOT, SERVER, world } from "../support.js";
import type { ServerOptions, World } from "../support.js";

const REMOTE = "jack: remote call failed; no retry performed\n";
const seedOf = (name: string): Buffer => createHash("sha256").update(`enc1 test ${name}`).digest();
const kinds = (w: World): string[] => w.received.splice(0).map((entry) => entry.kind);

async function setup(context: TestContext, server: ServerOptions) {
  const w = await world(context, server);
  const dir = privateDirectory(context);
  const path = (name: string): string => join(dir, name);
  privateFile(path("root.seed"), seedOf("root"));
  const config = (name: string, extra: Record<string, unknown>, keyFile = path("root.seed")): string =>
    privateFile(path(name), JSON.stringify({ version: 1, endpoint: w.endpoint, aud: AUD,
      server_public_key: encodeBase64URL(SERVER.publicKey()), server_kid: keyId(SERVER.publicKey()), key_file: keyFile,
      key_format: "raw-seed", call_timeout_ms: 30000, ...extra }));
  return { w, path, config };
}

for (const era of ["legacy", "modern"] as const) {
  test(`commands open one session and send one encrypted request (${era})`, async (context) => {
    const { w, path, config } = await setup(context, { encryption: "required" });
    const file = config("root.json", { encryption: "required", era });
    const whoami = await succeed("whoami", "--config", file);
    assert.equal(whoami, `{"kid":"${ROOT.kid()}","name":"root","admin":true,"not_before":null,"not_after":null}\n`);
    const [open, sealed] = w.received.splice(0);
    const meta = era === "modern"
      ? '"_meta":\\{"io.modelcontextprotocol/clientCapabilities":\\{\\},"io.modelcontextprotocol/protocolVersion":"2026-07-28"\\},'
      : "";
    assert.match(open!.body.toString("utf8"), new RegExp(
      `^\\{"id":1,"jsonrpc":"2.0","method":"tools/call","params":\\{${meta}"arguments":\\{"public_key":"[A-Za-z0-9_-]{43}","suite":"enc1"\\},"name":"jack.session.open"\\}\\}$`));
    assert.equal(sealed!.kind, "envelope");
    assert.equal(sealed!.headers["content-type"], "application/jack-encrypted");
    assert.deepEqual(Object.keys(sealed!.headers).filter((name) => name.startsWith("mcp-")), []);
    assert.equal(w.executed.length, 0);

    for (const args of [["user-list"], ["user-get", "--kid", ROOT.kid()], ["invite-list"],
      ["invite-create", "--invite-file", path(`invite-${era}`), "--admin", "false"]]) {
      await succeed(args[0]!, "--config", file, ...args.slice(1));
      assert.deepEqual(kinds(w), ["open", "envelope"], args[0]);
    }
    assert.equal(readFileSync(path(`invite-${era}`)).length, 43);

    // Enrollment is always unencrypted.
    await succeed("keygen", "user", "--secret", path("new.seed"), "--public", path("new.pub"));
    const newcomer = config("new.json", { encryption: "required", era }, path("new.seed"));
    await succeed("enroll", "--config", newcomer, "--invite-file", path(`invite-${era}`), "--name", "newcomer");
    assert.deepEqual(kinds(w), ["tools/call jack.enroll"]);

    await succeed("key-rotate", "--config", newcomer, "--new-key-file", path("next.seed"));
    assert.deepEqual(kinds(w), ["open", "envelope"]);
    const rotated = config("next.json", { encryption: "required", era }, path("next.seed"));
    assert.ok((await succeed("whoami", "--config", rotated)).includes(new InMemorySigner(readFileSync(path("next.seed"))).kid()));
  });
}

test("commands downgrade only on a verified refusal of the opening, and only when optional", async (context) => {
  const { w, config } = await setup(context, { encryption: "off" });
  const optional = config("optional.json", { encryption: "optional" });
  await succeed("whoami", "--config", optional);
  assert.deepEqual(kinds(w), ["open", "tools/call jack.whoami"]);

  assert.deepEqual(await run("whoami", "--config", config("required.json", { encryption: "required" })),
    { status: 1, out: "", err: REMOTE });
  assert.deepEqual(kinds(w), ["open"]);

  w.restart({ encryption: "required" });
  assert.deepEqual(await run("whoami", "--config", config("off.json", { encryption: "off" })),
    { status: 1, out: "", err: "jack: authenticated HTTP 403; no retry performed\n" });
});

test("a command repeats nothing after encryption_session_unknown", async (context) => {
  const { w, config } = await setup(context, { encryption: "optional" });
  w.onReceived = (entry) => {
    if (entry.kind === "open") w.restart({ encryption: "optional" });
  };
  assert.deepEqual(await run("whoami", "--config", config("root.json", { encryption: "optional" })),
    { status: 1, out: "", err: "jack: authenticated HTTP 409; no retry performed\n" });
  assert.deepEqual(kinds(w), ["open", "envelope"]);
});

test("a failed opening ends the command without its request", async (context) => {
  const { w, config } = await setup(context, { encryption: "optional", encryptionLimits: { totalSessions: 1, sessionsPerKey: 1 } });
  await w.client(new InMemorySigner(seedOf("alice")), "required").callTool("echo");
  kinds(w);
  assert.deepEqual(await run("whoami", "--config", config("root.json", { encryption: "optional" })),
    { status: 1, out: "", err: REMOTE });
  assert.deepEqual(kinds(w), ["open"]);
});
