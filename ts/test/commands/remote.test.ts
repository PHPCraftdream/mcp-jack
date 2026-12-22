import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { parseRequestAuth } from "../../src/core/auth-header.js";
import { verify } from "../../src/core/ed25519.js";
import { encodeBase64URL } from "../../src/core/encoding.js";
import { inviteIdOf, requestSigningString } from "../../src/core/signing.js";
import { openFileState } from "../../src/server/registry/state-file.js";
import { ClientUserKey } from "../../src/user-key/key.js";
import { AUD, SERVER_SEED, clientConfig, privateDirectory, refused, run, sdkServer, seedKid, succeed } from "./support.js";

const REMOTE = "remote call failed; no retry performed";

/** A bootstrapped server with the key of its first administrator, not yet enrolled. */
async function world(context: TestContext) {
  const dir = privateDirectory(context);
  const path = (name: string): string => join(dir, name);
  await succeed("bootstrap", "--state", path("state"), "--invite-file", path("invite"));
  await succeed("keygen", "user", "--secret", path("admin.seed"), "--public", path("admin.pub"));
  await succeed("keygen", "user", "--secret", path("user.seed"), "--public", path("user.pub"));
  const server = await sdkServer(context, openFileState(path("state")));
  const config = clientConfig(dir, "admin.json", server.endpoint, path("admin.seed"));
  return { dir, path, server, config, adminKid: seedKid(path("admin.seed")), userKid: seedKid(path("user.seed")) };
}

/** The one request of a command: its exact body, a valid signature and the mirrored headers. */
function oneRequest(seen: { method: string; url: string; headers: Record<string, unknown>; body: Buffer }[], kid: string, seed: string,
  tool: string, args: string, modern = false): void {
  assert.equal(seen.length, 1, tool);
  const request = seen[0]!;
  const meta = modern ? '"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/protocolVersion":"2026-07-28"},' : "";
  assert.equal(request.body.toString("utf8"), `{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{${meta}"arguments":${args},"name":"${tool}"}}`);
  assert.equal(request.method, "POST");
  assert.equal(request.headers["content-type"], "application/json");
  assert.equal(request.headers["accept"], "application/json, text/event-stream");
  assert.equal(request.headers["mcp-protocol-version"], modern ? "2026-07-28" : "2025-11-25");
  assert.equal(request.headers["mcp-method"], modern ? "tools/call" : undefined);
  assert.equal(request.headers["mcp-name"], modern ? tool : undefined);
  const auth = parseRequestAuth([request.headers["jack-auth"] as string]);
  assert.equal(auth.kid, kid);
  const signed = requestSigningString("POST", request.url, AUD, auth.kid, auth.ts, auth.nonce, request.body);
  assert.ok(verify(new ClientUserKey(readFileSync(seed)).publicKey(), Buffer.from(signed), Buffer.from(auth.sig, "base64url")));
  seen.length = 0;
}

for (const modern of [false, true]) {
  test(`every remote command against the SDK server (${modern ? "modern" : "legacy"})`, async (context) => {
    const { dir, path, server, adminKid, userKid } = await world(context);
    const era = modern ? { era: "modern" } : { era: "auto" };
    const config = clientConfig(dir, "a.json", server.endpoint, path("admin.seed"), era);
    const outputs: string[] = [];
    const secrets = [path(""), readFileSync(path("invite"), "utf8")];
    for (const name of ["admin.seed", "user.seed"]) {
      secrets.push(encodeBase64URL(readFileSync(path(name))), readFileSync(path(name)).toString("hex"));
    }
    secrets.push(encodeBase64URL(SERVER_SEED));
    let kid = adminKid;
    let seed = path("admin.seed");
    const command = async (tool: string, args: string, ...line: string[]): Promise<string> => {
      const out = await succeed(...line);
      oneRequest(server.seen, kid, seed, tool, args, modern);
      outputs.push(out);
      return out;
    };

    assert.equal(await succeed("enroll", "--config", config, "--invite-file", path("invite"), "--name", "root"), "");
    assert.equal(server.seen.length, 1);
    const sent = JSON.parse(server.seen[0]!.body.toString("utf8")) as { params: { name: string; arguments: Record<string, string> } };
    assert.equal(sent.params.name, "jack.enroll");
    assert.deepEqual(Object.keys(sent.params.arguments), ["invite_key", "invite_proof", "name", "public_key"]);
    assert.ok(!server.seen[0]!.body.includes(secrets[1]!), "the code is never sent");
    server.seen.length = 0;

    const me = `{"kid":"${kid}","name":"root","admin":true,"not_before":null,"not_after":null}\n`;
    assert.equal(await command("jack.whoami", "{}", "whoami", "--config", config), me);

    const userPublic = encodeBase64URL(new ClientUserKey(readFileSync(path("user.seed"))).publicKey());
    const bob = (admin: boolean): string =>
      `{"kid":"${userKid}","public_key":"${userPublic}","name":"bob","admin":${admin},"not_before":0,"not_after":999999999999}`;
    assert.equal(await command("jack.admin.user.create",
      `{"admin":false,"name":"bob","not_after":999999999999,"not_before":0,"public_key":"${userPublic}"}`,
      "user-create", "--config", config, "--public", path("user.pub"), "--name", "bob", "--admin", "false",
      "--not-after", "999999999999", "--not-before", "0"), `{"kid":"${userKid}"}\n`);
    assert.equal(await command("jack.admin.user.get", `{"kid":"${userKid}"}`, "user-get", "--config", config, "--kid", userKid), bob(false) + "\n");
    assert.equal(await command("jack.admin.user.set_admin", `{"admin":true,"kid":"${userKid}"}`,
      "user-set-admin", "--config", config, "--kid", userKid, "--admin", "true"), `{"kid":"${userKid}","admin":true}\n`);
    const listed = await command("jack.admin.user.list", "{}", "user-list", "--config", config);
    assert.ok(listed.startsWith(`[${bob(true)},{"kid":"${adminKid}","public_key":`), listed);
    assert.equal(await command("jack.admin.user.revoke", `{"kid":"${userKid}"}`, "user-revoke", "--config", config, "--kid", userKid),
      `{"kid":"${userKid}"}\n`);

    const created = await command("jack.admin.invite.create", '{"admin":false,"ttl_seconds":3600}',
      "invite-create", "--config", config, "--invite-file", path("second"), "--admin", "false");
    const code = readFileSync(path("second"), "utf8");
    secrets.push(code);
    if (process.platform !== "win32") assert.equal(statSync(path("second")).mode & 0o777, 0o600);
    const inviteId = inviteIdOf(code);
    assert.match(created, new RegExp(`^\\{"invite_id":"${inviteId}","expires_at":[0-9]+\\}\\n$`));
    const live = await command("jack.admin.invite.list", "{}", "invite-list", "--config", config);
    assert.match(live, new RegExp(`^\\[\\{"invite_id":"${inviteId}","admin":false,"created_by":"${adminKid}","created_at":[0-9]+,"expires_at":[0-9]+\\}\\]\\n$`));
    await command("jack.admin.invite.create", '{"admin":true,"key_ttl_seconds":60,"ttl_seconds":600}', "invite-create", "--config", config,
      "--invite-file", path("third"), "--admin", "true", "--ttl-seconds", "600", "--key-ttl-seconds", "60");
    const third = inviteIdOf(readFileSync(path("third"), "utf8"));
    secrets.push(readFileSync(path("third"), "utf8"));
    assert.equal(await command("jack.admin.invite.revoke", `{"invite_id":"${third}"}`, "invite-revoke", "--config", config, "--invite-id", third),
      `{"invite_id":"${third}"}\n`);
    const guest = clientConfig(dir, "g.json", server.endpoint, path("user.seed"), era);
    assert.equal(await succeed("enroll", "--config", guest, "--invite-file", path("second"), "--name", "guest"), "");
    server.seen.length = 0;
    const used = await command("jack.admin.invite.list", "{}", "invite-list-used", "--config", config);
    assert.ok(used.includes(`"invite_id":"${inviteId}"`) && used.includes(`"used_by":"${userKid}","used_at":`), used);

    const rotated = await succeed("key-rotate", "--config", config, "--new-key-file", path("next.seed"));
    outputs.push(rotated);
    assert.equal(readFileSync(path("next.seed")).length, 32);
    assert.equal(rotated, `{"kid":"${seedKid(path("next.seed"))}"}\n`);
    secrets.push(encodeBase64URL(readFileSync(path("next.seed"))));
    assert.equal(server.seen.length, 1);
    server.seen.length = 0;
    kid = seedKid(path("next.seed"));
    seed = path("next.seed");
    await command("jack.whoami", "{}", "whoami", "--config", clientConfig(dir, "n.json", server.endpoint, seed, era));

    const failures = await run("user-get", "--config", config, "--kid", kid);
    assert.equal(failures.status, 1);
    for (const secret of secrets) {
      for (const text of [...outputs, failures.err]) assert.ok(!text.includes(secret), "a secret or path reached a stream");
    }
  });
}

test("enroll without a live invite and with a registered key", async (context) => {
  const { path, server, config } = await world(context);
  const enrollAs = (invite: string, name: string) => ["enroll", "--config", config, "--invite-file", invite, "--name", name];
  await succeed(...enrollAs(path("invite"), "root"));
  await refused("authenticated HTTP 409; no retry performed", ...enrollAs(path("invite"), "root"));
  const other = clientConfig(path(""), "u.json", server.endpoint, path("user.seed"));
  await refused("enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown",
    "enroll", "--config", other, "--invite-file", path("invite"), "--name", "late");
});

test("key-rotate keeps the new key when the answer is lost", async (context) => {
  const { dir, path, server, config } = await world(context);
  await succeed("enroll", "--config", config, "--invite-file", path("invite"), "--name", "root");
  server.seen.length = 0;
  const before = readFileSync(config);
  server.drop = true;
  await refused(REMOTE, "key-rotate", "--config", config, "--new-key-file", path("next.seed"));
  assert.equal(server.seen.length, 1, "no repeat");
  server.drop = false;
  assert.deepEqual(readFileSync(config), before);
  await refused("remote call failed; no retry performed", "whoami", "--config", config);
  const next = clientConfig(dir, "n.json", server.endpoint, path("next.seed"));
  assert.ok((await succeed("whoami", "--config", next)).includes(seedKid(path("next.seed"))));
  // An existing key file is never replaced, and nothing is sent.
  server.seen.length = 0;
  await refused("invalid configuration or private storage", "key-rotate", "--config", next, "--new-key-file", path("next.seed"));
  assert.equal(server.seen.length, 0);
});

test("invite-create keeps the empty reservation after a failure", async (context) => {
  const { path, server, config } = await world(context);
  await succeed("enroll", "--config", config, "--invite-file", path("invite"), "--name", "root");
  server.drop = true;
  const line = ["invite-create", "--config", config, "--invite-file", path("lost"), "--admin", "false"];
  await refused(REMOTE, ...line);
  assert.equal(readFileSync(path("lost")).length, 0);
  server.drop = false;
  server.seen.length = 0;
  await refused("invalid configuration or private storage", ...line);
  assert.equal(server.seen.length, 0);
});

test("nothing keeps the process alive after a command", async (context) => {
  const { path, config } = await world(context);
  await succeed("enroll", "--config", config, "--invite-file", path("invite"), "--name", "root");
  const module = new URL("../../src/commands/index.js", import.meta.url).href;
  const script = `const { runCommand } = await import(${JSON.stringify(module)});
    process.exitCode = await runCommand(["whoami", "--config", process.argv[1]], { stdout: process.stdout, stderr: process.stderr });`;
  // The call deadline is 30 s: a timer or socket left behind outlives this limit.
  const out = await new Promise<string>((resolve, reject) => {
    execFile(process.execPath, ["--input-type=module", "-e", script, config], { timeout: 20000 },
      (error, stdout) => (error === null ? resolve(stdout) : reject(error)));
  });
  assert.ok(out.startsWith('{"kid":'));
});
