import assert from "node:assert/strict";
import fs, { chmodSync, existsSync, mkdirSync, readFileSync, statSync, symlinkSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { reserveFiles } from "../../src/commands/files/private.js";
import { inviteIdOf } from "../../src/core/signing.js";
import { encodeBase64URL } from "../../src/core/encoding.js";
import { openFileState } from "../../src/server/registry/state-file.js";
import { ClientUserKey } from "../../src/user-key/key.js";
import { exportUserKeyPublicEnvelope } from "../../src/user-key/transfer.js";
import { privateDirectory, privateFile, refused, succeed } from "./support.js";

const CONFIG = "invalid configuration or private storage";
const posix = { skip: process.platform === "win32" };
const mode = (path: string): number => statSync(path).mode & 0o777;

test("keygen writes the exact files and never overwrites", async (context) => {
  const dir = privateDirectory(context);
  for (const role of ["server", "user"]) {
    const secret = join(dir, `${role}.seed`);
    const pub = join(dir, `${role}.pub`);
    assert.equal(await succeed("keygen", role, "--secret", secret, "--public", pub), "");
    const seed = readFileSync(secret);
    assert.equal(seed.length, 32);
    const key = new ClientUserKey(seed);
    const expected = role === "user" ? Buffer.from(exportUserKeyPublicEnvelope(key)).toString("utf8")
      : `{"server_public_key":"${encodeBase64URL(key.publicKey())}","server_kid":"${key.kid()}"}`;
    assert.equal(readFileSync(pub, "utf8"), expected);
    if (process.platform !== "win32") assert.deepEqual([mode(secret), mode(pub)], [0o600, 0o600]);
    await refused(CONFIG, "keygen", role, "--secret", secret, "--public", join(dir, "other.pub"));
    // The reservation made before the refused one is removed again.
    assert.equal(existsSync(join(dir, "other.pub")), false);
    assert.deepEqual(readFileSync(secret), seed);
  }
  const same = join(dir, "same");
  await refused(CONFIG, "keygen", "user", "--secret", same, "--public", same);
  assert.equal(existsSync(same), false);
  await refused(CONFIG, "keygen", "user", "--secret", join(dir, "missing", "a"), "--public", join(dir, "b"));
  assert.equal(existsSync(join(dir, "b")), false);
});

test("bootstrap writes a loadable compact state and one admin invite", async (context) => {
  const dir = privateDirectory(context);
  const state = join(dir, "state.json");
  const invite = join(dir, "invite");
  assert.equal(await succeed("bootstrap", "--state", state, "--invite-file", invite), "");
  const code = readFileSync(invite, "utf8");
  assert.equal(code.length, 43);
  const text = readFileSync(state, "utf8");
  const stored = (JSON.parse(text) as { invites: { created_at: number }[] }).invites[0]!;
  assert.equal(text, `{"version":1,"keys":[],"invites":[{"invite_id":"${inviteIdOf(code)}","admin":true,"created_by":"bootstrap",` +
    `"created_at":${stored.created_at},"expires_at":${stored.created_at + 900}}]}`);
  openFileState(state);
  assert.equal(existsSync(`${state}.owner`), false);
  await refused(CONFIG, "bootstrap", "--state", state, "--invite-file", join(dir, "second"));
  assert.equal(existsSync(join(dir, "second")), false);
  assert.equal(existsSync(`${state}.owner`), false);
  // A foreign owner marker stops the command and stays.
  const locked = join(dir, "locked");
  privateFile(`${locked}.owner`, "jack owner\n");
  await refused(CONFIG, "bootstrap", "--state", locked, "--invite-file", join(dir, "third"));
  assert.equal(existsSync(`${locked}.owner`), true);
  assert.equal(existsSync(locked), false);
});

test("a failing close does not stop the removal of reservations", (context) => {
  const dir = privateDirectory(context);
  const paths = [join(dir, "a"), join(dir, "b")];
  const close = fs.closeSync;
  fs.closeSync = (fd) => {
    close(fd);
    throw new Error("close failed");
  };
  syncBuiltinESMExports();
  try {
    assert.throws(() => reserveFiles([...paths, join(dir, "missing", "c")]), { code: "ENOENT" });
  } finally {
    fs.closeSync = close;
    syncBuiltinESMExports();
  }
  assert.deepEqual(paths.map((path) => existsSync(path)), [false, false]);
});

test("a read file must be a regular file within its size limit", async (context) => {
  const dir = privateDirectory(context);
  const big = privateFile(join(dir, "big"), Buffer.alloc(16385, 0x20));
  for (const path of [big, dir, join(dir, "absent")]) await refused(CONFIG, "whoami", "--config", path);
});

test("POSIX permissions and links", posix, async (context) => {
  const dir = privateDirectory(context);
  const config = privateFile(join(dir, "nonce.json"), JSON.stringify({ version: 1, path: join(dir, "nonces"), deployment_id: "d", window: 30 }));
  const init = (path: string) => ["nonce-init-unused", "--config", path, "--confirm-unused-deployment", "d"];
  for (const wrong of [0o640, 0o400, 0o700]) {
    chmodSync(config, wrong);
    await refused(CONFIG, ...init(config));
  }
  chmodSync(config, 0o600);
  symlinkSync(config, join(dir, "link"));
  await refused(CONFIG, ...init(join(dir, "link")));
  chmodSync(dir, 0o750);
  await refused(CONFIG, ...init(config));
  await refused(CONFIG, "keygen", "user", "--secret", join(dir, "a"), "--public", join(dir, "b"));
  chmodSync(dir, 0o700);

  const open = join(dir, "open");
  const inner = join(open, "inner");
  mkdirSync(open, 0o700);
  mkdirSync(inner, 0o700);
  await succeed("keygen", "user", "--secret", join(inner, "a"), "--public", join(inner, "b"));
  chmodSync(open, 0o722);
  await refused(CONFIG, "keygen", "user", "--secret", join(inner, "c"), "--public", join(inner, "d"));
  chmodSync(open, 0o700);
  symlinkSync(open, join(dir, "alias"));
  await refused(CONFIG, "keygen", "user", "--secret", join(dir, "alias", "inner", "c"), "--public", join(inner, "d"));
  assert.equal(existsSync(join(inner, "d")), false);
});
