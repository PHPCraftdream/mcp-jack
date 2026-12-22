import { STORE_PLATFORM } from "../../../src/internal/platform.js";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { test } from "node:test";
import { RotationFileOwner } from "../../../src/rotation/trust-store/file.js";
import { RotationError } from "../../../src/rotation/wire/record.js";

const linuxPrivacyProfile = STORE_PLATFORM === "linux";
const childTimeout = STORE_PLATFORM === "win32" ? 30_000 : 3_000;
const moduleURL = new URL("../../../src/rotation/trust-store/file.js", import.meta.url).href;
const code = (expected: string) => (error: unknown): boolean => error instanceof RotationError && error.code === expected;

function directory(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "mcp-jack-rotation-file-")));
  if (STORE_PLATFORM === "linux") chmodSync(root, 0o700);
  return root;
}

test("private file owner: exclusive unused create, exact CAS, owned reads, clean close", (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const path = join(root, "state");
  assert.throws(() => RotationFileOwner.open(path), code("rotation_state_unavailable"));
  assert.equal(existsSync(path), false);
  assert.equal(existsSync(path + ".owner"), false);
  RotationFileOwner.initializeUnused(path, Buffer.from("initial public fixture"));
  assert.throws(() => RotationFileOwner.initializeUnused(path, Buffer.from("replacement")), code("rotation_state_unavailable"));
  assert.equal(readFileSync(path, "utf8"), "initial public fixture");
  const owner = RotationFileOwner.open(path);
  context.after(() => { try { owner.close(); } catch { /* Test-owned cleanup only. */ } });
  assert.throws(() => RotationFileOwner.open(path), code("rotation_state_unavailable"));
  assert.throws(() => owner.replace(Buffer.from("wrong"), Buffer.from("next")), code("rotation_state_changed"));
  assert.equal(Buffer.from(owner.read()).toString(), "initial public fixture");
  owner.replace(Buffer.from("initial public fixture"), Buffer.from("next public fixture"));
  const owned = owner.read();
  owned.fill(0);
  assert.equal(Buffer.from(owner.read()).toString(), "next public fixture");
  owner.close();
  owner.close();
  assert.equal(existsSync(path + ".owner"), false);
  const reopened = RotationFileOwner.open(path);
  assert.equal(Buffer.from(reopened.read()).toString(), "next public fixture");
  reopened.close();
});

test("private file owner: CAS compares exact view bytes and keeps no caller buffer", (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const path = join(root, "state");
  RotationFileOwner.initializeUnused(path, Buffer.from("first"));
  const owner = RotationFileOwner.open(path);
  context.after(() => { try { owner.close(); } catch { /* Test-owned cleanup only. */ } });
  // Views at an offset, not Buffers: only the viewed bytes count.
  const view = (text: string): Uint8Array => new Uint8Array(Buffer.from(`<${text}>`)).subarray(1, 1 + text.length);
  for (const wrong of ["firsu", "firs", "first!"]) {
    assert.throws(() => owner.replace(view(wrong), view("never")), code("rotation_state_changed"));
  }
  const expected = view("first");
  const desired = view("second");
  owner.replace(expected, desired);
  assert.deepEqual([expected, desired], [view("first"), view("second")], "inputs are not modified");
  desired.fill(0);
  assert.equal(readFileSync(path, "utf8"), "second");
  owner.replace(view("second"), view("third"));
  assert.equal(readFileSync(path, "utf8"), "third");
  owner.close();
});

test("private file owner: fenced/abandoned marker never auto-breaks across processes", (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const path = join(root, "state");
  RotationFileOwner.initializeUnused(path, Buffer.from("public owner fixture"));
  const owner = RotationFileOwner.open(path);
  const probe = spawnSync(process.execPath, ["--input-type=module", "-e",
    "const {RotationFileOwner}=await import(process.argv[1]); try { RotationFileOwner.open(process.argv[2]); process.exit(2); } catch(error) { process.exit(error.code==='rotation_state_unavailable'?0:1); }",
    moduleURL, path], { timeout: childTimeout, encoding: "utf8" });
  assert.equal(probe.error, undefined);
  assert.equal(probe.status, 0, probe.stderr);
  owner.close();
  const abandoned = spawnSync(process.execPath, ["--input-type=module", "-e",
    "const {RotationFileOwner}=await import(process.argv[1]); RotationFileOwner.open(process.argv[2]); process.exit(0);",
    moduleURL, path], { timeout: childTimeout, encoding: "utf8" });
  assert.equal(abandoned.error, undefined);
  assert.equal(abandoned.status, 0, abandoned.stderr);
  assert.equal(existsSync(path + ".owner"), true);
  const before = readFileSync(path);
  assert.throws(() => RotationFileOwner.open(path), code("rotation_state_unavailable"));
  assert.deepEqual(readFileSync(path), before);
  // Separate test-owned state: fence does not clear the marker or payload.
  const fencedPath = join(root, "fenced");
  RotationFileOwner.initializeUnused(fencedPath, Buffer.from("public fenced fixture"));
  const fenced = RotationFileOwner.open(fencedPath);
  fenced.fence();
  assert.throws(() => fenced.close(), code("rotation_state_unavailable"));
  assert.throws(() => fenced.read(), code("rotation_state_unavailable"));
  assert.equal(existsSync(fencedPath + ".owner"), true);
  assert.equal(readFileSync(fencedPath, "utf8"), "public fenced fixture");
});

test("private file owner: Linux privacy profile rejects aliases and unsafe files", { skip: linuxPrivacyProfile ? false : "Linux-only privacy semantics" }, (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const target = join(root, "target");
  writeFileSync(target, "public target", { mode: 0o600 });
  const symbolic = join(root, "symbolic");
  symlinkSync(target, symbolic);
  assert.throws(() => RotationFileOwner.open(symbolic), code("rotation_state_unavailable"));
  assert.equal(readFileSync(target, "utf8"), "public target");
  const alias = join(root, "hard");
  linkSync(target, alias);
  assert.throws(() => RotationFileOwner.open(alias), code("rotation_state_unavailable"));
  const unsafe = join(root, "unsafe");
  writeFileSync(unsafe, "public unsafe mode", { mode: 0o644 });
  assert.throws(() => RotationFileOwner.open(unsafe), code("rotation_state_unavailable"));
  const fifo = join(root, "fifo");
  const created = spawnSync("mkfifo", [fifo], { timeout: childTimeout, encoding: "utf8" });
  assert.equal(created.error, undefined);
  assert.equal(created.status, 0, created.stderr);
  const fifoProbe = spawnSync(process.execPath, ["--input-type=module", "-e",
    "const {RotationFileOwner}=await import(process.argv[1]); try { RotationFileOwner.open(process.argv[2]); process.exit(2); } catch(error) { process.exit(error.code==='rotation_state_unavailable'?0:1); }",
    moduleURL, fifo], { timeout: childTimeout, encoding: "utf8" });
  assert.equal(fifoProbe.error, undefined, "nonregular path blocked an owned child");
  assert.equal(fifoProbe.status, 0, fifoProbe.stderr);
});

test("private file owner: marker replacement is not repaired", (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const path = join(root, "owned");
  RotationFileOwner.initializeUnused(path, Buffer.from("public intact fixture"));
  const owner = RotationFileOwner.open(path);
  writeFileSync(path + ".owner", "different owner marker", { mode: 0o600 });
  assert.throws(() => owner.replace(Buffer.from("public intact fixture"), Buffer.from("not committed")), code("rotation_state_unknown"));
  assert.throws(() => owner.close(), code("rotation_state_unavailable"));
  assert.equal(readFileSync(path + ".owner", "utf8"), "different owner marker");
  assert.equal(readFileSync(path, "utf8"), "public intact fixture");
});

test("private file owner: absolute normalized path validation", (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const nested = join(root, "nested");
  mkdirSync(nested, { mode: 0o700 });
  const path = join(nested, "state");
  RotationFileOwner.initializeUnused(path, Buffer.from("initial public fixture"));
  const owner = RotationFileOwner.open(path);
  owner.close();
  const relativePath = `mcp-jack-relative-${process.pid}-${randomBytes(8).toString("hex")}`;
  assert.throws(() => RotationFileOwner.initializeUnused(relativePath, Buffer.from("not created")), code("rotation_state_unavailable"));
  assert.throws(() => RotationFileOwner.open(relativePath), code("rotation_state_unavailable"));
  for (const path of ["relative", "./state"]) {
    assert.throws(() => RotationFileOwner.initializeUnused(path, Buffer.from("not created")), code("rotation_state_unavailable"));
    assert.throws(() => RotationFileOwner.open(path), code("rotation_state_unavailable"));
  }
  assert.equal(existsSync(relativePath), false);
  const noncanonical = root + sep + "nested" + sep + ".." + sep + "nested" + sep + "state";
  assert.equal(existsSync(path), true);
  assert.equal(existsSync(noncanonical), true);
  // Linux rejects this spelling through privateDirectory's strict path/privacy validation.
  assert.throws(() => RotationFileOwner.initializeUnused(noncanonical, Buffer.from("not created")), code("rotation_state_unavailable"));
  assert.throws(() => RotationFileOwner.open(noncanonical), code("rotation_state_unavailable"));
});

test("private file owner: portable and Windows profiles refuse final-component symlinks when creatable", { skip: STORE_PLATFORM === "linux" }, (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const target = join(root, "target");
  RotationFileOwner.initializeUnused(target, Buffer.from("public target"));
  const symbolic = join(root, "symbolic");
  try { symlinkSync(target, symbolic); }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "EPERM" || code === "EACCES" || code === "ENOTSUP" || code === "EOPNOTSUPP" || code === "ENOSYS") {
      context.skip("The host does not permit or support creating symbolic links");
      return;
    }
    throw error;
  }
  assert.throws(() => RotationFileOwner.open(symbolic), code("rotation_state_unavailable"));
  assert.equal(readFileSync(target, "utf8"), "public target", "symlink refusal preserves the target");
  assert.equal(existsSync(symbolic + ".owner"), false, "refusal releases the just-acquired owner marker");
});

test("private file owner: actual pre/post-rename unknown outcomes retain one-attempt restart gate", (context) => {
  const root = directory();
  context.after(() => rmSync(root, { recursive: true, force: true }));
  for (const outcome of ["before", "after"]) {
    const path = join(root, outcome);
    RotationFileOwner.initializeUnused(path, Buffer.from("expected public bytes"));
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      import fs from 'node:fs';
      import {syncBuiltinESMExports} from 'node:module';
      const rename = fs.renameSync;
      let attempts = 0;
      fs.renameSync = (...args) => {
        attempts++;
        if (process.argv[3] === 'after') rename(...args);
        throw new Error('injected lost rename outcome');
      };
      syncBuiltinESMExports();
      const {RotationFileOwner} = await import(process.argv[1]);
      const owner = RotationFileOwner.open(process.argv[2]);
      let refused = false;
      try { owner.replace(Buffer.from('expected public bytes'), Buffer.from('desired public bytes')); }
      catch (error) { if (error.code !== 'rotation_state_unknown') throw error; refused = true; }
      if (!refused || attempts !== 1) process.exit(2);
      try { owner.close(); process.exit(3); }
      catch (error) { if (error.code !== 'rotation_state_unavailable') throw error; }
      if (!fs.existsSync(process.argv[2]+'.owner')) process.exit(4);
    `, moduleURL, path, outcome], { timeout: childTimeout, encoding: "utf8" });
    assert.equal(child.error, undefined);
    assert.equal(child.status, 0, child.stderr);
    assert.equal(readFileSync(path, "utf8"), outcome === "after" ? "desired public bytes" : "expected public bytes");
    assert.equal(existsSync(path + ".owner"), true);
    assert.throws(() => RotationFileOwner.open(path), code("rotation_state_unavailable"));
    const retained = readdirSync(root).filter((name) => name.startsWith(`.${outcome}.`) && name.endsWith(".tmp"));
    assert.equal(retained.length, outcome === "before" ? 1 : 0);
  }
});
