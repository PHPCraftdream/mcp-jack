import assert from "node:assert/strict";
import { test } from "node:test";
import { parseClientConfig, parseNonceConfig, parseServerKeyConfig } from "../../src/commands/files/configs.js";
import { pathAllowed } from "../../src/commands/files/paths.js";
import { parseReceipt } from "../../src/commands/local/nonce.js";
import { fixture } from "../support/fixtures/index.js";

interface Case { id: string; type: "client" | "nonce" | "server-key"; accepted: boolean; document: string }

const cases = (fixture("commands.json") as unknown as { config_cases: Case[] }).config_cases;
const windows = process.platform === "win32";
const P = windows ? "C:\\\\private\\\\file" : "/private/file";
const S = windows ? "\\\\" : "/";
const parsers = { client: parseClientConfig, nonce: parseNonceConfig, "server-key": parseServerKeyConfig };

for (const entry of cases) {
  test(`config case ${entry.id}`, () => {
    const bytes = Buffer.from(entry.document.replaceAll("{P}", () => P).replaceAll("{S}", () => S), "utf8");
    if (entry.accepted) parsers[entry.type](bytes);
    else assert.throws(() => parsers[entry.type](bytes));
  });
}

test("wrong UTF-8 is refused, not replaced", () => {
  const valid = Buffer.from(`{"version":1,"path":"${P}","deployment_id":"x","window":30}`, "utf8");
  parseNonceConfig(valid);
  const at = valid.indexOf('"x"') + 1;
  const bad = Buffer.from(valid);
  bad[at] = 0xff;
  assert.throws(() => parseNonceConfig(bad));
});

test("receipt documents follow the configuration rules", () => {
  const receipt = { version: 1, deployment_id: "d", store_generation: 1, owner_generation: 1, intent_id: "i", operation_id: "o",
    kid: "k", nonce: "n", signature: "s", request_hash: "h", timestamp: 1, retain_until: 2, high_water: 3 };
  const good = JSON.stringify(receipt);
  assert.equal(parseReceipt(Buffer.from(good)).retainUntil, 2);
  for (const bad of [good.replace('"timestamp":1', '"timestamp":1.0'), good.replace('"timestamp":1', '"timestamp":null'),
    good.replace('"kid":"k"', '"kid":"k","kid":"k"'), good.replace('"kid":"k",', ""), good.replace("{", '{"extra":1,'),
    `\ufeff${good}`, `${good}x`, `[${good}]`]) {
    assert.throws(() => parseReceipt(Buffer.from(bad)), bad);
  }
});

test("POSIX path rule", () => {
  for (const path of ["/a", "/a/b.c", "/a/..b", "/a b"]) assert.ok(pathAllowed(path, false), path);
  for (const path of ["", "/", "a", "/a/", "//a", "/a//b", "/a/.", "/a/../b", "/a\0b", "/\ud800", `/${"a".repeat(4096)}`]) {
    assert.ok(!pathAllowed(path, false), JSON.stringify(path));
  }
});

test("Windows path rule", () => {
  for (const path of ["C:\\a", "z:\\dir\\file.txt", "C:\\console", "C:\\com10", "C:\\a b\\c"]) assert.ok(pathAllowed(path, true), path);
  for (const path of ["C:\\", "C:a", "\\a", "\\\\host\\share\\a", "\\\\.\\pipe\\a", "\\\\?\\C:\\a", "C:/a", "C:\\a/b", "C:\\a\\", "C:\\a\\\\b",
    "C:\\.", "C:\\a\\..", "C:\\a.", "C:\\a ", "C:\\a:b", "C:\\a*", "C:\\a?", "C:\\a\"", "C:\\a<", "C:\\a>", "C:\\a|", "C:\\a\u0001",
    "C:\\CON", "C:\\nul.txt", "C:\\a\\Com1", "C:\\LPT9.a.b", "C:\\aux\\b", "C:\\PRN"]) {
    assert.ok(!pathAllowed(path, true), JSON.stringify(path));
  }
});
