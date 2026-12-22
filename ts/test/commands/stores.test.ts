import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { chmodSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { bodyHash, encodeBase64URL } from "../../src/core/encoding.js";
import { RotationServerStore } from "../../src/rotation/server/store.js";
import type { RotationServerStoreOptions } from "../../src/rotation/server/store-format.js";
import { DurableNonceStore } from "../../src/server/durable/store.js";
import { STORE_PLATFORM } from "../../src/internal/platform.js";
import { ClientUserKey } from "../../src/user-key/key.js";
import { privateDirectory, privateFile, refused, run, succeed } from "./support.js";

const CONFIG = "invalid configuration or private storage";

test("nonce store: initialize, inspect, reconcile one receipt", async (context) => {
  const dir = privateDirectory(context);
  const store = join(dir, "nonces");
  const config = privateFile(join(dir, "n.json"), JSON.stringify({ version: 1, path: store, deployment_id: "прод", window: 30 }));
  await refused(CONFIG, "nonce-init-unused", "--config", config, "--confirm-unused-deployment", "other");
  assert.equal(await succeed("nonce-init-unused", "--config", config, "--confirm-unused-deployment", "прод"), "");
  await refused(CONFIG, "nonce-init-unused", "--config", config, "--confirm-unused-deployment", "прод");
  assert.match(await succeed("nonce-inspect", "--config", config), new RegExp('^\\{"version":1,"deployment_id":"прод",' +
    '"store_id":"[\\w-]{22}","store_generation":1,"owner_generation":1,"window":30,"high_water":[0-9]+,"dirty":false,"unsafe":false,' +
    '"hash":"[\\w-]{43}","live":\\[\\],"intents":\\[\\],"tombstones":\\[\\]\\}\\n$'));

  const owner = DurableNonceStore.open(store, { deploymentId: "прод", window: 30 });
  // The exclusive owner is required even to read.
  await refused(CONFIG, "nonce-inspect", "--config", config);
  owner.reserve({ kid: encodeBase64URL(randomBytes(32)), nonce: encodeBase64URL(randomBytes(16)), signature: encodeBase64URL(randomBytes(64)),
    signingBytes: "s", timestamp: Math.floor(Date.now() / 1000), window: 30, validate: () => true }).release();
  owner.fence();
  assert.throws(() => owner.close());

  const report = JSON.parse(await succeed("nonce-inspect", "--config", config)) as
    { dirty: boolean; hash: string; live: { intent_id: string }[]; tombstones: unknown[] };
  assert.equal(report.dirty, true);
  const [row] = report.live;
  assert.deepEqual(Object.keys(row!), ["version", "deployment_id", "store_generation", "owner_generation", "intent_id", "operation_id", "kid",
    "nonce", "signature", "request_hash", "timestamp", "retain_until", "high_water"]);
  const receipt = privateFile(join(dir, "receipt"), JSON.stringify(row));
  const reconcile = (hash: string, intent: string) => ["nonce-reconcile-terminal", "--config", config, "--expected-hash", hash,
    "--receipt-file", receipt, "--confirm-no-redelivery", intent];
  await refused(CONFIG, ...reconcile(report.hash, "other"));
  await refused(CONFIG, ...reconcile("A".repeat(43), row!.intent_id));
  assert.equal(await succeed(...reconcile(report.hash, row!.intent_id)), "");
  const after = JSON.parse(await succeed("nonce-inspect", "--config", config)) as typeof report;
  assert.deepEqual([after.dirty, after.live.length, after.tombstones.length], [true, 0, 1]);
});

function serverKeys(context: Parameters<typeof privateDirectory>[0]) {
  const dir = privateDirectory(context);
  const signer = (name: string) => {
    const seed = randomBytes(32);
    const key = new ClientUserKey(seed);
    return { reference: name, kid: key.kid(), publicKey: encodeBase64URL(key.publicKey()), seed_file: privateFile(join(dir, name), seed), seed };
  };
  const first = signer("first");
  const next = signer("next");
  const store = join(dir, "ring");
  const document = { version: 1, store_file: store, endpoint: "https://mcp.test/mcp", aud: "https://mcp.test/mcp", window: 30,
    anchor_kid: first.kid, anchor_public_key: first.publicKey, anchor_reference: "first",
    signers: [first, next].map(({ reference, kid, seed_file }) => ({ reference, kid, seed_file })) };
  const config = privateFile(join(dir, "k.json"), JSON.stringify(document));
  const options: RotationServerStoreOptions = { binding: { endpoint: document.endpoint, aud: document.aud }, window: 30,
    checkpoint: { ordinal: 0, hash: "-", kid: first.kid, publicKeyB64u: first.publicKey, publishedAt: 0 }, anchorReference: "first",
    now: () => { throw new Error("the inspection must not read the clock"); } };
  return { dir, first, next, store, document, config, options };
}

test("server key store: initialize, status, announce", async (context) => {
  const { dir, first, next, store, document, config, options } = serverKeys(context);
  const init = (endpoint: string, aud: string) =>
    ["server-key-init-unused", "--config", config, "--confirm-unused-endpoint", endpoint, "--confirm-unused-aud", aud];
  await refused(CONFIG, ...init("https://other/", document.aud));
  await refused(CONFIG, ...init(document.endpoint, "other"));
  await refused(CONFIG, "server-key-status", "--config", config);
  assert.equal(await succeed(...init(document.endpoint, document.aud)), "");
  const status = await succeed("server-key-status", "--config", config);
  assert.match(status, new RegExp('^\\{"store_id":"[\\w-]{22}","owner_generation":1,"window":30,"high_water":[0-9]+,"clock_revision":1,' +
    '"unsafe":false,"dirty":false,"fenced":false,"state_revision":1,"head_ordinal":0,"head_hash":"-","retained_keys":1,"publication_present":false\\}\\n$'));

  const announce = (reference: string, kid: string) => ["server-key-announce", "--config", config, "--reference", reference, "--kid", kid];
  await refused(CONFIG, ...announce("next", first.kid));
  const noSigners = privateFile(join(dir, "none.json"), JSON.stringify({ ...document, signers: [] }));
  await refused(CONFIG, "server-key-announce", "--config", noSigners, "--reference", "next", "--kid", next.kid);
  const wrong = privateFile(join(dir, "wrong.json"), JSON.stringify({ ...document,
    signers: [document.signers[0], { ...document.signers[1], seed_file: first.seed_file }] }));
  await refused(CONFIG, "server-key-announce", "--config", wrong, "--reference", "next", "--kid", next.kid);

  const published = await run(...announce("next", next.kid));
  assert.equal(published.status, 0, published.err);
  assert.match(published.out, /^\{"ordinal":1,"hash":"[\w-]+","published_at":[0-9]+,"activates_at":[0-9]+,"state_revision":2,"record":".+"\}\n$/);
  for (const secret of [dir, encodeBase64URL(first.seed), encodeBase64URL(next.seed)]) assert.ok(!(published.out + status).includes(secret));
  assert.match(await succeed("server-key-status", "--config", config),
    /"dirty":false,"fenced":false,"state_revision":2,"head_ordinal":1,"head_hash":"[\w-]{43}","retained_keys":2,"publication_present":true\}\n$/);
  assert.equal(RotationServerStore.inspect(store, options).headOrdinal, 1);
});

test("rotation store inspection: exclusive, no clock, no change, reads dirty and fenced", (context) => {
  const { store, options } = serverKeys(context);
  assert.throws(() => RotationServerStore.inspect(store, options));
  RotationServerStore.initializeUnused(store, { ...options, now: () => 1000 });
  const clean = readFileSync(store);
  const report = RotationServerStore.inspect(store, options);
  assert.deepEqual([report.ownerGeneration, report.highWater, report.dirty, report.fenced, report.unsafe], [1, 1000, false, false, false]);
  assert.deepEqual(readFileSync(store), clean);
  assert.throws(() => RotationServerStore.inspect(store, { ...options, anchorReference: "another" }));
  // Failed reads release the owner.
  assert.equal(RotationServerStore.inspect(store, options).dirty, false);

  RotationServerStore.open(store, { ...options, now: () => 1000 });
  assert.throws(() => RotationServerStore.inspect(store, options), "a live owner is exclusive");
  rmSync(`${store}.owner`); // what remains after a crash
  assert.equal(RotationServerStore.inspect(store, options).dirty, true);
  const payload = (JSON.parse(readFileSync(store, "utf8")) as { payload: string }).payload.replace('"fenced":false', '"fenced":true');
  writeFileSync(store, JSON.stringify({ payload, checksum: bodyHash(Buffer.from(payload, "utf8")) }));
  const fenced = readFileSync(store);
  assert.equal(RotationServerStore.inspect(store, options).fenced, true);
  assert.deepEqual(readFileSync(store), fenced);
});

test("store files, owner markers and replacements are created with mode 0600", { skip: process.platform === "win32" }, (context) => {
  const { dir, store, options } = serverKeys(context);
  const previous = process.umask(0o022);
  context.after(() => process.umask(previous));
  const mode = (path: string): number => statSync(path).mode & 0o777;

  RotationServerStore.initializeUnused(store, { ...options, now: () => 1000 });
  assert.equal(mode(store), 0o600);
  const ring = RotationServerStore.open(store, { ...options, now: () => 1000 });
  // The open rewrote the file through a temporary one.
  assert.deepEqual([mode(store), mode(`${store}.owner`)], [0o600, 0o600]);
  ring.close();

  const nonces = join(dir, "nonces");
  const profile = { deploymentId: "d", window: 30 };
  DurableNonceStore.initializeUnused(nonces, profile);
  assert.equal(mode(nonces), 0o600);
  const owner = DurableNonceStore.open(nonces, profile);
  assert.deepEqual([mode(nonces), mode(`${nonces}.owner`)], [0o600, 0o600]);
  owner.close();

  if (STORE_PLATFORM !== "portable") return;
  // A store an earlier release left with the umask mode still opens.
  chmodSync(nonces, 0o644);
  chmodSync(store, 0o644);
  assert.equal(RotationServerStore.inspect(store, options).dirty, false);
  DurableNonceStore.open(nonces, profile).close();
});
