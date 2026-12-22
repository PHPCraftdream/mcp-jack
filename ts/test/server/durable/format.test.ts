import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { bodyHash, decodeBase64URLFixed, encodeBase64URL } from "../../../src/core/encoding.js";
import {
  DURABLE_MAX_PURGE, decodeDocument, encodeDocument, findSorted, insertSorted, intentIdOf, pairKeyOf,
  purgeExpired, removeSorted, sortKeyOf,
} from "../../../src/server/durable/format.js";
import type { DurableDocument, DurableReceipt } from "../../../src/server/durable/format.js";

const DEPLOYMENT = "durable-format-test-deployment";
const WINDOW = 30;
const NOW = 200;

const digest = (name: string): Buffer => createHash("sha256").update(name).digest();

function row(name: string, retainUntil: number): DurableReceipt {
  const kid = digest("kid/" + name);
  const nonce = digest("nonce/" + name).subarray(0, 16);
  const signature = Buffer.concat([digest("sig-a/" + name), digest("sig-b/" + name)]);
  const requestHash = digest("request/" + name);
  const operationId = digest("operation/" + name).subarray(0, 16);
  return {
    version: 1, deploymentId: DEPLOYMENT, storeGeneration: 1, ownerGeneration: 1,
    intentId: intentIdOf(DEPLOYMENT, kid, nonce, signature, requestHash, operationId),
    operationId: encodeBase64URL(operationId), kid: encodeBase64URL(kid), nonce: encodeBase64URL(nonce),
    signature: encodeBase64URL(signature), requestHash: bodyHash(Buffer.from("request/" + name)),
    timestamp: retainUntil - WINDOW, retainUntil, highWater: retainUntil - WINDOW,
  };
}

// Reference: the previous implementation (decode per comparison, linear search, one filter per removal).
function referenceKey(r: DurableReceipt): string {
  return pairKeyOf(decodeBase64URLFixed(r.kid, 32), decodeBase64URLFixed(r.nonce, 16)).toString("latin1");
}

function referencePurge(live: readonly DurableReceipt[], now: number,
  key: string): { rows: readonly DurableReceipt[]; removed: string[] } {
  const expired = live
    .filter((r) => r.retainUntil < now)
    .sort((a, b) => a.retainUntil - b.retainUntil || (referenceKey(a) < referenceKey(b) ? -1 : 1));
  const batch: string[] = [];
  const exact = expired.find((r) => referenceKey(r) === key);
  if (exact !== undefined) batch.push(referenceKey(exact));
  for (const r of expired) {
    if (batch.length >= DURABLE_MAX_PURGE) break;
    const rowKey = referenceKey(r);
    if (rowKey !== key && !batch.includes(rowKey)) batch.push(rowKey);
  }
  let rows = live;
  for (const rowKey of batch) rows = rows.filter((r) => referenceKey(r) !== rowKey);
  return { rows, removed: batch };
}

function sorted(rows: readonly DurableReceipt[]): DurableReceipt[] {
  return [...rows].sort((a, b) => Buffer.compare(Buffer.from(referenceKey(a), "latin1"),
    Buffer.from(referenceKey(b), "latin1")));
}

function document(live: readonly DurableReceipt[], counted: number): DurableDocument {
  return {
    meta: { deployment: DEPLOYMENT, storeId: encodeBase64URL(digest("store").subarray(0, 16)), generation: 1,
      owner: 1, window: WINDOW, highWater: NOW, live: counted, intents: 0, tombstones: 0, dirty: true,
      unsafe: false },
    live, intents: [], tombstones: [],
  };
}

const many = (prefix: string, count: number, retainUntil: (index: number) => number): DurableReceipt[] =>
  Array.from({ length: count }, (_, index) => row(prefix + index, retainUntil(index)));

test("durable format: purge selects the previous set, order, counters and snapshot bytes", () => {
  const equal = sorted(many("equal-", 200, () => 150));
  const mixed = sorted(many("mixed-", 300, (i) => 140 + (i % 5) * 10));
  const late = sorted([...many("early-", 140, () => 150), row("late", 199)]);
  const boundary = sorted([row("below", NOW - 1), row("at", NOW), row("above", NOW + 1)]);
  const absent = referenceKey(row("absent", 150));
  const cases: [string, DurableReceipt[], string, number][] = [
    ["empty", [], absent, 0],
    ["boundary", boundary, absent, 1],
    ["exact pair not expired", boundary, referenceKey(row("at", NOW)), 1],
    ["equal deadlines, absent pair", equal, absent, DURABLE_MAX_PURGE],
    ["equal deadlines, first pair", equal, referenceKey(equal[0]!), DURABLE_MAX_PURGE],
    ["equal deadlines, pair beyond the cut", equal, referenceKey(equal[199]!), DURABLE_MAX_PURGE],
    ["mixed deadlines", mixed, referenceKey(row("mixed-299", 180)), DURABLE_MAX_PURGE],
    ["latest deadline is the exact pair", late, referenceKey(row("late", 199)), DURABLE_MAX_PURGE],
  ];
  for (const [name, live, key, count] of cases) {
    const expected = referencePurge(live, NOW, key);
    const actual = purgeExpired(live, NOW, key);
    assert.equal(actual.removed.length, count, name);
    assert.deepEqual(actual.removed, expected.removed, name);
    assert.deepEqual(actual.rows, expected.rows, name);
    const bytes = encodeDocument(document(actual.rows, live.length - actual.removed.length));
    assert.deepEqual(bytes, encodeDocument(document(expected.rows, live.length - expected.removed.length)), name);
    assert.equal(decodeDocument(bytes).meta.live, live.length - count, name);
  }
  const pair = referenceKey(equal[199]!);
  assert.equal(purgeExpired(equal, NOW, pair).removed[0], pair, "the exact pair is selected first");
});

test("durable format: binary search follows key bytes, not base64url text", () => {
  const rows = sorted(many("order-", 257, () => 150));
  assert.notDeepEqual(rows.map((r) => r.kid), rows.map((r) => r.kid).sort(), "the two orders differ here");
  let built: DurableReceipt[] = [];
  for (const r of many("order-", 257, () => 150)) built = insertSorted(built, r);
  assert.deepEqual(built, rows);
  for (const [index, r] of rows.entries()) {
    const key = sortKeyOf(r);
    assert.equal(findSorted(rows, key), r);
    const without = removeSorted(rows, key);
    assert.deepEqual(without, rows.filter((_, i) => i !== index));
    assert.equal(findSorted(without, key), undefined);
    assert.deepEqual(insertSorted(without, r), rows);
    assert.throws(() => insertSorted(rows, { ...r }));
  }
  for (const key of ["", "\u00ff".repeat(48), sortKeyOf(row("missing", 150))]) {
    assert.equal(findSorted(rows, key), undefined);
    const copy = removeSorted(rows, key);
    assert.notEqual(copy, rows);
    assert.deepEqual(copy, rows);
  }
  assert.equal(rows.length, 257, "inputs are not modified");
});
