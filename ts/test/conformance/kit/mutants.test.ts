/**
 * Non-vacuousness proof (design section 6b): for every implemented/checkable
 * clause there is one deliberately faulty, marker-specific test-only
 * implementation, and the kit run restricted to that clause fails EXACTLY
 * that clause with the pinned clause ID and pinned reason — the harness
 * counts fail-callback diagnostics and requires EXACTLY ONE for the target
 * clause, so setup errors, other clauses' failures or double diagnostics
 * cannot satisfy the mapping. NA-6 (N/A in TS) and NA-12 (not checkable) are
 * kit skips and have no mutants; SS-8 is N/A and SS-11 is retired.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { runNonceDurable, runStateStore } from "../../../src/conformance/index.js";
import { captureKitRun, cleanupTempDirs } from "./kit-fixtures.js";
import { mutantDurableFactory, mutantStateFactory } from "./mutants.js";
import type { NAFault, SSFault } from "./mutants.js";

after(() => cleanupTempDirs());

interface MutantCase {
  readonly clauseID: SSFault;
  readonly reason: string;
}

const SS_MUTANTS: MutantCase[] = [
  { clauseID: "SS-1", reason: "fresh store has" },
  { clauseID: "SS-2", reason: "reported found" },
  { clauseID: "SS-3", reason: "leaked a live reference" },
  { clauseID: "SS-4", reason: "disappeared" },
  { clauseID: "SS-5", reason: "committed key invisible" },
  { clauseID: "SS-6", reason: "failed update changed the logical state" },
  { clauseID: "SS-7", reason: "view leaked live references" },
  { clauseID: "SS-9", reason: "not visible inside the callback" },
  { clauseID: "SS-10", reason: "committed key lost or corrupted after reopen" },
  { clauseID: "SS-12", reason: "invoked 2 times" },
];

const NA_MUTANTS: { clauseID: NAFault; reason: string }[] = [
  { clauseID: "NA-1", reason: "want acceptance" },
  { clauseID: "NA-2", reason: "accepted a replayed pair" },
  { clauseID: "NA-3", reason: "accepted a replayed pair" },
  { clauseID: "NA-4", reason: "retention was extended by the replay" },
  { clauseID: "NA-5", reason: "second kid collided" },
  { clauseID: "NA-7", reason: "also reserved" },
  { clauseID: "NA-8", reason: "accepted a replayed pair" },
  { clauseID: "NA-9", reason: "did not fail closed" },
  { clauseID: "NA-10", reason: "accepted a replayed pair" },
  { clauseID: "NA-11", reason: "backwards caller sample was ignored" },
];

test("state store mutants: each SS fault fails exactly its clause, once, with the pinned ID and reason", async () => {
  for (const { clauseID, reason } of SS_MUTANTS) {
    const { failure, failMessages, summary } = await captureKitRun((onSkip, kitAssert) =>
      runStateStore(mutantStateFactory(clauseID), kitAssert, { only: [clauseID], onSkip }));
    assert.ok(failure !== undefined, `${clauseID}: mutant must fail its clause`);
    assert.equal(summary, undefined, `${clauseID}: a failed run must not report a RunSummary`);
    assert.match(failure, new RegExp(`^${clauseID}: `),
      `${clauseID}: failure must carry the clause ID, got: ${failure}`);
    assert.ok(failure.includes(reason), `${clauseID}: pinned reason mismatch, got: ${failure}`);
    assert.deepEqual(failMessages, [failure],
      `${clauseID}: harness must observe EXACTLY ONE target diagnostic, got ${JSON.stringify(failMessages)}`);
  }
});

test("durable mutants: each NA fault fails exactly its clause, once, with the pinned ID and reason", async () => {
  for (const { clauseID, reason } of NA_MUTANTS) {
    const { failure, failMessages, summary } = await captureKitRun((onSkip, kitAssert) =>
      runNonceDurable(mutantDurableFactory(clauseID), kitAssert, { only: [clauseID], onSkip }));
    assert.ok(failure !== undefined, `${clauseID}: mutant must fail its clause`);
    assert.equal(summary, undefined, `${clauseID}: a failed run must not report a RunSummary`);
    assert.match(failure, new RegExp(`^${clauseID}: `),
      `${clauseID}: failure must carry the clause ID, got: ${failure}`);
    assert.ok(failure.includes(reason), `${clauseID}: pinned reason mismatch, got: ${failure}`);
    assert.deepEqual(failMessages, [failure],
      `${clauseID}: harness must observe EXACTLY ONE target diagnostic, got ${JSON.stringify(failMessages)}`);
  }
});

test("durable mutants: a fault for one clause does not trip another clause's mapping", async () => {
  // Marker-specificity spot checks: the NA-3 mutant (boundary-exclusive) does
  // not flip the NA-2 scenario (plain replay), and the NA-8 mutant (post
  // high-water re-admission) / NA-9 mutant (reopenAt startup-sample probe
  // only) do not trip
  // each other's scenarios.
  for (const { mutantClause, probeClause } of [
    { mutantClause: "NA-3", probeClause: "NA-2" },
    { mutantClause: "NA-8", probeClause: "NA-9" },
    { mutantClause: "NA-9", probeClause: "NA-8" },
  ] as const) {
    const { failure, summary } = await captureKitRun((onSkip, kitAssert) =>
      runNonceDurable(mutantDurableFactory(mutantClause), kitAssert, { only: [probeClause], onSkip }));
    assert.equal(failure, undefined,
      `${mutantClause} mutant must not fail clause ${probeClause}, got: ${failure ?? ""}`);
    assert.ok(summary?.executed.includes(probeClause) === true,
      `${probeClause} must execute cleanly under the ${mutantClause} mutant`);
  }
});

test("mutant mapping is one-to-one over the checkable clause set", () => {
  const ssIDs = SS_MUTANTS.map((m) => m.clauseID as SSFault);
  assert.deepEqual(
    [...ssIDs].sort(),
    ["SS-1", "SS-10", "SS-12", "SS-2", "SS-3", "SS-4", "SS-5", "SS-6", "SS-7", "SS-9"].sort(),
    "one mutant per checkable SS clause (SS-8 N/A, SS-11 retired)",
  );
  assert.equal(new Set(ssIDs).size, ssIDs.length, "one distinct mutant per SS clause");
  const naIDs = NA_MUTANTS.map((m) => m.clauseID);
  assert.equal(new Set(naIDs).size, naIDs.length, "one distinct mutant per NA clause");
  assert.deepEqual(
    [...naIDs].sort(),
    ["NA-1", "NA-10", "NA-11", "NA-2", "NA-3", "NA-4", "NA-5", "NA-7", "NA-8", "NA-9"].sort(),
    "one mutant per checkable NA clause (NA-6 N/A in TS, NA-12 not checkable)",
  );
});
