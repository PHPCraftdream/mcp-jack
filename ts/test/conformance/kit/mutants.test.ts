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
import {
  mutantDurableFactory,
  mutantStateExtraFactory,
  mutantStateFactory,
  na11SamePairClockBypassOldShapeCheck,
  na3OriginalPairExpiryOldShapeCheck,
} from "./mutants.js";
import type { NAExtraFault, NAFault, SSExtraFault, SSFault } from "./mutants.js";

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
  { clauseID: "SS-12", reason: "invoked its callback 2 times" },
];

/** Extra mutants for the HARDENED probes (beyond the canonical one-per-clause set). */
const SS_EXTRA_MUTANTS: { clauseID: SSFault; fault: SSExtraFault; reason: string }[] = [
  { clauseID: "SS-5", fault: "SS-5-dup-view", reason: "no omissions or duplicates" },
  { clauseID: "SS-9", fault: "SS-9-metadata", reason: "pre-state metadata mismatch" },
  { clauseID: "SS-10", fault: "SS-10-metadata-loss", reason: "metadata corrupted after reopen" },
  { clauseID: "SS-12", fault: "SS-12-mutating", reason: "invoked its callback 2 times" },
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
  { clauseID: "NA-11", reason: "backwards-sample refusal HTTP status" },
];

/** Extra NA mutants for the HARDENED probes (beyond the canonical set). Most
 * model faults the OLD probe shape demonstrably missed; the exception is
 * NA-5-lost-A, whose fault was ALREADY detectable by the existing TS NA-5
 * A-recheck — it pins/re-tests that existing check rather than closing a new
 * TS-gap. The fault comments in mutants.ts state exactly which is which. */
const NA_EXTRA_MUTANTS: { clauseID: NAFault; fault: NAExtraFault; reason: string }[] = [
  { clauseID: "NA-3", fault: "NA-3-original-pair-expiry", reason: "refused 401 replayed_nonce; want acceptance" },
  { clauseID: "NA-5", fault: "NA-5-lost-A", reason: "accepted a replayed pair" },
  { clauseID: "NA-9", fault: "NA-9-advance-loss", reason: "did not fail closed" },
  { clauseID: "NA-10", fault: "NA-10-interleaved", reason: "accepted a replayed pair" },
  { clauseID: "NA-11", fault: "NA-11-same-pair-clock-bypass", reason: "backwards-sample refusal HTTP status" },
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

test("extra hardening mutants: each metadata/marker fault fails exactly its target clause, once, with the pinned reason", async () => {
  for (const { clauseID, fault, reason } of SS_EXTRA_MUTANTS) {
    const { failure, failMessages, summary } = await captureKitRun((onSkip, kitAssert) =>
      runStateStore(mutantStateExtraFactory(fault), kitAssert, { only: [clauseID], onSkip }));
    assert.ok(failure !== undefined, `${fault}: mutant must fail clause ${clauseID}`);
    assert.equal(summary, undefined, `${fault}: a failed run must not report a RunSummary`);
    assert.match(failure, new RegExp(`^${clauseID}: `),
      `${fault}: failure must carry the clause ID ${clauseID}, got: ${failure}`);
    assert.ok(failure.includes(reason), `${fault}: pinned reason mismatch, got: ${failure}`);
    assert.deepEqual(failMessages, [failure],
      `${fault}: harness must observe EXACTLY ONE target diagnostic, got ${JSON.stringify(failMessages)}`);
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

test("durable extra hardening mutants: each fault fails exactly its target clause, once, with the pinned reason", async () => {
  for (const { clauseID, fault, reason } of NA_EXTRA_MUTANTS) {
    const { failure, failMessages, summary } = await captureKitRun((onSkip, kitAssert) =>
      runNonceDurable(mutantDurableFactory(fault), kitAssert, { only: [clauseID], onSkip }));
    assert.ok(failure !== undefined, `${fault}: mutant must fail clause ${clauseID}`);
    assert.equal(summary, undefined, `${fault}: a failed run must not report a RunSummary`);
    assert.match(failure, new RegExp(`^${clauseID}: `),
      `${fault}: failure must carry the clause ID ${clauseID}, got: ${failure}`);
    assert.ok(failure.includes(reason), `${fault}: pinned reason mismatch, got: ${failure}`);
    assert.deepEqual(failMessages, [failure],
      `${fault}: harness must observe EXACTLY ONE target diagnostic, got ${JSON.stringify(failMessages)}`);
  }
});

test("durable mutants: a fault for one clause does not trip another clause's mapping", async () => {
  // Marker-specificity spot checks: the NA-3 mutants (boundary-exclusive;
  // original-pair after-expiry) do not flip the NA-2 scenario (plain replay
  // inside the window, never accepted after expiry), the NA-8 mutant (post
  // high-water re-admission) / NA-9 mutants (startup-sample probes only;
  // advance-loss stays faithful on the ordinary-reopen identity) do not trip
  // each other's scenarios, the NA-5 loss-of-A / NA-10 interleaved-eviction
  // mutants stay faithful on the NA-2 single-pair replay scenario, and the
  // NA-11 same-pair clock-bypass mutant stays faithful on the NA-2 scenario
  // (its replay refusal is replayed_nonce, never a 503 to disguise).
  for (const { mutantClause, probeClause } of [
    { mutantClause: "NA-3", probeClause: "NA-2" },
    { mutantClause: "NA-3-original-pair-expiry", probeClause: "NA-2" },
    { mutantClause: "NA-8", probeClause: "NA-9" },
    { mutantClause: "NA-9", probeClause: "NA-8" },
    { mutantClause: "NA-9-advance-loss", probeClause: "NA-8" },
    { mutantClause: "NA-5-lost-A", probeClause: "NA-2" },
    { mutantClause: "NA-10-interleaved", probeClause: "NA-2" },
    { mutantClause: "NA-11-same-pair-clock-bypass", probeClause: "NA-2" },
  ] as const) {
    const { failure, summary } = await captureKitRun((onSkip, kitAssert) =>
      runNonceDurable(mutantDurableFactory(mutantClause), kitAssert, { only: [probeClause], onSkip }));
    assert.equal(failure, undefined,
      `${mutantClause} mutant must not fail clause ${probeClause}, got: ${failure ?? ""}`);
    assert.ok(summary?.executed.includes(probeClause) === true,
      `${probeClause} must execute cleanly under the ${mutantClause} mutant`);
  }
});

test("old probe shapes stay conforming under the target-only NA extra mutants", () => {
  // The public runner cannot re-run the historical probe shapes, so these
  // self-checks replay them directly (see mutants.ts): under
  // NA-3-original-pair-expiry the OLD different-pair after-window flow must
  // delegate conformingly, and under NA-11-same-pair-clock-bypass the OLD
  // different-pair / lowered-Timestamp flow must delegate the real 503
  // clock_unsafe faithfully — i.e. both mutants leave the old probe
  // outcomes untouched and only fire on the hardened shapes.
  na3OriginalPairExpiryOldShapeCheck(1000);
  na11SamePairClockBypassOldShapeCheck(1000);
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
