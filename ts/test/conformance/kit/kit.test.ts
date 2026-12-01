/**
 * Kit self-check (design section 6a): the reference implementations —
 * `MemoryState`, the file StateStore, and the SDK `DurableAdmission` over the
 * SDK durable store — pass their lanes, and every run reports an EXACT
 * RunSummary (kit contract v1.0, tier, executed IDs and skipped IDs/reasons,
 * design sections 7 and 4.4.5) plus the same verdicts through `onSkip`.
 * Skips are never mistaken for passes, the `only` filter excludes IDs from
 * execution, skip reporting AND the summary, and NA-9 may legitimately be
 * both executed (replay half) and skipped (no-write half); NA-1 likewise
 * executes its first-use half and skips its receipt-envelope half (the
 * public outcome exposes no receipt). CI is the only
 * test oracle; nothing here runs outside `npm test`.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { runNonceDurable, runStateStore } from "../../../src/conformance/index.js";
import type { Factory, RunSummary } from "../../../src/conformance/index.js";
import {
  captureKitRun,
  cleanupTempDirs,
  durableFactory,
  durableReopenFactory,
  fileFactory,
  fileReopenFactory,
  memoryFactory,
} from "./kit-fixtures.js";

const SS_EXECUTED = ["SS-1", "SS-2", "SS-3", "SS-4", "SS-5", "SS-6", "SS-7", "SS-9", "SS-10", "SS-12"];
const SS_EXECUTED_NO_REOPEN = ["SS-1", "SS-2", "SS-3", "SS-4", "SS-5", "SS-6", "SS-7", "SS-9", "SS-12"];
const NA_DURABLE = ["NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-6", "NA-7", "NA-8", "NA-9", "NA-10", "NA-11", "NA-12"];
const NA_DURABLE_EXECUTED = ["NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-7", "NA-10", "NA-11", "NA-8", "NA-9"];
const NA_DURABLE_EXECUTED_NO_REOPEN =
  ["NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-7", "NA-10", "NA-11"];

const SS8_REASON = "N/A in TypeScript: update is synchronous and JS execution is single-threaded";
const SS10_VOLATILE_REASON = "volatile (no state-store reopen hook supplied)";
const NA6_REASON =
  "N/A in TypeScript: admission is synchronous and JS execution is single-threaded; concurrent same-pair atomicity is not observable";
const NA8_VOLATILE_REASON = "volatile (no durable reopen hook supplied)";
const NA9_OBSERVER_REASON = "skipped (no write observer)";
const NA1_ENVELOPE_REASON =
  "skipped (receipt envelope half: Version/DeploymentID/generations/Signature/RequestHash/IntentID receipt fields are not observable through the public DurableAdmissionOutcome)";
const NA11_ZERO_REASON =
  "skipped (no nonnegative lower clock sample exists at clock base 0; the backwards-sample half needs a positive base)";
const NA12_REASON = "not checkable: no public mechanism causes an unknown outcome through reserveForVerify";
const OPT_OUT_REASON = "durable admission capability not supplied (factory is volatile-only)";

after(() => cleanupTempDirs());

/** Asserts a reference run: no failure, zero fail diagnostics, EXACT summary (version/tier/executed/skipped) and matching onSkip verdicts. */
function assertReferenceRun(
  failure: string | undefined,
  failMessages: string[],
  summary: RunSummary | undefined,
  expected: { tier: "core" | "durable"; executed: string[]; skipped: Array<[string, string]> },
): void {
  assert.equal(failure, undefined, `reference run failed: ${failure ?? ""}`);
  assert.deepEqual(
    failMessages, [],
    `reference run must produce zero fail diagnostics, got ${JSON.stringify(failMessages)}`,
  );
  assert.ok(summary !== undefined, "a completed reference run must report its RunSummary");
  assert.equal(summary.kitContract, "1.0", "run summary must carry kit contract v1.0");
  assert.equal(summary.tier, expected.tier, "run summary must carry its executed tier");
  assert.deepEqual(summary.executed, expected.executed, "executed clause ID set must be exact");
  const actualSkipped = summary.skipped
    .map((v) => [v.clauseID, v.reason] as [string, string])
    .sort((a, b) => (a[0] < b[0] ? -1 : 1));
  assert.deepEqual(actualSkipped, expected.skipped.sort((a, b) => (a[0] < b[0] ? -1 : 1)));
  assert.equal(
    summary.skipped.filter((s) => summary.executed.includes(s.clauseID) &&
      // NA-1 (first-use half executed; receipt-envelope half skipped),
      // NA-9 (replay half) and NA-11 (forward half) may legitimately coexist
      // with their partial/optional-half skips (clauses.ts RunSummary
      // contract). Each of these is only allowed with its EXACT stable
      // reason, asserted by the expected skip sets below.
      s.clauseID !== "NA-1" && s.clauseID !== "NA-9" && s.clauseID !== "NA-11").length,
    0,
    "a skipped ID must never also be executed (NA-1/NA-9/NA-11 half-skips excepted)",
  );
  // Any executed∩skipped partial clause must carry its EXACT stable reason.
  for (const s of summary.skipped) {
    if (s.clauseID === "NA-1" && summary.executed.includes("NA-1")) {
      assert.equal(s.reason, NA1_ENVELOPE_REASON, "NA-1 partial skip must carry the exact receipt-envelope reason");
    }
  }
}

/** Runs each lane clause in isolation (`only`) and requires a clean, non-skipped single-ID summary. */
async function assertEachClausePasses(
  factory: Factory,
  run: (factory: Factory, only: string[]) => Promise<Awaited<ReturnType<typeof captureKitRun>>>,
  ids: string[],
): Promise<void> {
  for (const id of ids) {
    const { failure, skips, summary } = await run(factory, [id]);
    assert.equal(failure, undefined, `clause ${id} must pass against the reference implementation`);
    if (id === "NA-1") {
      // NA-1 is a PARTIAL clause: its executed first-use half passes, but its
      // receipt-envelope half is ALWAYS skipped with the exact stable reason
      // (no receipt is observable through the public outcome). No other skip
      // reason and no other clause ID may appear.
      assert.ok(skips.get("NA-1") === NA1_ENVELOPE_REASON,
        `NA-1 must skip only its receipt-envelope half with the exact reason, got: ${skips.get("NA-1")}`);
      assert.equal(skips.size, 1, `NA-1 must report exactly one skip, got ${skips.size}`);
    } else {
      assert.ok(!skips.has(id), `clause ${id} must not be skipped against the reference implementation`);
    }
    assert.deepEqual(summary?.executed, [id], `only-filtered run must execute exactly [${id}]`);
  }
}

const runState = (factory: Factory, only?: string[]) =>
  captureKitRun((onSkip, kitAssert) =>
    runStateStore(factory, kitAssert, only === undefined ? { onSkip } : { only, onSkip }));

const runDurable = (factory: Factory, only?: string[]) =>
  captureKitRun((onSkip, kitAssert) =>
    runNonceDurable(factory, kitAssert, only === undefined ? { onSkip } : { only, onSkip }));

test("state store lane: MemoryState reference passes; skips are exactly SS-8 (N/A) and SS-10 (volatile)", async () => {
  const { failure, failMessages, summary } = await runState(memoryFactory());
  assertReferenceRun(failure, failMessages, summary, {
    tier: "core", executed: SS_EXECUTED_NO_REOPEN,
    skipped: [["SS-8", SS8_REASON], ["SS-10", SS10_VOLATILE_REASON]],
  });
});

test("state store lane: file StateStore with reopen hook passes; skip set is exactly SS-8", async () => {
  const { failure, failMessages, summary } = await runState(fileReopenFactory());
  assertReferenceRun(failure, failMessages, summary, {
    tier: "core", executed: SS_EXECUTED, skipped: [["SS-8", SS8_REASON]],
  });
});

test("state store lane: file factory without reopen reports SS-10 skipped as volatile", async () => {
  const { failure, failMessages, summary } = await runState(fileFactory());
  assertReferenceRun(failure, failMessages, summary, {
    tier: "core", executed: SS_EXECUTED_NO_REOPEN,
    skipped: [["SS-8", SS8_REASON], ["SS-10", SS10_VOLATILE_REASON]],
  });
});

test("state store lane: every executed SS clause passes in isolation against the file reference", async () => {
  await assertEachClausePasses(fileReopenFactory(), runState, SS_EXECUTED);
});

test("state store lane: only-filter excludes SS-8/SS-10 from execution, skips and the summary", async () => {
  const { failure, failMessages, summary } = await runState(memoryFactory(), ["SS-2"]);
  assertReferenceRun(failure, failMessages, summary, {
    tier: "core", executed: ["SS-2"], skipped: [],
  });
});

test("durable lane: full reference (reopen + write observer) passes; skips are exactly NA-1 (receipt envelope), NA-6 (N/A) and NA-12", async () => {
  const { failure, failMessages, summary } = await runDurable(durableReopenFactory());
  assertReferenceRun(failure, failMessages, summary, {
    tier: "durable", executed: NA_DURABLE_EXECUTED,
    skipped: [["NA-1", NA1_ENVELOPE_REASON], ["NA-6", NA6_REASON], ["NA-12", NA12_REASON]],
  });
  assert.ok(
    summary?.executed.includes("NA-1") === true &&
      summary?.skipped.some((s) => s.clauseID === "NA-1" && s.reason === NA1_ENVELOPE_REASON) === true,
    "NA-1 must appear in BOTH executed (first-use half) and skipped (receipt-envelope half)",
  );
});

test("durable lane: factory without reopen executes NA-1..5,7,10,11 and skips exactly NA-1 (envelope), NA-6, NA-8, NA-9, NA-12", async () => {
  const { failure, failMessages, summary } = await runDurable(durableFactory());
  assertReferenceRun(failure, failMessages, summary, {
    tier: "durable", executed: NA_DURABLE_EXECUTED_NO_REOPEN,
    skipped: [
      ["NA-1", NA1_ENVELOPE_REASON], ["NA-6", NA6_REASON], ["NA-8", NA8_VOLATILE_REASON],
      ["NA-9", NA8_VOLATILE_REASON], ["NA-12", NA12_REASON],
    ],
  });
});

test("durable lane: every executed NA clause passes in isolation against the reference", async () => {
  await assertEachClausePasses(durableReopenFactory(), runDurable, NA_DURABLE_EXECUTED);
});

test("durable lane: NA-9 without a write observer is executed (replay half) AND skips only its no-write half", async () => {
  const reference = durableReopenFactory();
  const factory: Factory = {
    newStateStore: memoryFactory().newStateStore,
    newDurableAdmission: reference.newDurableAdmission!,
    newReopenableDurableAdmission: (clock) => {
      const fixture = reference.newReopenableDurableAdmission!(clock);
      // Strip ONLY the write observer from EVERY generation (the reopen
      // wrapper re-strips), while forwarding dispose/reopen/reopenAt so NA-9
      // still runs its replay half and reports only the observer-half skip.
      const strip = (fx: typeof fixture): typeof fixture => ({
        reserveForVerify: (request) => fx.reserveForVerify(request),
        dispose: (): void => {
          fx.dispose();
        },
        reopen: async () => strip(await fx.reopen()),
        reopenAt: async (startupNow) => strip(await fx.reopenAt!(startupNow)),
      });
      return strip(fixture);
    },
  };
  const { failure, failMessages, summary } = await runDurable(factory);
  assertReferenceRun(failure, failMessages, summary, {
    tier: "durable", executed: NA_DURABLE_EXECUTED,
    skipped: [["NA-1", NA1_ENVELOPE_REASON], ["NA-6", NA6_REASON], ["NA-9", NA9_OBSERVER_REASON], ["NA-12", NA12_REASON]],
  });
  assert.ok(
    summary?.executed.includes("NA-9") === true && summary?.skipped.some((s) => s.clauseID === "NA-9") === true,
    "NA-9 must appear in BOTH executed (replay half) and skipped (no-write half)",
  );
  const isolated = await runDurable(factory, ["NA-9"]);
  assert.equal(isolated.failure, undefined, "NA-9 replay half must pass without a write observer");
  assert.deepEqual(isolated.summary?.executed, ["NA-9"]);
  assert.ok(isolated.skips.get("NA-9") === NA9_OBSERVER_REASON, "NA-9 no-write half must be reported skipped");
});

test("durable lane: NA-6 is reported skipped (N/A in TS), never executed", async () => {
  const isolated = await runDurable(durableReopenFactory(), ["NA-6"]);
  assert.equal(isolated.failure, undefined, "NA-6 must not execute");
  assert.deepEqual(isolated.summary?.executed, [], "NA-6 must not appear as executed");
  assert.ok(isolated.skips.get("NA-6") === NA6_REASON, "NA-6 must be reported skipped with the stable reason");
});

test("durable lane: opt-out factory (no newDurableAdmission) skips every selected durable ID, executes nothing", async () => {
  const { failure, failMessages, summary } = await captureKitRun((onSkip, kitAssert) =>
    runNonceDurable({ newStateStore: memoryFactory().newStateStore }, kitAssert, { onSkip }));
  assertReferenceRun(failure, failMessages, summary, {
    tier: "durable", executed: [],
    skipped: NA_DURABLE.map((id) => [id, OPT_OUT_REASON] as [string, string]),
  });
});

test("durable lane: only-filter excludes non-selected durable IDs from skips and the summary", async () => {
  const { failure, failMessages, summary } = await runDurable(durableReopenFactory(), ["NA-2"]);
  assertReferenceRun(failure, failMessages, summary, {
    tier: "durable", executed: ["NA-2"], skipped: [],
  });
});

test("durable lane: NA-1 partial clause — first-use half executes, receipt-envelope half skips with the exact reason", async () => {
  const isolated = await runDurable(durableReopenFactory(), ["NA-1"]);
  assert.equal(isolated.failure, undefined, "NA-1 first-use half must pass against the reference");
  assert.deepEqual(isolated.summary?.executed, ["NA-1"], "NA-1 must stay executed via its first-use half");
  assert.ok(isolated.skips.get("NA-1") === NA1_ENVELOPE_REASON,
    "NA-1 receipt-envelope half must be skipped with the exact stable reason");
  const zero = await runDurable({ ...durableReopenFactory(), initialNow: () => 0 }, ["NA-1"]);
  assert.equal(zero.failure, undefined, "NA-1 must pass at clock base 0");
  assert.deepEqual(zero.summary?.executed, ["NA-1"]);
  assert.ok(zero.skips.get("NA-1") === NA1_ENVELOPE_REASON,
    "zero-clock NA-1 must skip only the receipt-envelope half with the exact reason");
});

test("durable lane: zero-clock reference (initialNow 0, real DurableNonceStore/Admission) passes; NA-11's backwards half skips with the zero-base reason", async () => {
  // The default reference factory at base 1000, pinned to base 0 via the
  // documented optional test clock input: source init/reopen all sample the
  // provided runner clock, so NO fixture time is left at 1000.
  const reference = durableReopenFactory();
  const zeroFactory: Factory = { ...reference, initialNow: () => 0 };
  const { failure, failMessages, summary } = await runDurable(zeroFactory);
  assertReferenceRun(failure, failMessages, summary, {
    tier: "durable", executed: NA_DURABLE_EXECUTED,
    skipped: [
      ["NA-1", NA1_ENVELOPE_REASON], ["NA-6", NA6_REASON],
      ["NA-11", NA11_ZERO_REASON], ["NA-12", NA12_REASON],
    ],
  });
  // At zero: NA-8 ordinary reopen passes, NA-9's direct reserve(10)/reopenAt(5)
  // identity executes, NA-11's forward half executes while its backwards half
  // (no nonnegative lower sample) is skipped with the exact reason.
  assert.ok(summary?.executed.includes("NA-8"), "NA-8 must pass at clock base 0");
  assert.ok(summary?.executed.includes("NA-9"), "NA-9 (incl. direct reopenAt path) must execute at clock base 0");
  assert.ok(summary?.executed.includes("NA-11"), "NA-11 forward half must execute at clock base 0");
  assert.ok(summary?.skipped.some((s) => s.clauseID === "NA-11" && s.reason === NA11_ZERO_REASON),
    "NA-11 backwards half must be skipped with the exact zero-base reason");
});
