/**
 * Durable nonce admission lane (phase 1, family NA, durable tier): the
 * `DurableAdmission` slot drives NA-1..7, NA-10's durable half (a live
 * reservation is never evicted), NA-11 and NA-12; NA-8/9 run only when the
 * factory supplies that backend's reopen hook (`newReopenableDurableAdmission`),
 * NA-9's no-new-write half additionally needs `writeCount`, and NA-9's
 * startup-sample fail-closed half needs the optional `reopenAt` capability
 * (absent ⇒ that half skipped with a stable reason, never claimed). NA-12 is
 * reported skipped as not checkable: the public `DurableAdmission` seam has
 * no mechanism to cause an unknown outcome (design section 11.3). NA-6 is
 * skipped as N/A: admission is synchronous and JS execution is
 * single-threaded. There is NO volatile lane in TypeScript: `NonceStore` is a
 * concrete reference class, not a plug-in slot (design gap G-1).
 */
import type { ConformanceAssert, DurableAdmissionInstance, Factory, ReopenableInstance, RunOptions, RunSummary }
  from "./index.js";
import type { DurableAdmissionOutcome, DurableAdmissionRequest } from "../index.js";
import {
  KitFailure,
  Reporter,
  DURABLE_NA_CLAUSE_IDS,
  disposeIfCallable,
  disposeQuietly,
  kitB64,
  runClause,
} from "./clauses.js";

/**
 * The durable lane's configured profile, NORMATIVE for the runner's request
 * fixtures and receipt binding: `DURABLE_NONCE_WINDOW` is the request window
 * and {@link DURABLE_NONCE_DEPLOYMENT_ID} is the deployment identity. A
 * durable implementation supplied to the Factory capability methods
 * (`newDurableAdmission` / `newReopenableDurableAdmission`) MUST be
 * configured with BOTH of these values; a backend with a different window or
 * deployment identity cannot satisfy this runner and its runs are invalid.
 */
export const DURABLE_NONCE_WINDOW = 30;

/** The deployment identity of the durable lane's configured profile; see {@link DURABLE_NONCE_WINDOW}. */
export const DURABLE_NONCE_DEPLOYMENT_ID = "conformance-kit";

/** Base of the kit's deterministic injected clock; every scenario time is BASE plus a small offset. */
const BASE = 1000;

/** Mutable kit clock holder so clause scenarios can move time explicitly. */
type KitClock = () => number;

/** Deterministic, correctly-sized request fixture for the durable lane. */
function durableRequest(seed: number, timestamp: number): DurableAdmissionRequest {
  return {
    kid: kitB64(seed, 32),
    nonce: kitB64(seed + 1, 16),
    signature: kitB64(seed + 2, 64),
    signingBytes: `mcp-jack conformance kit signing bytes ${seed}`,
    timestamp,
    window: DURABLE_NONCE_WINDOW,
    caller: undefined,
  };
}

/** Asserts one accepted outcome and its post-commit clock sample. */
function expectAccepted(
  r: Reporter,
  clauseID: string,
  t: ConformanceAssert,
  outcome: DurableAdmissionOutcome,
  wantFinalNow?: number,
): void {
  if (!outcome.accepted) {
    r.fail(clauseID, `refused ${outcome.httpStatus} ${outcome.code}; want acceptance`);
  }
  if (wantFinalNow !== undefined) {
    t.equal(outcome.finalNow, wantFinalNow, `${clauseID}: post-commit finalNow`);
  }
}

function expectReplayRefusal(
  r: Reporter,
  clauseID: string,
  t: ConformanceAssert,
  outcome: DurableAdmissionOutcome,
): void {
  if (outcome.accepted) {
    r.fail(clauseID, "accepted a replayed pair; want a 401 replayed_nonce refusal");
  }
  t.equal(outcome.httpStatus, 401, `${clauseID}: replay refusal HTTP status`);
  t.equal(outcome.code, "replayed_nonce", `${clauseID}: replay refusal code`);
  t.equal(outcome.nonceRecorded, false, `${clauseID}: replay refusal carries no nonce-recorded receipt`);
}

/** The outcome finish() is idempotent; call it twice so the contract is exercised. */
function release(outcome: DurableAdmissionOutcome): void {
  outcome.finish();
  outcome.finish();
}

/**
 * Runs one admission, asserts it with `assertOutcome`, and ALWAYS releases
 * the acquired reservation (finish is attempted even when an assertion
 * throws) so cleanup disposal is never blocked by an outstanding lease.
 * Known limitation: if reserveForVerify itself THROWS after internally
 * allocating a lease, no outcome handle exists to finish — not expressible
 * through the public seam (the handle is only reachable via the returned
 * outcome), so partial-failure leases cannot be released from outside.
 */
async function useOutcome(
  admission: DurableAdmissionInstance,
  request: DurableAdmissionRequest,
  assertOutcome: (outcome: DurableAdmissionOutcome) => void,
): Promise<void> {
  const outcome = admission.reserveForVerify(request);
  try {
    assertOutcome(outcome);
  } finally {
    release(outcome);
  }
}

/** Fresh durable instance per clause; disposal always runs and never masks a verdict. */
async function withDurable<T>(
  f: Factory,
  clock: KitClock,
  body: (admission: DurableAdmissionInstance) => T | Promise<T>,
): Promise<T> {
  const admission = f.newDurableAdmission!(clock);
  try {
    return await body(admission);
  } finally {
    await disposeQuietly(admission);
  }
}

/** Runtime guard for the optional write observer (a non-function writeCount counts as absent). */
function observerOf(fixture: ReopenableInstance<DurableAdmissionInstance>): (() => number) | undefined {
  const writeCount = (fixture as { writeCount?: unknown }).writeCount;
  return typeof writeCount === "function" ? (): number => writeCount.call(fixture) : undefined;
}

/** Runtime guard: a durable reopen fixture needs reserveForVerify, dispose and reopen. */
function isUsableDurableReopenable(fixture: unknown): boolean {
  const record = fixture as Record<string, unknown> | undefined | null;
  return (
    typeof record === "object" && record !== null &&
    typeof record.reserveForVerify === "function" &&
    typeof record.dispose === "function" &&
    typeof record.reopen === "function"
  );
}

/**
 * Runs the durable nonce admission lane (tier "durable"), clauses in
 * execution order NA-1..5, NA-7, NA-10, NA-11, NA-8, NA-9. Absent
 * `newDurableAdmission`, every SELECTED durable-lane clause ID is reported
 * skipped and none is passed. With the capability: NA-1..5, NA-7, NA-10
 * (durable half) and NA-11 execute; NA-6 is reported skipped as N/A for TS
 * (synchronous single-threaded admission); NA-8/9 need the reopen hook
 * (malformed ⇒ explicit skip, never thrown); NA-9's no-new-write half needs
 * `writeCount` and its startup-sample fail-closed half needs `reopenAt`
 * (absent ⇒ that half skipped with a stable reason, never claimed); NA-12 is
 * always skipped as not checkable. On success resolves with the run's
 * {@link RunSummary} (also delivered via `opts.onSummary`); rejects naming
 * the failing clause ID on the first clause failure; a failed clause is
 * never listed as executed.
 */
export async function runNonceDurable(f: Factory, t: ConformanceAssert, opts: RunOptions = {}): Promise<RunSummary> {
  const r = new Reporter(t, opts);
  if (typeof f.newDurableAdmission !== "function") {
    for (const id of DURABLE_NA_CLAUSE_IDS) {
      if (r.shouldRun(id)) {
        r.skip(id, "durable admission capability not supplied (factory is volatile-only)");
      }
    }
    const optOut = r.summary("durable");
    opts.onSummary?.(optOut);
    return optOut;
  }
  // NA-12: not black-box checkable — see design section 11.3 (reported for
  // every SELECTED run; the `only` filter excludes it, per RunOptions).
  if (r.shouldRun("NA-12")) {
    r.skip("NA-12", "not checkable: no public mechanism causes an unknown outcome through reserveForVerify");
  }
  const time = { now: BASE };
  const mutableClock: KitClock = () => time.now;

  if (r.shouldRun("NA-1")) await runClause(r, "NA-1", async () => {
    time.now = BASE; // scenario clock isolation: fresh store always starts at BASE
    await withDurable(f, mutableClock, async (admission) => {
      await useOutcome(admission, durableRequest(1000, BASE), (outcome) => {
        expectAccepted(r, "NA-1", t, outcome, BASE);
      });
    });
  });

  if (r.shouldRun("NA-2")) await runClause(r, "NA-2", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(2000, BASE);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-2", t, outcome, BASE);
      });
      time.now = BASE + 5;
      await useOutcome(admission, request, (outcome) => {
        expectReplayRefusal(r, "NA-2", t, outcome);
      });
    });
  });

  if (r.shouldRun("NA-3")) await runClause(r, "NA-3", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(3000, BASE);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-3", t, outcome, BASE);
      });
      // Boundary inclusivity: at now == retainUntil the pair is still a replay.
      time.now = BASE + DURABLE_NONCE_WINDOW;
      await useOutcome(admission, request, (outcome) => {
        expectReplayRefusal(r, "NA-3", t, outcome);
      });
      // Past the boundary a fresh pair reserves normally (times stay per-window).
      await useOutcome(admission, durableRequest(3002, BASE + DURABLE_NONCE_WINDOW), (outcome) => {
        expectAccepted(r, "NA-3", t, outcome, BASE + DURABLE_NONCE_WINDOW);
      });
    });
  });

  if (r.shouldRun("NA-4")) await runClause(r, "NA-4", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(4000, BASE);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-4", t, outcome, BASE);
      });
      // A replay must not extend retention.
      time.now = BASE + 5;
      await useOutcome(admission, request, (outcome) => {
        expectReplayRefusal(r, "NA-4", t, outcome);
      });
      // At the ORIGINAL retainUntil + 1 the same pair is expired: a fresh
      // reservation (identity re-presented with an in-window timestamp)
      // commits instead of refusing as a replay. ONLY a 401 replayed_nonce
      // is evidence of extended retention; any other refusal is reported
      // with its own reason so the NA-4 mutant mapping stays exact.
      time.now = BASE + DURABLE_NONCE_WINDOW + 1;
      const rePresented: DurableAdmissionRequest = {
        ...durableRequest(4004, BASE + 1),
        kid: request.kid,
        nonce: request.nonce,
      };
      await useOutcome(admission, rePresented, (outcome) => {
        if (outcome.accepted) return;
        if (outcome.httpStatus === 401 && outcome.code === "replayed_nonce") {
          r.fail("NA-4", "pair still live 401 replayed_nonce at the original retainUntil + 1; retention was extended by the replay");
        }
        r.fail("NA-4", `expired-pair probe refused ${outcome.httpStatus} ${outcome.code}; this is not evidence of extended retention`);
      });
    });
  });

  if (r.shouldRun("NA-5")) await runClause(r, "NA-5", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const shared = kitB64(5001, 16);
      const requestA: DurableAdmissionRequest = {
        kid: kitB64(5000, 32), nonce: shared, signature: kitB64(5003, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 5003",
        timestamp: BASE, window: DURABLE_NONCE_WINDOW, caller: undefined,
      };
      const requestB: DurableAdmissionRequest = {
        kid: kitB64(5002, 32), nonce: shared, signature: kitB64(5005, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 5005",
        timestamp: BASE, window: DURABLE_NONCE_WINDOW, caller: undefined,
      };
      await useOutcome(admission, requestA, (outcome) => {
        expectAccepted(r, "NA-5", t, outcome);
      });
      await useOutcome(admission, requestB, (outcome) => {
        if (outcome.accepted) return;
        r.fail("NA-5", `same nonce under a second kid collided: ${outcome.httpStatus} ${outcome.code}; kids are scoped independently`);
      });
      time.now = BASE + 5;
      await useOutcome(admission, requestA, (outcome) => {
        expectReplayRefusal(r, "NA-5", t, outcome);
      });
    });
  });

  if (r.shouldRun("NA-6")) {
    // Not checkable in TypeScript: reserveForVerify is synchronous
    // (admission.ts) and JS execution is single-threaded, so two concurrent
    // admissions of the same pair cannot overlap — the sequential duplicate
    // scenario is ordinary replay (NA-2), not concurrency. Reported as an
    // explicit skip regardless of any reopen capability, never passed
    // (design section 11.3).
    r.skip("NA-6", "N/A in TypeScript: admission is synchronous and JS execution is single-threaded; concurrent same-pair atomicity is not observable");
  }

  if (r.shouldRun("NA-7")) await runClause(r, "NA-7", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(7000, BASE);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-7", t, outcome);
      });
      const otherIdentity: DurableAdmissionRequest = {
        ...request,
        signature: kitB64(7005, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 7005",
      };
      time.now = BASE + 5;
      await useOutcome(admission, otherIdentity, (outcome) => {
        if (outcome.accepted) {
          r.fail("NA-7", "a second request identity colliding on the same (kid, nonce) also reserved");
        }
      });
    });
  });

  if (r.shouldRun("NA-10")) await runClause(r, "NA-10", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(10000, BASE);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-10", t, outcome);
      });
      // Strictly inside the retention interval the committed reservation must
      // still be a replay: a live reservation is never evicted.
      time.now = BASE + 10;
      await useOutcome(admission, request, (outcome) => {
        expectReplayRefusal(r, "NA-10", t, outcome);
      });
    });
  });

  if (r.shouldRun("NA-11")) await runClause(r, "NA-11", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      await useOutcome(admission, durableRequest(11000, BASE), (outcome) => {
        expectAccepted(r, "NA-11", t, outcome, BASE);
      });
      // A backwards caller-supplied sample must be honored: the store never
      // reads any other clock.
      time.now = BASE - 1;
      await useOutcome(admission, durableRequest(11004, BASE - 1), (outcome) => {
        if (outcome.accepted) {
          r.fail("NA-11", "backwards caller sample was ignored (accepted); decisions must use the injected clock only");
        } else {
          t.equal(outcome.httpStatus, 503, "NA-11: backwards-sample refusal HTTP status");
          t.equal(outcome.code, "clock_unsafe", "NA-11: backwards-sample refusal code; want 503 clock_unsafe");
        }
      });
    });
  });

  if (r.shouldRun("NA-8")) {
    if (typeof f.newReopenableDurableAdmission !== "function") {
      r.skip("NA-8", "volatile (no durable reopen hook supplied)");
    } else {
      await runClause(r, "NA-8", async () => {
        time.now = BASE; // scenario clock isolation: reopen fixture initializes its store at BASE
        const fixture = f.newReopenableDurableAdmission!(mutableClock);
        // Malformed initial fixture: dispose if callable, then skip-abort so
        // NA-8 is never recorded executed.
        if (!isUsableDurableReopenable(fixture)) {
          await disposeIfCallable(fixture);
          r.skipClause("NA-8", "incomplete durable reopen capability supplied (malformed fixture)");
        }
        const request = durableRequest(8000, BASE);
        let fixtureClosed = false;
        try {
          await useOutcome(fixture, request, (outcome) => {
            expectAccepted(r, "NA-8", t, outcome, BASE);
          });
          // ONE strict close is the required reopen transition: on failure
          // NA-8 fails and reopen never runs; the finalizer retries once.
          try {
            await fixture.dispose();
            fixtureClosed = true;
          } catch (closeError) {
            r.fail("NA-8", `close before reopen failed: ${closeError instanceof Error ? closeError.message : String(closeError)}`);
          }
          const reopenedUnknown: unknown = await fixture.reopen();
          // Validate the returned value fully before any use; a malformed
          // return is disposed-if-callable and aborts as skipped.
          if (!isUsableDurableReopenable(reopenedUnknown)) {
            await disposeIfCallable(reopenedUnknown);
            r.skipClause("NA-8", "skipped (reopen returned a malformed fixture)");
          }
          const reopened = reopenedUnknown as ReopenableInstance<DurableAdmissionInstance>;
          try {
            time.now = BASE + 5;
            await useOutcome(reopened, request, (outcome) => {
              expectReplayRefusal(r, "NA-8", t, outcome);
            });
          } finally {
            await disposeQuietly(reopened);
          }
        } finally {
          if (!fixtureClosed) {
            await disposeQuietly(fixture); // retry-once cleanup on every exit path
          }
        }
      });
    }
  }

  if (r.shouldRun("NA-9")) {
    if (typeof f.newReopenableDurableAdmission !== "function") {
      r.skip("NA-9", "volatile (no durable reopen hook supplied)");
    } else {
      await runClause(r, "NA-9", async () => {
        time.now = BASE; // scenario clock isolation: fixture init AND reopen both sample BASE (the stored high-water)
        const fixture = f.newReopenableDurableAdmission!(mutableClock);
        // Malformed initial fixture: dispose if callable, then skip-abort so
        // NA-9 is never recorded executed.
        if (!isUsableDurableReopenable(fixture)) {
          await disposeIfCallable(fixture);
          r.skipClause("NA-9", "incomplete durable reopen capability supplied (malformed fixture)");
        }
        const request = durableRequest(9000, BASE);
        let fixtureClosed = false;
        let reopenedDisposed = false;
        try {
          await useOutcome(fixture, request, (outcome) => {
            expectAccepted(r, "NA-9", t, outcome, BASE);
          });
          // ONE strict close is the regular reopen transition: on failure
          // NA-9 fails and reopen never runs; the finalizer retries once.
          try {
            await fixture.dispose();
            fixtureClosed = true;
          } catch (closeError) {
            r.fail("NA-9", `close before reopen failed: ${closeError instanceof Error ? closeError.message : String(closeError)}`);
          }
          const reopenedUnknown: unknown = await fixture.reopen();
          // Validate the returned value fully BEFORE the replay half (this
          // malformed case precedes replay, so skip-abort is correct); a
          // malformed return is disposed-if-callable and aborts as skipped.
          if (!isUsableDurableReopenable(reopenedUnknown)) {
            await disposeIfCallable(reopenedUnknown);
            r.skipClause("NA-9", "skipped (reopen returned a malformed fixture)");
          }
          const reopened = reopenedUnknown as ReopenableInstance<DurableAdmissionInstance>;
          // OWNERSHIP: `reopened` stays live (and is cleaned up retry-once in
          // the outer finally on EVERY exit path) until a STRICT dispose
          // succeeds; only then is the handle marked disposed and reopenAt
          // invoked.
          try {
            const writeObserver = observerOf(reopened);
            const writesBefore = writeObserver === undefined ? 0 : writeObserver();
            // (a) Replay persistence: the same pair re-presented at exactly
            // the stored clock high-water is still a replay. The optional
            // no-new-write delta is measured ONLY around this admission.
            await useOutcome(reopened, request, (outcome) => {
              expectReplayRefusal(r, "NA-9", t, outcome);
            });
            if (writeObserver === undefined) {
              // OPTIONAL half skip AFTER a successful replay: plain skip, the
              // clause stays executed (skip coexists with executed by design).
              r.skip("NA-9", "skipped (no write observer)");
            } else {
              const delta = writeObserver() - writesBefore;
              if (delta !== 0) {
                r.fail("NA-9", `re-admission after reopen wrote ${delta} times; want no new write`);
              }
            }
            // ONE strict close is the reopenAt transition: a failed close
            // must never be misreported as the persistence oracle's outcome;
            // it fails NA-9 and reopenAt never runs (the outer finally
            // retries cleanup).
            try {
              await reopened.dispose();
              reopenedDisposed = true;
            } catch (closeError) {
              r.fail("NA-9", `close before reopen-at failed: ${closeError instanceof Error ? closeError.message : String(closeError)}`);
            }
            // (b) Startup-sample fail-closed half (Go §11.1 parity): reopen
            // the SAME identity with a startup clock sample BELOW the
            // persisted high-water (BASE-1 < BASE) — the store must refuse to
            // start with 503 clock_unsafe (DurableNonceStore.open →
            // startupClock samples the injected now; a sample below the
            // persisted high-water latches unsafe, commits the latch and
            // throws 503 clock_unsafe, store.ts:264-314). A reset high-water
            // would let the store start, which this oracle rejects. Called on
            // the CURRENT reopened handle AFTER its strict close; optional
            // (absent/malformed ⇒ this half skipped with a stable reason,
            // replay half stays executed).
            time.now = BASE - 1;
            const reopenAt = (reopened as { reopenAt?: unknown }).reopenAt;
            if (typeof reopenAt !== "function") {
              // The replay handle is already strictly disposed (flag above):
              // no cleanup needed for this exit.
              r.skip("NA-9", "skipped (no reopen-at capability; startup-sample fail-closed oracle not checkable)");
              return;
            }
            let attempted: unknown;
            try {
              attempted = await (reopenAt as (n: number) => Promise<unknown>).call(reopened, BASE - 1);
            } catch (error) {
              // Own KitFailure (from r.fail/assert inside reopenAt
              // implementations or earlier in this clause) must NEVER be
              // swallowed by the rejection interpreter below.
              if (error instanceof KitFailure) throw error;
              // ONLY an unambiguous structured 503 clock_unsafe counts as the
              // expected fail-closed startup (the SDK open failure path
              // fences AND closes the owner internally, so no handle leaks
              // here); owner-close/recovery failures do not count.
              const status = (error as { httpStatus?: unknown }).httpStatus;
              const code = (error as { code?: unknown }).code;
              if (status !== 503 || code !== "clock_unsafe") {
                r.fail("NA-9", `reopen at a startup sample below the persisted high-water failed with ${error instanceof Error ? error.message : String(error)}; want fail-closed 503 clock_unsafe`);
              }
              return; // fail-closed confirmed; the clause passes (replay half executed above)
            }
            // Validate the resolved value fully; a malformed result proves
            // nothing either way — skip ONLY this half (replay stays
            // executed), disposing the malformed object if possible.
            const attemptedRecord = attempted as Record<string, unknown> | undefined | null;
            if (
              typeof attemptedRecord !== "object" || attemptedRecord === null ||
              typeof attemptedRecord.reserveForVerify !== "function" ||
              typeof attemptedRecord.dispose !== "function" ||
              typeof attemptedRecord.reopen !== "function"
            ) {
              await disposeIfCallable(attempted);
              r.skip("NA-9", "skipped (reopen-at returned a malformed fixture)");
              return;
            }
            // A resolved reopenAt means the store STARTED below its persisted
            // high-water: the high-water was not preserved. Dispose the live
            // handle BEFORE failing so the diagnostic is the last effect
            // (close-failure reasons above stay distinct).
            await disposeQuietly(attempted as ReopenableInstance<DurableAdmissionInstance>);
            r.fail("NA-9", "reopen at a startup sample below the persisted high-water did not fail closed; the stored high-water was not preserved");
          } finally {
            if (!reopenedDisposed) {
              await disposeQuietly(reopened); // retry-once cleanup on EVERY exit path
            }
          }
        } finally {
          if (!fixtureClosed) {
            await disposeQuietly(fixture); // retry-once cleanup on every exit path
          }
        }
      });
    }
  }

  const summary = r.summary("durable");
  opts.onSummary?.(summary);
  return summary;
}
