/**
 * Durable nonce admission lane (phase 1, family NA, durable tier): the
 * `DurableAdmission` slot drives NA-1..7, NA-10's durable half (live
 * reservations are never evicted — including LATER INTERLEAVED ones), NA-11
 * and NA-12; NA-8/9 run only when the factory supplies that backend's reopen
 * hook (`newReopenableDurableAdmission`), NA-9's no-new-write replay half
 * additionally needs `writeCount`, and NA-9's lowered-startup-sample
 * fail-closed half needs the optional `reopenAt` capability (absent ⇒ that
 * half skipped with a stable reason, never claimed). NA-1 is a PARTIAL
 * clause: its first-use acceptance half executes, then its receipt-envelope
 * half is skipped with {@link NA1_RECEIPT_ENVELOPE_SKIP_REASON} (the public
 * outcome carries no receipt to inspect). NA-12 is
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

/** Default base of the kit's deterministic injected clock; every scenario time is base plus a small offset. */
const BASE = 1000;

/**
 * Stable exact reason for NA-1's PARTIAL skip (kit contract: public channel,
 * never a silent pass): after the ordinary first-use acceptance half passes,
 * the receipt-envelope half is skipped because the public
 * `DurableAdmissionOutcome` exposes no receipt at all — `Version`,
 * `DeploymentID`, store/owner generations, `Signature` echo, `RequestHash`
 * and `IntentID` binding (design section 11.4, item 6) are NOT observable
 * through the kit seam. NA-1 stays EXECUTED for the first-use outcome and
 * additionally appears in `skipped` with exactly this reason (a partial
 * clause, like NA-9's/NA-11's half-skips). The kit never fabricates a
 * receipt at the boundary.
 */
const NA1_RECEIPT_ENVELOPE_SKIP_REASON =
  "skipped (receipt envelope half: Version/DeploymentID/generations/Signature/RequestHash/IntentID receipt fields are not observable through the public DurableAdmissionOutcome)";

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
 * (malformed ⇒ explicit skip, never thrown); NA-9's no-new-write replay half
 * needs `writeCount` and its lowered-startup-sample fail-closed half (a
 * SEPARATE identity reserved at base+10, then `reopenAt(base+5)` called
 * DIRECTLY after a strict close) needs `reopenAt` (absent ⇒ that half
 * skipped with a stable reason, never claimed); NA-1's receipt-envelope half
 * is skipped AFTER its executed first-use half
 * ({@link NA1_RECEIPT_ENVELOPE_SKIP_REASON} — the public outcome exposes no
 * receipt), so NA-1 appears in BOTH executed and skipped; NA-12 is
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
  // Optional documented test clock input: the run's deterministic base. The
  // getter is called AT MOST ONCE; the captured value must be a nonnegative
  // safe integer, otherwise the default BASE stays. A zero-clock reference
  // run supplies `initialNow` so every scenario time is 0 plus the usual
  // offsets (NA-11's backwards half then has NO nonnegative lower sample and
  // is half-skipped — see NA-11).
  const initialNow = typeof f.initialNow === "function" ? f.initialNow() : undefined;
  const base =
    typeof initialNow === "number" && Number.isSafeInteger(initialNow) && initialNow >= 0
      ? initialNow
      : BASE;

  if (r.shouldRun("NA-1")) await runClause(r, "NA-1", async () => {
    time.now = base; // scenario clock isolation: fresh store always starts at base
    await withDurable(f, mutableClock, async (admission) => {
      await useOutcome(admission, durableRequest(1000, base), (outcome) => {
        expectAccepted(r, "NA-1", t, outcome, base);
      });
    });
    // Receipt-envelope half: PARTIAL SKIP after the executed first-use half
    // (plain skip, never skipClause — NA-1 stays recorded executed). The
    // public `DurableAdmissionOutcome` carries no receipt, so Version,
    // DeploymentID, store/owner generations, Signature echo, RequestHash and
    // IntentID binding cannot be observed; the kit does NOT fabricate a
    // receipt at the boundary (design section 11.4, item 6 documents the
    // envelope as validated only where the SDK exposes it). Reported with
    // the stable reason so public `onSkip` and the summary never claim the
    // envelope check: NA-1 appears in BOTH executed and skipped.
    r.skip("NA-1", NA1_RECEIPT_ENVELOPE_SKIP_REASON);
  });

  if (r.shouldRun("NA-2")) await runClause(r, "NA-2", async () => {
    time.now = base; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(2000, base);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-2", t, outcome, base);
      });
      time.now = base + 5;
      await useOutcome(admission, request, (outcome) => {
        expectReplayRefusal(r, "NA-2", t, outcome);
      });
    });
  });

  if (r.shouldRun("NA-3")) await runClause(r, "NA-3", async () => {
    time.now = base; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(3000, base);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-3", t, outcome, base);
      });
      // Boundary inclusivity: at now == retainUntil the pair is still a replay.
      time.now = base + DURABLE_NONCE_WINDOW;
      await useOutcome(admission, request, (outcome) => {
        expectReplayRefusal(r, "NA-3", t, outcome);
      });
      // ORIGINAL-PAIR REQUIREMENT: past the boundary the SAME (kid, nonce)
      // pair of the original request re-reserves as a fresh admission. The
      // re-presented request is a CLONE of the original request with ONLY
      // `timestamp` changed (to base + DURABLE_NONCE_WINDOW + 1) — signature,
      // signingBytes, kid, nonce, window and caller stay unchanged — so the
      // request stays inside the window at the shifted now; a different pair
      // here would not prove that the expired original entry itself became
      // re-reservable.
      time.now = base + DURABLE_NONCE_WINDOW + 1;
      const rePresented: DurableAdmissionRequest = {
        ...request,
        timestamp: base + DURABLE_NONCE_WINDOW + 1,
      };
      await useOutcome(admission, rePresented, (outcome) => {
        expectAccepted(r, "NA-3", t, outcome, base + DURABLE_NONCE_WINDOW + 1);
      });
    });
  });

  if (r.shouldRun("NA-4")) await runClause(r, "NA-4", async () => {
    time.now = base; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(4000, base);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-4", t, outcome, base);
      });
      // A replay must not extend retention.
      time.now = base + 5;
      await useOutcome(admission, request, (outcome) => {
        expectReplayRefusal(r, "NA-4", t, outcome);
      });
      // At the ORIGINAL retainUntil + 1 the same pair is expired: a fresh
      // reservation (identity re-presented with an in-window timestamp)
      // commits instead of refusing as a replay. ONLY a 401 replayed_nonce
      // is evidence of extended retention; any other refusal is reported
      // with its own reason so the NA-4 mutant mapping stays exact.
      time.now = base + DURABLE_NONCE_WINDOW + 1;
      const rePresented: DurableAdmissionRequest = {
        ...durableRequest(4004, base + 1),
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
    time.now = base; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const shared = kitB64(5001, 16);
      const requestA: DurableAdmissionRequest = {
        kid: kitB64(5000, 32), nonce: shared, signature: kitB64(5003, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 5003",
        timestamp: base, window: DURABLE_NONCE_WINDOW, caller: undefined,
      };
      const requestB: DurableAdmissionRequest = {
        kid: kitB64(5002, 32), nonce: shared, signature: kitB64(5005, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 5005",
        timestamp: base, window: DURABLE_NONCE_WINDOW, caller: undefined,
      };
      await useOutcome(admission, requestA, (outcome) => {
        expectAccepted(r, "NA-5", t, outcome);
      });
      await useOutcome(admission, requestB, (outcome) => {
        if (outcome.accepted) return;
        r.fail("NA-5", `same nonce under a second kid collided: ${outcome.httpStatus} ${outcome.code}; kids are scoped independently`);
      });
      time.now = base + 5;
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
    time.now = base; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const request = durableRequest(7000, base);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-7", t, outcome);
      });
      const otherIdentity: DurableAdmissionRequest = {
        ...request,
        signature: kitB64(7005, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 7005",
      };
      time.now = base + 5;
      await useOutcome(admission, otherIdentity, (outcome) => {
        if (outcome.accepted) {
          r.fail("NA-7", "a second request identity colliding on the same (kid, nonce) also reserved");
        }
      });
    });
  });

  if (r.shouldRun("NA-10")) await runClause(r, "NA-10", async () => {
    time.now = base; // scenario clock isolation
    await withDurable(f, mutableClock, async (admission) => {
      const first = durableRequest(10000, base);
      await useOutcome(admission, first, (outcome) => {
        expectAccepted(r, "NA-10", t, outcome);
      });
      // Later LIVE reservations are interleaved at strictly monotone times
      // after the first commit (their timestamps equal their nows, so each
      // request is inside its own window when reserved).
      time.now = base + 3;
      const second = durableRequest(10020, base + 3);
      await useOutcome(admission, second, (outcome) => {
        expectAccepted(r, "NA-10", t, outcome);
      });
      time.now = base + 6;
      const third = durableRequest(10040, base + 6);
      await useOutcome(admission, third, (outcome) => {
        expectAccepted(r, "NA-10", t, outcome);
      });
      // At ONE monotone point still inside EVERY pair's window, EVERY
      // original pair (first, second and the later interleaved ones) must
      // still replay-refuse: a live reservation is never evicted — including
      // reservations committed after the first one. A single-pair probe
      // never observes loss among the later interleaved entries.
      time.now = base + 10;
      for (const request of [first, second, third]) {
        await useOutcome(admission, request, (outcome) => {
          expectReplayRefusal(r, "NA-10", t, outcome);
        });
      }
    });
  });

  if (r.shouldRun("NA-11")) await runClause(r, "NA-11", async () => {
    time.now = base; // scenario clock isolation; FRESH durable identity via withDurable
    await withDurable(f, mutableClock, async (admission) => {
      // Forward half: the caller-supplied sample drives the commit.
      const request = durableRequest(11000, base);
      await useOutcome(admission, request, (outcome) => {
        expectAccepted(r, "NA-11", t, outcome, base);
      });
      // Backward-sample half: the SAME original pair/request is re-presented
      // with ONLY the injected NOW decreased (Timestamp untouched). The
      // durable backend's monotone persisted high-water REJECTS a backward
      // sample with 503 clock_unsafe (store.ts sample(): now < highWater ⇒
      // clock_unsafe) rather than clamping it; acceptance here would mean a
      // clock regression was silently absorbed. The Go volatile clamp oracle
      // does NOT apply: TypeScript has NO volatile plugin lane (NonceStore is
      // a concrete reference class; design gap G-1).
      if (base <= 0) {
        // At a zero clock base no NONNEGATIVE lower sample exists, so the
        // re-presentation cannot be built; half-skipped with a stable reason
        // (NA-11 stays executed via its forward half), never claimed.
        r.skip("NA-11", "skipped (no nonnegative lower clock sample exists at clock base 0; the backwards-sample half needs a positive base)");
        return;
      }
      time.now = base - 1;
      await useOutcome(admission, request, (outcome) => {
        if (outcome.accepted) {
          r.fail("NA-11", "backwards caller sample was ignored (accepted); decisions must use the injected clock only");
        } else if (outcome.httpStatus !== 503 || outcome.code !== "clock_unsafe") {
          // A single explicit reporter diagnostic (never an assert-callback
          // throw): a refusal that is not 503 clock_unsafe — e.g. a mutant
          // answering 401 — must land in the harness's failMessages as
          // EXACTLY ONE pinned-reason diagnostic, not as an uncounted
          // assertion error.
          r.fail("NA-11", `backwards-sample refusal HTTP status = ${outcome.httpStatus} ${outcome.code}; want 503 clock_unsafe`);
        }
      });
    });
  });

  if (r.shouldRun("NA-8")) {
    if (typeof f.newReopenableDurableAdmission !== "function") {
      r.skip("NA-8", "volatile (no durable reopen hook supplied)");
    } else {
      await runClause(r, "NA-8", async () => {
        time.now = base; // scenario clock isolation: reopen fixture initializes its store at base
        const fixture = f.newReopenableDurableAdmission!(mutableClock);
        // Malformed initial fixture: dispose if callable, then skip-abort so
        // NA-8 is never recorded executed.
        if (!isUsableDurableReopenable(fixture)) {
          await disposeIfCallable(fixture);
          r.skipClause("NA-8", "incomplete durable reopen capability supplied (malformed fixture)");
        }
        const request = durableRequest(8000, base);
        let fixtureClosed = false;
        try {
          await useOutcome(fixture, request, (outcome) => {
            expectAccepted(r, "NA-8", t, outcome, base);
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
            time.now = base + 5;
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
        time.now = base; // scenario clock isolation
        // (a) Replay persistence + optional no-new-write half on its OWN
        // identity with an ordinary reopen and (if present) the write
        // observer. This identity is never reopenAt'd.
        const fixture = f.newReopenableDurableAdmission!(mutableClock);
        // Malformed initial fixture: dispose if callable, then skip-abort so
        // NA-9 is never recorded executed.
        if (!isUsableDurableReopenable(fixture)) {
          await disposeIfCallable(fixture);
          r.skipClause("NA-9", "incomplete durable reopen capability supplied (malformed fixture)");
        }
        const request = durableRequest(9000, base);
        let fixtureClosed = false;
        try {
          await useOutcome(fixture, request, (outcome) => {
            expectAccepted(r, "NA-9", t, outcome, base);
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
          // Validate the returned value fully BEFORE the replay half; a
          // malformed return is disposed-if-callable and aborts as skipped.
          if (!isUsableDurableReopenable(reopenedUnknown)) {
            await disposeIfCallable(reopenedUnknown);
            r.skipClause("NA-9", "skipped (reopen returned a malformed fixture)");
          }
          const reopened = reopenedUnknown as ReopenableInstance<DurableAdmissionInstance>;
          try {
            const writeObserver = observerOf(reopened);
            const writesBefore = writeObserver === undefined ? 0 : writeObserver();
            // Replay persistence: the same pair re-presented at exactly the
            // stored clock high-water is still a replay. The optional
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
          } finally {
            await disposeQuietly(reopened); // ordinary cleanup on EVERY exit path
          }
        } finally {
          if (!fixtureClosed) {
            await disposeQuietly(fixture); // retry-once cleanup on every exit path
          }
        }
        // (b) Lowered-startup-sample fail-closed half on a SEPARATE dedicated
        // fresh identity (design section 11.1 parity): at the base clock
        // reserve with Timestamp = Now = base+10 (strictly above the base
        // startup sample), strictly close, then call reopenAt(base+5) DIRECTLY
        // on that same just-closed backing identity — NO ordinary reopen on
        // this identity. The persisted ADVANCE (base → base+10) must be
        // preserved: a startup sample of base+5 is below it, so the store must
        // refuse to start with 503 clock_unsafe (DurableNonceStore.open →
        // startupClock samples the injected now; store.ts:264-314). A reset or
        // lost advance would let the store start, which this oracle rejects.
        // Optional capability (absent/malformed ⇒ this half skipped with a
        // stable reason, the replay half stays executed).
        time.now = base;
        const fixtureB = f.newReopenableDurableAdmission!(mutableClock);
        if (!isUsableDurableReopenable(fixtureB)) {
          await disposeIfCallable(fixtureB);
          r.skip("NA-9", "skipped (startup-sample identity: incomplete durable reopen capability supplied)");
          return;
        }
        const lateRequest = durableRequest(9050, base + 10);
        let fixtureBClosed = false;
        try {
          time.now = base + 10;
          await useOutcome(fixtureB, lateRequest, (outcome) => {
            expectAccepted(r, "NA-9", t, outcome, base + 10);
          });
          // ONE strict close is the reopenAt transition: a failed close must
          // never be misreported as the persistence oracle's outcome; it fails
          // NA-9 and reopenAt never runs (the finalizer retries cleanup).
          try {
            await fixtureB.dispose();
            fixtureBClosed = true;
          } catch (closeError) {
            r.fail("NA-9", `close before reopen-at failed: ${closeError instanceof Error ? closeError.message : String(closeError)}`);
          }
          const reopenAt = (fixtureB as { reopenAt?: unknown }).reopenAt;
          if (typeof reopenAt !== "function") {
            // The identity is already strictly disposed (flag above): no
            // cleanup needed for this exit.
            r.skip("NA-9", "skipped (no reopen-at capability; startup-sample fail-closed oracle not checkable)");
            return;
          }
          time.now = base + 5; // monotone point strictly between base and the base+10 advance
          let attempted: unknown;
          try {
            attempted = await (reopenAt as (n: number) => Promise<unknown>).call(fixtureB, base + 5);
          } catch (error) {
            // Own KitFailure (from r.fail/assert inside reopenAt
            // implementations or earlier in this clause) must NEVER be
            // swallowed by the rejection interpreter below.
            if (error instanceof KitFailure) throw error;
            // ONLY an unambiguous structured 503 clock_unsafe counts as the
            // expected fail-closed startup (the SDK open failure path fences
            // AND closes the owner internally, so no handle leaks here);
            // owner-close/recovery failures do not count.
            const status = (error as { httpStatus?: unknown }).httpStatus;
            const code = (error as { code?: unknown }).code;
            if (status !== 503 || code !== "clock_unsafe") {
              r.fail("NA-9", `direct reopen-at at a startup sample below the persisted high-water failed with ${error instanceof Error ? error.message : String(error)}; want fail-closed 503 clock_unsafe`);
            }
            return; // fail-closed confirmed; the clause passes (both halves ran)
          }
          // Validate the resolved value fully; a malformed result proves
          // nothing either way — skip ONLY this half (replay stays executed),
          // disposing the malformed object if possible.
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
          // A resolved reopenAt means the store STARTED at a sample below the
          // persisted advance: the advanced high-water was not preserved.
          // Dispose the live handle BEFORE failing so the diagnostic is the
          // last effect (close-failure reasons above stay distinct).
          await disposeQuietly(attempted as ReopenableInstance<DurableAdmissionInstance>);
          r.fail("NA-9", "direct reopen-at below the persisted high-water did not fail closed; the advanced high-water was not preserved");
        } finally {
          if (!fixtureBClosed) {
            await disposeQuietly(fixtureB); // retry-once cleanup on EVERY exit path
          }
        }
      });
    }
  }

  const summary = r.summary("durable");
  opts.onSummary?.(summary);
  return summary;
}
