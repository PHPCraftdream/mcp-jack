/**
 * Durable nonce admission lane (phase 1, family NA, durable tier): the
 * `DurableAdmission` slot drives NA-1..7, NA-10's durable half (a live
 * reservation is never evicted), NA-11 and NA-12; NA-8/9 run only when the
 * factory supplies that backend's reopen hook (`newReopenableDurableAdmission`),
 * and NA-9's no-new-write half additionally needs `writeCount`. NA-12 is
 * reported skipped as not checkable: the public `DurableAdmission` seam has
 * no mechanism to cause an unknown outcome (design section 11.3). There is
 * NO volatile lane in TypeScript: `NonceStore` is a concrete reference class,
 * not a plug-in slot (design gap G-1).
 */
import type { ConformanceAssert, DurableAdmissionInstance, Factory, ReopenableInstance, RunOptions, RunSummary }
  from "./index.js";
import type { DurableAdmissionOutcome, DurableAdmissionRequest } from "../index.js";
import { Reporter, DURABLE_NA_CLAUSE_IDS, disposeQuietly, kitB64, runClause } from "./clauses.js";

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

/**
 * Reopen lifecycle: the kit disposes the CURRENT instance, then adopts the
 * instance returned by `reopen()` (same backing identity); final cleanup
 * disposes the LAST returned instance.
 */
async function withReopenableDurable<T>(
  f: Factory,
  clock: KitClock,
  body: (
    current: ReopenableInstance<DurableAdmissionInstance>,
    reopen: () => Promise<ReopenableInstance<DurableAdmissionInstance>>,
  ) => T | Promise<T>,
): Promise<T> {
  let current = f.newReopenableDurableAdmission!(clock);
  let disposed = false;
  const reopen = async (): Promise<ReopenableInstance<DurableAdmissionInstance>> => {
    await disposeQuietly(current);
    disposed = true;
    current = await current.reopen();
    disposed = false;
    return current;
  };
  try {
    return await body(current, reopen);
  } finally {
    // The LAST adopted instance is the sole cleanup target; a rejected
    // reopen leaves nothing live (already disposed), so nothing is disposed
    // twice.
    if (!disposed) {
      await disposeQuietly(current);
    }
  }
}

/**
 * Runs the durable nonce admission lane (tier "durable"). Absent
 * `newDurableAdmission`, every SELECTED durable-lane clause ID is reported
 * skipped and none is passed. With the capability: NA-1..5, NA-7, NA-10
 * (durable half) and NA-11 execute; NA-6 is reported skipped as N/A for TS
 * (synchronous single-threaded admission); NA-8/9 need the reopen hook;
 * NA-9's high-water/replay half always runs and only its no-new-write half
 * needs `writeCount` (absent ⇒ that half skipped with the NA-9 ID, never a
 * silent pass — NA-9 may appear in BOTH summary lists); NA-12 is always
 * skipped as not checkable. On success resolves with the run's
 * {@link RunSummary} (also delivered via `opts.onSummary`); rejects naming
 * the failing clause ID on the first clause failure.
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
    await withDurable(f, mutableClock, (admission) => {
      const outcome = admission.reserveForVerify(durableRequest(1000, BASE));
      expectAccepted(r, "NA-1", t, outcome, BASE);
      release(outcome);
    });
  });

  if (r.shouldRun("NA-2")) await runClause(r, "NA-2", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, (admission) => {
      const request = durableRequest(2000, BASE);
      const first = admission.reserveForVerify(request);
      expectAccepted(r, "NA-2", t, first, BASE);
      release(first);
      time.now = BASE + 5;
      const replay = admission.reserveForVerify(request);
      expectReplayRefusal(r, "NA-2", t, replay);
      release(replay);
    });
  });

  if (r.shouldRun("NA-3")) await runClause(r, "NA-3", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, (admission) => {
      const request = durableRequest(3000, BASE);
      const first = admission.reserveForVerify(request);
      expectAccepted(r, "NA-3", t, first, BASE);
      release(first);
      // Boundary inclusivity: at now == retainUntil the pair is still a replay.
      time.now = BASE + DURABLE_NONCE_WINDOW;
      const boundary = admission.reserveForVerify(request);
      expectReplayRefusal(r, "NA-3", t, boundary);
      release(boundary);
      // Past the boundary a fresh pair reserves normally (times stay per-window).
      const late = durableRequest(3002, BASE + DURABLE_NONCE_WINDOW);
      const second = admission.reserveForVerify(late);
      expectAccepted(r, "NA-3", t, second, BASE + DURABLE_NONCE_WINDOW);
      release(second);
    });
  });

  if (r.shouldRun("NA-4")) await runClause(r, "NA-4", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, (admission) => {
      const request = durableRequest(4000, BASE);
      const first = admission.reserveForVerify(request);
      expectAccepted(r, "NA-4", t, first, BASE);
      release(first);
      // A replay must not extend retention.
      time.now = BASE + 5;
      const replay = admission.reserveForVerify(request);
      expectReplayRefusal(r, "NA-4", t, replay);
      release(replay);
      // At the ORIGINAL retainUntil + 1 the same pair is expired: a fresh
      // reservation (identity re-presented with an in-window timestamp)
      // commits instead of refusing as a replay.
      time.now = BASE + DURABLE_NONCE_WINDOW + 1;
      const rePresented: DurableAdmissionRequest = {
        ...durableRequest(4004, BASE + 1),
        kid: request.kid,
        nonce: request.nonce,
      };
      const fresh = admission.reserveForVerify(rePresented);
      if (!fresh.accepted) {
        r.fail("NA-4", `pair still live ${fresh.httpStatus} ${fresh.code} at the original retainUntil + 1; retention was extended by the replay`);
      }
      release(fresh);
    });
  });

  if (r.shouldRun("NA-5")) await runClause(r, "NA-5", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, (admission) => {
      const shared = kitB64(5001, 16);
      const kidA = kitB64(5000, 32);
      const kidB = kitB64(5002, 32);
      const requestA: DurableAdmissionRequest = {
        kid: kidA, nonce: shared, signature: kitB64(5003, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 5003",
        timestamp: BASE, window: DURABLE_NONCE_WINDOW, caller: undefined,
      };
      const requestB: DurableAdmissionRequest = {
        kid: kidB, nonce: shared, signature: kitB64(5005, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 5005",
        timestamp: BASE, window: DURABLE_NONCE_WINDOW, caller: undefined,
      };
      const first = admission.reserveForVerify(requestA);
      expectAccepted(r, "NA-5", t, first);
      release(first);
      const second = admission.reserveForVerify(requestB);
      if (!second.accepted) {
        r.fail("NA-5", `same nonce under a second kid collided: ${second.httpStatus} ${second.code}; kids are scoped independently`);
      }
      release(second);
      time.now = BASE + 5;
      const replayA = admission.reserveForVerify(requestA);
      expectReplayRefusal(r, "NA-5", t, replayA);
      release(replayA);
    });
  });

  if (r.shouldRun("NA-6")) {
    // Not checkable in TypeScript: reserveForVerify is synchronous
    // (admission.ts) and JS execution is single-threaded, so two concurrent
    // admissions of the same pair cannot overlap — the sequential duplicate
    // scenario is ordinary replay (NA-2), not concurrency. Reported as an
    // explicit skip, never passed (design section 11.3).
    r.skip("NA-6", "N/A in TypeScript: admission is synchronous and JS execution is single-threaded; concurrent same-pair atomicity is not observable");
  }

  if (r.shouldRun("NA-7")) await runClause(r, "NA-7", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, (admission) => {
      const request = durableRequest(7000, BASE);
      const first = admission.reserveForVerify(request);
      expectAccepted(r, "NA-7", t, first);
      release(first);
      const otherIdentity: DurableAdmissionRequest = {
        ...request,
        signature: kitB64(7005, 64),
        signingBytes: "mcp-jack conformance kit signing bytes 7005",
      };
      time.now = BASE + 5;
      const collision = admission.reserveForVerify(otherIdentity);
      if (collision.accepted) {
        r.fail("NA-7", "a second request identity colliding on the same (kid, nonce) also reserved");
      }
      release(collision);
    });
  });

  if (r.shouldRun("NA-10")) await runClause(r, "NA-10", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, (admission) => {
      const request = durableRequest(10000, BASE);
      const first = admission.reserveForVerify(request);
      expectAccepted(r, "NA-10", t, first);
      release(first);
      // Strictly inside the retention interval the committed reservation must
      // still be a replay: a live reservation is never evicted.
      time.now = BASE + 10;
      const replay = admission.reserveForVerify(request);
      expectReplayRefusal(r, "NA-10", t, replay);
      release(replay);
    });
  });

  if (r.shouldRun("NA-11")) await runClause(r, "NA-11", async () => {
    time.now = BASE; // scenario clock isolation
    await withDurable(f, mutableClock, (admission) => {
      const request = durableRequest(11000, BASE);
      const first = admission.reserveForVerify(request);
      expectAccepted(r, "NA-11", t, first, BASE);
      release(first);
      // A backwards caller-supplied sample must be honored: the store never
      time.now = BASE - 1;
      const backward = admission.reserveForVerify(durableRequest(11004, BASE - 1));
      if (backward.accepted) {
        r.fail("NA-11", "backwards caller sample was ignored (accepted); decisions must use the injected clock only");
      } else {
        t.equal(backward.httpStatus, 503, "NA-11: backwards-sample refusal HTTP status");
        t.equal(backward.code, "clock_unsafe", "NA-11: backwards-sample refusal code; want 503 clock_unsafe");
        release(backward);
      }
    });
  });

  if (r.shouldRun("NA-8")) {
    if (typeof f.newReopenableDurableAdmission !== "function") {
      r.skip("NA-8", "volatile (no durable reopen hook supplied)");
    } else {
      await runClause(r, "NA-8", async () => {
        time.now = BASE; // scenario clock isolation: reopen fixture initializes its store at BASE
        await withReopenableDurable(f, mutableClock, async (current, reopen) => {
          const request = durableRequest(8000, BASE);
          const first = current.reserveForVerify(request);
          expectAccepted(r, "NA-8", t, first, BASE);
          release(first);
          const reopened = await reopen();
          time.now = BASE + 5;
          const replay = reopened.reserveForVerify(request);
          expectReplayRefusal(r, "NA-8", t, replay);
          release(replay);
        });
      });
    }
  }

  if (r.shouldRun("NA-9")) {
    if (typeof f.newReopenableDurableAdmission !== "function") {
      r.skip("NA-9", "volatile (no durable reopen hook supplied)");
    } else {
      await runClause(r, "NA-9", async () => {
        time.now = BASE; // scenario clock isolation: fixture init AND reopen both sample BASE (the stored high-water)
        // Lifecycle mirrors SS-10: dispose the current instance, adopt the
        // reopened instance as the sole final cleanup target.
        const fixture = f.newReopenableDurableAdmission!(mutableClock);
        let adopted: ReopenableInstance<DurableAdmissionInstance> | undefined;
        let currentDisposed = false;
        try {
          const request = durableRequest(9000, BASE);
          const first = fixture.reserveForVerify(request);
          expectAccepted(r, "NA-9", t, first, BASE);
          release(first);
          // Reopen with the stored clock high-water preserved: the kit
          // clock stays exactly at the committed high-water.
          await disposeQuietly(fixture);
          currentDisposed = true;
          adopted = await fixture.reopen();
          try {
            // Bind the optional observer to its fixture instance: a detached
            // method reference would lose `this`.
            const reopenWriteCount = adopted.writeCount;
            const writeObserver = reopenWriteCount === undefined
              ? undefined
              : (): number => reopenWriteCount.call(adopted);
            const writesBefore = writeObserver === undefined ? 0 : writeObserver();
            // (a) Replay persistence: the same pair re-presented at exactly
            // the stored clock high-water is still a replay (the optional
            // no-new-write delta is measured ONLY around this admission).
            const replay = adopted.reserveForVerify(request);
            expectReplayRefusal(r, "NA-9", t, replay);
            release(replay);
            if (writeObserver === undefined) {
              r.skip("NA-9", "skipped (no write observer)");
            } else {
              const delta = writeObserver() - writesBefore;
              if (delta !== 0) {
                r.fail("NA-9", `re-admission after reopen wrote ${delta} times; want no new write`);
              }
            }
            // (b) High-water preservation oracle: a backward caller sample at
            // BASE-1 must refuse 503 clock_unsafe — possible only if the
            // stored high-water (BASE) survived the reopen. A reset high-water
            // would let the probe commit fresh (Go kit parity).
            time.now = BASE - 1;
            const backwardProbe = durableRequest(9004, BASE - 1);
            const probe = adopted.reserveForVerify(backwardProbe);
            if (probe.accepted) {
              r.fail("NA-9", "backward probe after reopen was accepted; the stored high-water was not preserved (want 503 clock_unsafe)");
            } else {
              t.equal(probe.httpStatus, 503, "NA-9: backward-probe refusal HTTP status");
              t.equal(probe.code, "clock_unsafe", "NA-9: backward-probe refusal code; want clock_unsafe");
              release(probe);
            }
          } finally {
            await disposeQuietly(adopted);
          }
        } finally {
          if (adopted === undefined && !currentDisposed) {
            await disposeQuietly(fixture);
          }
        }
      });
    }
  }

  const summary = r.summary("durable");
  opts.onSummary?.(summary);
  return summary;
}
