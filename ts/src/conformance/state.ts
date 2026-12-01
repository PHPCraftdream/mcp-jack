/**
 * StateStore conformance lane (phase 1, family SS): SS-1..7, SS-9, SS-10 and
 * SS-12. SS-8 is N/A in TypeScript (the StateStore.update contract is
 * synchronous and JS execution is single-threaded, so overlapping calls
 * cannot occur) and is reported as an explicit clause-ID skip, never a
 * silent pass; SS-11 is retired and never reported. SS-9 is the sequential
 * snapshot form: an update callback observes exactly the committed pre-state
 * plus its own edits (design section 11.3).
 */
import type { ConformanceAssert, Factory, ReopenableInstance, RunOptions, RunSummary, StateStoreInstance } from "./index.js";
import {
  Reporter,
  SS10_KID,
  SS10_PUBLIC_KEY,
  SS5_KID,
  SS5_PUBLIC_KEY,
  disposeIfCallable,
  disposeQuietly,
  runClause,
} from "./clauses.js";
import { encodeBase64URL } from "../core/encoding.js";

/** A wall-clock-free kit clock; the state lane's clauses do not depend on time. */
const stateClock = (): number => 0;

/** Fresh instance per clause; disposal always runs and never masks a verdict. */
async function withStore<T>(
  f: Factory,
  body: (store: StateStoreInstance) => T | Promise<T>,
): Promise<T> {
  const store = f.newStateStore(stateClock);
  try {
    return await body(store);
  } finally {
    await disposeQuietly(store);
  }
}

/**
 * Seeds one REAL, bound key fixture: kid = keyId(publicKey) for one of the
 * two fixed kit Ed25519 keys, so written/reloaded entries pass the strict
 * state-file validation (kid/publicKey binding, valid point).
 */
function putKey(store: StateStoreInstance, kid: string, name: string): void {
  const publicKey = kid === SS5_KID ? SS5_PUBLIC_KEY : SS10_PUBLIC_KEY;
  store.update((edit) => edit.putKey({ kid, publicKey: encodeBase64URL(publicKey), name }));
}

function putInvite(
  store: StateStoreInstance,
  inviteId: string,
  createdBy: string,
): void {
  store.update((edit) => edit.putInvite({ inviteId, createdBy, createdAt: 1, expiresAt: 2 }));
}

/** Full logical state comparison for SS-6 (views are already sorted deep copies). */
function viewJson(store: StateStoreInstance): string {
  return JSON.stringify(store.view());
}

/**
 * Runs the StateStore lane (tier "core"): SS-1..7, SS-9, SS-12 always;
 * SS-10 only when the factory supplies `newReopenableStateStore` (absent ⇒
 * `skipped (volatile)`); SS-8 is reported skipped as N/A in TS. On success
 * resolves with the run's {@link RunSummary} (also delivered via
 * `opts.onSummary`); rejects naming the failing clause ID on the first
 * clause failure. Every skipped clause ID also went to `opts.onSkip`.
 */
export async function runStateStore(f: Factory, t: ConformanceAssert, opts: RunOptions = {}): Promise<RunSummary> {
  const r = new Reporter(t, opts);
  // SS-8: declared N/A for this language — reported for every SELECTED run
  // (the `only` filter excludes it, per RunOptions).
  if (r.shouldRun("SS-8")) {
    r.skip("SS-8", "N/A in TypeScript: update is synchronous and JS execution is single-threaded");
  }

  if (r.shouldRun("SS-1")) await runClause(r, "SS-1", async () => {
    await withStore(f, (store) => {
      const view = store.view();
      if (view.keys.length !== 0 || view.invites.length !== 0) {
        r.fail("SS-1", `fresh store has ${view.keys.length} keys, ${view.invites.length} invites; want an empty sorted store`);
      }
    });
  });

  if (r.shouldRun("SS-2")) await runClause(r, "SS-2", async () => {
    await withStore(f, (store) => {
      const entry = store.lookup("conformance-ss2-missing-kid");
      if (entry !== undefined) {
        r.fail("SS-2", `lookup of an unknown kid reported found: ${JSON.stringify(entry)}`);
      }
    });
  });

  if (r.shouldRun("SS-3")) await runClause(r, "SS-3", async () => {
    await withStore(f, (store) => {
      putKey(store, SS10_KID, "original");
      const entry = store.lookup(SS10_KID);
      if (entry === undefined) {
        r.fail("SS-3", "seeded kid not found");
      }
      (entry as { name: string }).name = "mutated";
      const again = store.lookup(SS10_KID);
      if (again === undefined || again.name !== "original") {
        r.fail("SS-3", `lookup leaked a live reference (name now ${again === undefined ? "absent" : again.name})`);
      }
    });
  });

  if (r.shouldRun("SS-4")) await runClause(r, "SS-4", async () => {
    await withStore(f, (store) => {
      const missing = store.lookupInvite("conformance-ss4-missing-invite");
      if (missing !== undefined) {
        r.fail("SS-4", `lookupInvite of an unknown id reported found: ${JSON.stringify(missing)}`);
      }
      putInvite(store, "conformance-ss4-invite", "conformance-kit");
      for (let i = 0; i < 3; i++) {
        const invite = store.lookupInvite("conformance-ss4-invite");
        if (invite === undefined) {
          r.fail("SS-4", `seeded invite disappeared after ${i} read-only lookups (invite was consumed)`);
        }
      }
    });
  });

  if (r.shouldRun("SS-5")) await runClause(r, "SS-5", async () => {
    await withStore(f, (store) => {
      // Two REAL bound keys; the CHECKED key is appended LAST so the SS-5
      // mutant (drops the last appended key) trips on the lookup marker.
      // Sort order is COMPUTED from the kids, never assumed.
      const checked = SS10_KID < SS5_KID ? SS10_KID : SS5_KID;
      const first = SS10_KID < SS5_KID ? SS5_KID : SS10_KID;
      putKey(store, first, "first");
      putKey(store, checked, "checked");
      const entry = store.lookup(checked);
      if (entry === undefined) {
        r.fail("SS-5", "committed key invisible via lookup");
      }
      const view = store.view();
      const kids = view.keys.map((k) => k.kid);
      const expected = [checked, first].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      if (
        kids.length !== 2 || kids[0] !== expected[0] || kids[1] !== expected[1] ||
        view.invites.length !== 0
      ) {
        r.fail("SS-5", `view keys [${kids.join(", ")}] with ${view.invites.length} invites; want exactly the two added keys sorted by kid (${expected.join(", ")}) and no invites`);
      }
    });
  });

  if (r.shouldRun("SS-6")) await runClause(r, "SS-6", async () => {
    await withStore(f, (store) => {
      putKey(store, SS10_KID, "kept");
      putInvite(store, "conformance-ss6-kept-invite", "conformance-kit");
      const before = viewJson(store);
      const sentinel = new Error("conformance ss6 boom");
      let thrown: unknown;
      try {
        store.update((edit) => {
          edit.putKey({ kid: SS5_KID, publicKey: encodeBase64URL(SS5_PUBLIC_KEY), name: "doomed" });
          edit.removeKey(SS10_KID);
          edit.putInvite({ inviteId: "conformance-ss6-doomed-invite", createdBy: "x", createdAt: 1, expiresAt: 2 });
          edit.removeInvite("conformance-ss6-kept-invite");
          throw sentinel;
        });
      } catch (error) {
        thrown = error;
      }
      if (thrown !== sentinel) {
        r.fail("SS-6", `update error = ${String(thrown)}; want the callback error thrown unchanged`);
      }
      const after = viewJson(store);
      if (after !== before) {
        r.fail("SS-6", `failed update changed the logical state: before ${before} after ${after}`);
      }
    });
  });

  if (r.shouldRun("SS-7")) await runClause(r, "SS-7", async () => {
    await withStore(f, (store) => {
      putKey(store, SS10_KID, "original");
      putInvite(store, "conformance-ss7-invite", "conformance-kit");
      const view = store.view();
      if (view.keys.length !== 1 || view.invites.length !== 1) {
        r.fail("SS-7", `unexpected view size keys=${view.keys.length} invites=${view.invites.length}`);
      }
      (view.keys[0] as { name: string }).name = "mutated";
      (view.invites[0] as { createdBy: string }).createdBy = "mutated";
      view.keys.push({ kid: SS5_KID, publicKey: encodeBase64URL(SS5_PUBLIC_KEY), name: "extra" });
      const again = store.view();
      if (
        again.keys.length !== 1 || again.keys[0]?.name !== "original" ||
        again.invites[0]?.createdBy !== "conformance-kit"
      ) {
        r.fail("SS-7", `view leaked live references: ${JSON.stringify(again)}`);
      }
    });
  });

  if (r.shouldRun("SS-9")) await runClause(r, "SS-9", async () => {
    await withStore(f, (store) => {
      putKey(store, SS10_KID, "a");
      let consistent = true;
      let detail = "";
      store.update((edit) => {
        const pre = edit.keys().map((k) => k.kid);
        if (pre.length !== 1 || pre[0] !== SS10_KID) {
          consistent = false;
          detail = `callback observed [${pre.join(", ")}]; want exactly the committed pre-state`;
        }
        edit.putKey({ kid: SS5_KID, publicKey: encodeBase64URL(SS5_PUBLIC_KEY), name: "b" });
        const post = edit.keys().map((k) => k.kid);
        if (post.length !== 2 || !post.includes(SS10_KID) || !post.includes(SS5_KID)) {
          consistent = false;
          detail = `callback's own edit not visible inside the callback: [${post.join(", ")}]`;
        }
      });
      if (!consistent) {
        r.fail("SS-9", `callback edit was ${detail}`);
      }
      if (store.lookup(SS5_KID) === undefined) {
        r.fail("SS-9", "committed key invisible after update");
      }
    });
  });

  if (r.shouldRun("SS-10")) {
    if (typeof f.newReopenableStateStore !== "function") {
      // Absent OR non-callable optional capability: an explicit SS-10 skip
      // (never a thrown crash from invoking a bad value).
      r.skip("SS-10", f.newReopenableStateStore === undefined
        ? "volatile (no state-store reopen hook supplied)"
        : "incomplete state-store reopen capability supplied (malformed hook)");
    } else {
      await runClause(r, "SS-10", async () => {
        // Runtime guard: a PRESENT but malformed reopen fixture is an
        // explicit skip via skipClause (never executed/passed), never a
        // thrown crash; a callable dispose is still honored for cleanup.
        // A complete state-store fixture needs the slot methods, dispose and
        // reopen.
        const supplied = f.newReopenableStateStore!(stateClock) as unknown;
        const suppliedRecord = supplied as Record<string, unknown> | undefined | null;
        const malformedInitial =
          typeof suppliedRecord !== "object" || suppliedRecord === null ||
          typeof suppliedRecord.view !== "function" ||
          typeof suppliedRecord.lookup !== "function" ||
          typeof suppliedRecord.lookupInvite !== "function" ||
          typeof suppliedRecord.update !== "function" ||
          typeof suppliedRecord.dispose !== "function" ||
          typeof suppliedRecord.reopen !== "function";
        if (malformedInitial) {
          await disposeIfCallable(supplied);
          r.skipClause("SS-10", "incomplete state-store reopen capability supplied (malformed fixture)");
        }
        const reopenable = supplied as ReopenableInstance<StateStoreInstance>;
        let adopted: ReopenableInstance<StateStoreInstance> | undefined;
        let currentDisposed = false;
        try {
          // Fixtures must survive the strict state-file load validation: a
          // real Ed25519 public key whose kid binds it, and a valid invite.
          reopenable.update((edit) => {
            edit.putKey({
              kid: SS10_KID,
              publicKey: encodeBase64URL(SS10_PUBLIC_KEY),
              name: "conformance-ss10",
            });
            edit.putInvite({
              inviteId: "conformance-ss10-invite",
              createdBy: "conformance-kit",
              createdAt: 1,
              expiresAt: 2,
            });
          });
          // ONE explicit strict close is the required reopen transition: a
          // failed close is never silently accepted (the reopened load could
          // prove nothing); it fails SS-10 and the final cleanup retries once.
          try {
            await reopenable.dispose();
            currentDisposed = true;
          } catch (closeError) {
            r.fail("SS-10", `close before reopen failed: ${closeError instanceof Error ? closeError.message : String(closeError)}`);
          }
          try {
            adopted = await reopenable.reopen();
          } catch (error) {
            r.fail("SS-10", `reopen failed: ${error instanceof Error ? error.message : String(error)}`);
          }
          // Validate the reopened value before ANY use: a malformed returned
          // fixture aborts the clause as skipped (never cast/used), disposed
          // if possible.
          const adoptedRecord = adopted as Record<string, unknown> | undefined | null;
          if (
            typeof adoptedRecord !== "object" || adoptedRecord === null ||
            typeof adoptedRecord.view !== "function" ||
            typeof adoptedRecord.lookup !== "function" ||
            typeof adoptedRecord.lookupInvite !== "function" ||
            typeof adoptedRecord.update !== "function" ||
            typeof adoptedRecord.dispose !== "function"
          ) {
            await disposeIfCallable(adopted);
            adopted = undefined;
            r.skipClause("SS-10", "skipped (reopen returned a malformed fixture)");
          }
          const reopenedStore = adopted as StateStoreInstance;
          const entry = reopenedStore.lookup(SS10_KID);
          if (entry === undefined || entry.name !== "conformance-ss10") {
            r.fail("SS-10", "committed key lost or corrupted after reopen");
          }
          const invite = reopenedStore.lookupInvite("conformance-ss10-invite");
          if (invite === undefined || invite.createdBy !== "conformance-kit") {
            r.fail("SS-10", "committed invite lost or corrupted after reopen");
          }
        } finally {
          if (adopted !== undefined) {
            await disposeQuietly(adopted);
          } else if (!currentDisposed) {
            await disposeQuietly(reopenable);
          }
        }
      });
    }
  }

  if (r.shouldRun("SS-12")) await runClause(r, "SS-12", async () => {
    await withStore(f, (store) => {
      let calls = 0;
      store.update(() => {
        calls++;
      });
      if (calls !== 1) {
        r.fail("SS-12", `update callback invoked ${calls} times; want exactly once per successful update`);
      }
    });
  });

  const summary = r.summary("core");
  opts.onSummary?.(summary);
  return summary;
}
