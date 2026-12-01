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

function putKey(store: StateStoreInstance, kid: string, name: string): void {
  store.update((edit) => edit.putKey({ kid, publicKey: "", name }));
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
      putKey(store, "conformance-ss3-kid", "original");
      const entry = store.lookup("conformance-ss3-kid");
      if (entry === undefined) {
        r.fail("SS-3", "seeded kid not found");
      }
      (entry as { name: string }).name = "mutated";
      const again = store.lookup("conformance-ss3-kid");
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
      putKey(store, "conformance-ss5-b-kid", "b");
      putKey(store, "conformance-ss5-a-kid", "a");
      const entry = store.lookup("conformance-ss5-a-kid");
      if (entry === undefined) {
        r.fail("SS-5", "committed key invisible via lookup");
      }
      const view = store.view();
      const kids = view.keys.map((k) => k.kid);
      if (
        kids.length !== 2 || kids[0] !== "conformance-ss5-a-kid" || kids[1] !== "conformance-ss5-b-kid" ||
        view.invites.length !== 0
      ) {
        r.fail("SS-5", `view keys [${kids.join(", ")}] with ${view.invites.length} invites; want exactly the two added keys sorted by kid and no invites`);
      }
    });
  });

  if (r.shouldRun("SS-6")) await runClause(r, "SS-6", async () => {
    await withStore(f, (store) => {
      putKey(store, "conformance-ss6-kept-kid", "kept");
      putInvite(store, "conformance-ss6-kept-invite", "conformance-kit");
      const before = viewJson(store);
      const sentinel = new Error("conformance ss6 boom");
      let thrown: unknown;
      try {
        store.update((edit) => {
          edit.putKey({ kid: "conformance-ss6-doomed-kid", publicKey: "", name: "doomed" });
          edit.removeKey("conformance-ss6-kept-kid");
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
      putKey(store, "conformance-ss7-kid", "original");
      putInvite(store, "conformance-ss7-invite", "conformance-kit");
      const view = store.view();
      if (view.keys.length !== 1 || view.invites.length !== 1) {
        r.fail("SS-7", `unexpected view size keys=${view.keys.length} invites=${view.invites.length}`);
      }
      (view.keys[0] as { name: string }).name = "mutated";
      (view.invites[0] as { createdBy: string }).createdBy = "mutated";
      view.keys.push({ kid: "conformance-ss7-extra", publicKey: "", name: "extra" });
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
      putKey(store, "conformance-ss9-a", "a");
      let consistent = true;
      let detail = "";
      store.update((edit) => {
        const pre = edit.keys().map((k) => k.kid);
        if (pre.length !== 1 || pre[0] !== "conformance-ss9-a") {
          consistent = false;
          detail = `callback observed [${pre.join(", ")}]; want exactly the committed pre-state`;
        }
        edit.putKey({ kid: "conformance-ss9-b", publicKey: "", name: "b" });
        const post = edit.keys().map((k) => k.kid);
        if (post.length !== 2 || !post.includes("conformance-ss9-a") || !post.includes("conformance-ss9-b")) {
          consistent = false;
          detail = `callback's own edit not visible inside the callback: [${post.join(", ")}]`;
        }
      });
      if (!consistent) {
        r.fail("SS-9", `callback edit was ${detail}`);
      }
      if (store.lookup("conformance-ss9-b") === undefined) {
        r.fail("SS-9", "committed key invisible after update");
      }
    });
  });

  if (r.shouldRun("SS-10")) {
    if (f.newReopenableStateStore === undefined) {
      r.skip("SS-10", "volatile (no state-store reopen hook supplied)");
    } else {
      await runClause(r, "SS-10", async () => {
        // Lifecycle: the kit disposes the CURRENT instance, adopts the
        // instance returned by reopen() as the SOLE final cleanup target,
        // and never double-disposes: on a rejected reopen the instance is
        // already disposed and nothing is adopted, so cleanup disposes
        // nothing more. KitFailure from r.fail propagates unwrapped.
        const fixture = f.newReopenableStateStore!(stateClock);
        let adopted: ReopenableInstance<StateStoreInstance> | undefined;
        let currentDisposed = false;
        try {
          // Fixtures must survive the strict state-file load validation: a
          // real Ed25519 public key whose kid binds it, and a valid invite.
          fixture.update((edit) => {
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
          await disposeQuietly(fixture);
          currentDisposed = true;
          try {
            adopted = await fixture.reopen();
          } catch (error) {
            r.fail("SS-10", `reopen failed: ${error instanceof Error ? error.message : String(error)}`);
          }
          const entry = adopted?.lookup(SS10_KID);
          if (entry === undefined || entry.name !== "conformance-ss10") {
            r.fail("SS-10", "committed key lost or corrupted after reopen");
          }
          const invite = adopted?.lookupInvite("conformance-ss10-invite");
          if (invite === undefined || invite.createdBy !== "conformance-kit") {
            r.fail("SS-10", "committed invite lost or corrupted after reopen");
          }
        } finally {
          if (adopted !== undefined) {
            await disposeQuietly(adopted);
          } else if (!currentDisposed) {
            await disposeQuietly(fixture);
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
