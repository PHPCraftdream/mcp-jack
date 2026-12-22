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
import { encodeBase64URL, keyId } from "../core/encoding.js";
import type { InviteRecord, RegistryEntry } from "../server/registry/state.js";

/** A wall-clock-free kit clock; the state lane's clauses do not depend on time. */
const stateClock = (): number => 0;

/**
 * A third fixed, valid Ed25519 public key (RFC 8032 test 3 vector) so the
 * SS-5 multi-key probe checks a THREE-key sorted set: the previous two-key
 * oracle only ever contained its own two records, so a defect hiding on a
 * new third entry was outside everything it compared. No SDK change is
 * needed — the strict state-file loader (kid = keyId(publicKey), valid
 * point, validateKeys) accepts this fixture as-is.
 */
export const SS5_EXTRA_PUBLIC_KEY: Uint8Array = Uint8Array.from({
  length: 32,
}, (_v, i) => parseInt(
  "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025".slice(i * 2, i * 2 + 2),
  16,
));

/** The kid bound to {@link SS5_EXTRA_PUBLIC_KEY}. */
export const SS5_EXTRA_KID = keyId(SS5_EXTRA_PUBLIC_KEY);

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
 * three fixed kit Ed25519 keys, so written/reloaded entries pass the strict
 * state-file validation (kid/publicKey binding, valid point).
 */
const publicKeyFor = (kid: string): Uint8Array =>
  kid === SS5_KID ? SS5_PUBLIC_KEY : kid === SS10_KID ? SS10_PUBLIC_KEY : SS5_EXTRA_PUBLIC_KEY;

function putKey(store: StateStoreInstance, kid: string, name: string): void {
  store.update((edit) => edit.putKey({ kid, publicKey: encodeBase64URL(publicKeyFor(kid)), name }));
}

function putInvite(
  store: StateStoreInstance,
  inviteId: string,
  createdBy: string,
): void {
  store.update((edit) => edit.putInvite({ inviteId, createdBy, createdAt: 1, expiresAt: 2 }));
}

/** JSON with sorted property names: record equality must not depend on property order. */
function stable(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v !== null && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v);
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
      // THREE REAL bound keys; the CHECKED key is appended LAST so the SS-5
      // mutant (drops the last appended key) trips on the lookup marker.
      // Sort order is COMPUTED from the kids, never assumed.
      const sorted = [SS5_KID, SS10_KID, SS5_EXTRA_KID].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const checked = SS10_KID;
      const names = new Map<string, string>([
        [SS5_KID, "ss5"],
        [SS10_KID, "checked"],
        [SS5_EXTRA_KID, "extra"],
      ]);
      // ONE edit carrying all three keys, inserted in a deliberately unsorted
      // order with the checked key last: a store that loses keys only on a
      // batched write, or that keeps insertion order in view(), is caught.
      const insertion = sorted.filter((k) => k !== checked).reverse().concat(checked);
      store.update((edit) => {
        for (const kid of insertion) {
          edit.putKey({ kid, publicKey: encodeBase64URL(publicKeyFor(kid)), name: names.get(kid)! });
        }
      });
      // EVERY seeded key must be visible via lookup with its committed name,
      // not just via the view.
      for (const kid of sorted) {
        const entry = store.lookup(kid);
        if (entry === undefined || entry.kid !== kid || entry.name !== names.get(kid)) {
          r.fail("SS-5", `committed key invisible via lookup: ${kid}`);
        }
      }
      const view = store.view();
      const kids = view.keys.map((k) => k.kid);
      // EXACT full sorted set of ALL THREE added keys: element-wise order,
      // no omissions and no duplicates. The previous two-key oracle seeded
      // only two keys and compared both kids of that sorted array, so it
      // never touched a third record — a same-length view where a
      // duplicated kid stands in for a missing third key was outside its
      // entire comparison shape and slipped through; this oracle checks the
      // whole three-element set plus uniqueness.
      if (
        kids.length !== sorted.length ||
        kids.some((kid, i) => kid !== sorted[i]) ||
        new Set(kids).size !== kids.length ||
        view.invites.length !== 0
      ) {
        r.fail("SS-5", `view keys [${kids.join(", ")}] with ${view.invites.length} invites; want exactly the three added keys, the full sorted set (${sorted.join(", ")}) with no omissions or duplicates and no invites`);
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
      // Rich entries: the callback pre-state comparison covers the FULL
      // metadata-bearing keys and invites (not just key IDs), with DIFFERENT
      // optional-metadata values on each side of the edit.
      const keyA: RegistryEntry = {
        kid: SS10_KID,
        publicKey: encodeBase64URL(SS10_PUBLIC_KEY),
        name: "a",
        admin: true,
        notBefore: 10,
        notAfter: null,
      };
      const inviteA: InviteRecord = {
        inviteId: "conformance-ss9-invite-a",
        createdBy: "a",
        createdAt: 1,
        expiresAt: 100,
        admin: true,
        keyTtlSeconds: 60,
        usedBy: "conformance-ss9-user",
        usedAt: 50,
      };
      store.update((edit) => {
        edit.putKey(keyA);
        edit.putInvite(inviteA);
      });
      const keyB: RegistryEntry = {
        kid: SS5_KID,
        publicKey: encodeBase64URL(SS5_PUBLIC_KEY),
        name: "b",
        admin: false,
        notBefore: null,
        notAfter: 999,
      };
      const inviteB: InviteRecord = {
        inviteId: "conformance-ss9-invite-b",
        createdBy: "b",
        createdAt: 2,
        expiresAt: 200,
      };
      const wantPost = stable({ keys: [keyA, keyB].sort((a, b) => (a.kid < b.kid ? -1 : a.kid > b.kid ? 1 : 0)), invites: [inviteB] });
      let consistent = true;
      let detail = "";
      store.update((edit) => {
        // The callback must observe the committed pre-state VERBATIM (full
        // entries, invites included), never an ID-only or filtered shadow.
        const pre = stable({ keys: edit.keys(), invites: edit.invites() });
        const wantPre = stable({ keys: [keyA], invites: [inviteA] });
        if (pre !== wantPre) {
          consistent = false;
          detail = `pre-state metadata mismatch: callback observed ${pre}; want the committed pre-state ${wantPre}`;
          return;
        }
        edit.putKey(keyB);
        edit.putInvite(inviteB);
        edit.removeInvite("conformance-ss9-invite-a");
        const post = stable({ keys: edit.keys(), invites: edit.invites() });
        if (post !== wantPost) {
          consistent = false;
          detail = `callback's own edit not visible inside the callback: observed ${post}; want ${wantPost}`;
        }
      });
      if (!consistent) {
        r.fail("SS-9", `callback edit was ${detail}`);
      }
      // The full committed post-state must match what the callback built.
      const committed = stable({ keys: store.view().keys, invites: store.view().invites });
      if (committed !== wantPost) {
        r.fail("SS-9", `committed post-state was ${committed}; want ${wantPost}`);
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
          // All optional fields are set (admin: true, finite notBefore <
          // notAfter, keyTtlSeconds) so post-reopen loss of ANY field is
          // observable.
          const ss10Key: RegistryEntry = {
            kid: SS10_KID,
            publicKey: encodeBase64URL(SS10_PUBLIC_KEY),
            name: "conformance-ss10",
            admin: true,
            notBefore: 5,
            notAfter: 5000,
          };
          const ss10Invite: InviteRecord = {
            inviteId: "conformance-ss10-invite",
            createdBy: "conformance-kit",
            createdAt: 1,
            expiresAt: 2,
            admin: true,
            keyTtlSeconds: 3600,
            usedBy: "conformance-ss10-user",
            usedAt: 1,
          };
          reopenable.update((edit) => {
            edit.putKey(ss10Key);
            edit.putInvite(ss10Invite);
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
          // FULL record comparison after reopen: every key field (kid,
          // publicKey binding, name, admin, notBefore/notAfter), not just
          // presence and name.
          const keyIntact = entry !== undefined &&
            entry.kid === SS10_KID &&
            entry.publicKey === encodeBase64URL(SS10_PUBLIC_KEY) &&
            entry.admin === true &&
            entry.notBefore === 5 &&
            entry.notAfter === 5000;
          if (!keyIntact) {
            r.fail("SS-10", `reopened key metadata corrupted after reopen: ${JSON.stringify(entry)}; want ${JSON.stringify(ss10Key)}`);
          }
          const invite = reopenedStore.lookupInvite("conformance-ss10-invite");
          if (invite === undefined || invite.createdBy !== "conformance-kit") {
            r.fail("SS-10", "committed invite lost or corrupted after reopen");
          }
          // FULL invite comparison: inviteId, admin, createdBy, createdAt,
          // expiresAt, keyTtlSeconds, usedBy and usedAt — not just presence and
          // createdBy.
          const inviteIntact = invite !== undefined &&
            invite.inviteId === "conformance-ss10-invite" &&
            invite.admin === true &&
            invite.createdAt === 1 &&
            invite.expiresAt === 2 &&
            invite.keyTtlSeconds === 3600 &&
            invite.usedBy === "conformance-ss10-user" &&
            invite.usedAt === 1;
          if (!inviteIntact) {
            r.fail("SS-10", `reopened invite metadata corrupted after reopen: ${JSON.stringify(invite)}; want ${JSON.stringify(ss10Invite)}`);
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
      // Invocation counters are about SUCCESSFUL MUTATING update callbacks.
      // TypeScript only: the update contract is synchronous and JS execution
      // is single-threaded — NO concurrency claim is made. Each update below
      // actually changes state and its counter is checked separately; a
      // read-only update is counted separately too.
      let putCalls = 0;
      store.update((edit) => {
        putCalls++;
        edit.putKey({ kid: SS5_KID, publicKey: encodeBase64URL(SS5_PUBLIC_KEY), name: "ss12" });
      });
      if (putCalls !== 1) {
        r.fail("SS-12", `mutating putKey update invoked its callback ${putCalls} times; want exactly once per successful MUTATING update`);
      }
      let removeCalls = 0;
      store.update((edit) => {
        removeCalls++;
        edit.removeKey(SS5_KID);
      });
      if (removeCalls !== 1) {
        r.fail("SS-12", `mutating removeKey update invoked its callback ${removeCalls} times; want exactly once per successful MUTATING update`);
      }
      let readOnlyCalls = 0;
      store.update(() => {
        readOnlyCalls++;
      });
      if (readOnlyCalls !== 1) {
        r.fail("SS-12", `read-only update invoked its callback ${readOnlyCalls} times; want exactly once per successful update`);
      }
    });
  });

  const summary = r.summary("core");
  opts.onSummary?.(summary);
  return summary;
}
