/**
 * Test-only faulty implementations (mutants, design section 6): one
 * deliberately faulty, marker-specific behavior per clause ID so the
 * only-scoped mutant run fails exactly its target clause. Never part of
 * package exports; consumed only by mutants.test.ts.
 */
import { join } from "node:path";
import { MemoryState, StateEdit } from "../../../src/server/registry/state.js";
import { SS10_KID, SS10_PUBLIC_KEY, kitB64 } from "../../../src/conformance/clauses.js";
import { encodeBase64URL } from "../../../src/core/encoding.js";
import { openFileState } from "../../../src/server/registry/state-file.js";
import type { StateStore, StateView, RegistryEntry, InviteRecord }
  from "../../../src/server/registry/state.js";
import type { FileState } from "../../../src/server/registry/state-file.js";
import { DurableNonceStore } from "../../../src/server/durable/store.js";
import { DurableNonceAdmission } from "../../../src/server/durable/admission.js";
import type { DurableAdmission, DurableAdmissionOutcome, DurableAdmissionRequest }
  from "../../../src/server/durable/admission.js";
import type {
  DurableAdmissionInstance,
  Factory,
  ReopenableInstance,
  StateStoreInstance,
} from "../../../src/conformance/index.js";
import { createDurable, durableReopenFactory, newStateStoreMemory, strictDirectory } from "./kit-fixtures.js";

// ---------------------------------------------------------------------------
// StateStore mutants (SS)
// ---------------------------------------------------------------------------

export type SSFault = "SS-1" | "SS-2" | "SS-3" | "SS-4" | "SS-5" | "SS-6" | "SS-7" | "SS-9" | "SS-10" | "SS-12";

const byKid = (a: RegistryEntry, b: RegistryEntry) => (a.kid < b.kid ? -1 : a.kid > b.kid ? 1 : 0);
const byInvite = (a: InviteRecord, b: InviteRecord) =>
  a.inviteId < b.inviteId ? -1 : a.inviteId > b.inviteId ? 1 : 0;

const cloneEntry = (entry: RegistryEntry): RegistryEntry => ({ ...entry });
const cloneInvite = (invite: InviteRecord): InviteRecord => ({ ...invite });

/** File-backed StateStore on a plain path: ONE FileState opened in the constructor serves all
 * methods (strict decode only at open); reopen returns THIS instance, so the SS-10 mutant reopens
 * onto a fresh empty file identity. */
class FileStateLike implements StateStoreInstance {
  private readonly file: FileState;

  constructor(readonly path: string) {
    this.file = openFileState(path);
  }

  view(): StateView {
    return this.file.view();
  }

  lookup(kid: string): RegistryEntry | undefined {
    return this.file.lookup(kid);
  }

  lookupInvite(inviteId: string): InviteRecord | undefined {
    return this.file.lookupInvite(inviteId);
  }

  update(fn: (edit: StateEdit) => void): void {
    this.file.update(fn);
  }

  reopen(): Promise<ReopenableInstance<StateStoreInstance>> {
    return Promise.resolve(this);
  }

  dispose(): void {}
}

/** In-memory store with exactly one deliberate fault (otherwise MemoryState behavior). */
class MutantState implements StateStore {
  constructor(private readonly fault: SSFault) {}
  private keys: RegistryEntry[] = [];
  private invites: InviteRecord[] = [];

  view(): StateView {
    const leaked = this.fault === "SS-7";
    return {
      keys: leaked ? [...this.keys].sort(byKid) : this.keys.map(cloneEntry).sort(byKid),
      invites: leaked ? [...this.invites].sort(byInvite) : this.invites.map(cloneInvite).sort(byInvite),
    };
  }

  lookup(kid: string): RegistryEntry | undefined {
    const entry = this.keys.find((k) => k.kid === kid);
    if (entry !== undefined) return this.fault === "SS-3" ? entry : cloneEntry(entry);
    if (this.fault === "SS-2") return { kid, publicKey: "", name: "ghost" }; // reports found
    return undefined;
  }

  lookupInvite(inviteId: string): InviteRecord | undefined {
    const index = this.invites.findIndex((v) => v.inviteId === inviteId);
    if (index === -1) return undefined;
    const entry = cloneInvite(this.invites[index]!);
    if (this.fault === "SS-4") this.invites.splice(index, 1); // consumes the invite
    return entry;
  }

  update(fn: (edit: StateEdit) => void): void {
    if (this.fault === "SS-6") {
      let swallowed: unknown;
      const edit = new StateEdit(this.keys.map(cloneEntry), this.invites.map(cloneInvite));
      try {
        fn(edit);
      } catch (error) {
        swallowed = error;
      }
      this.commit(edit); // commits the edit even though fn threw
      if (swallowed !== undefined) throw swallowed;
      return;
    }
    if (this.fault === "SS-9") {
      // The callback reads a FROZEN pre-state: its own edits stay invisible
      // inside the callback (snapshot consistency broken), while the commit
      // itself stays correct so no other clause's marker trips.
      const real = new StateEdit(this.keys.map(cloneEntry), this.invites.map(cloneInvite));
      const frozenKeys = this.keys.map(cloneEntry);
      const frozenInvites = this.invites.map(cloneInvite);
      const stale = {
        key: (kid: string) => frozenKeys.find((k) => k.kid === kid),
        keyByName: (name: string) => frozenKeys.find((k) => k.name === name),
        keys: () => [...frozenKeys].sort(byKid),
        invite: (inviteId: string) => frozenInvites.find((v) => v.inviteId === inviteId),
        invites: () => [...frozenInvites].sort(byInvite),
        putKey: (entry: RegistryEntry) => real.putKey(entry),
        removeKey: (kid: string) => real.removeKey(kid),
        putInvite: (invite: InviteRecord) => real.putInvite(invite),
        removeInvite: (inviteId: string) => real.removeInvite(inviteId),
      };
      fn(stale as unknown as StateEdit);
      this.commit(real);
      return;
    }
    const edit = new StateEdit(this.keys.map(cloneEntry), this.invites.map(cloneInvite));
    const before = new Set(this.keys.map((k) => k.kid));
    if (this.fault === "SS-5") {
      // Drops the LAST APPENDED key: the runner seeds one bound key first and
      // its CHECKED key last, so the checked kid is removed and the runner's
      // lookup of that kid fails (its pinned marker), not just the view-size
      // check. A recording edit proxy preserves append order, which
      // edit.keys() (sorted) would lose.
      const appended: string[] = [];
      const recording = {
        key: (kid: string) => edit.key(kid),
        keyByName: (name: string) => edit.keyByName(name),
        keys: () => edit.keys(),
        invite: (inviteId: string) => edit.invite(inviteId),
        invites: () => edit.invites(),
        putKey: (entry: RegistryEntry) => {
          if (!before.has(entry.kid)) appended.push(entry.kid);
          edit.putKey(entry);
        },
        removeKey: (kid: string) => edit.removeKey(kid),
        putInvite: (invite: InviteRecord) => edit.putInvite(invite),
        removeInvite: (inviteId: string) => edit.removeInvite(inviteId),
      };
      fn(recording as unknown as StateEdit);
      this.commit(edit);
      const doomed = appended[appended.length - 1];
      if (doomed !== undefined) this.keys = this.keys.filter((k) => k.kid !== doomed);
      return;
    }
    if (this.fault === "SS-12") fn(edit); // callback invoked twice for one update
    fn(edit);
    this.commit(edit);
  }

  private commit(edit: StateEdit): void {
    this.keys = edit.keys();
    this.invites = edit.invites();
  }
}

class MutantStateInstance extends MemoryState implements StateStoreInstance {
  constructor(private readonly inner: MutantState) {
    super();
  }

  view(): StateView {
    return this.inner.view();
  }

  lookup(kid: string): RegistryEntry | undefined {
    return this.inner.lookup(kid);
  }

  lookupInvite(inviteId: string): InviteRecord | undefined {
    return this.inner.lookupInvite(inviteId);
  }

  update(fn: (edit: StateEdit) => void): void {
    this.inner.update(fn);
  }

  dispose(): void {}
}

/** SS-10 mutant: the reopen hook abandons the committed file and returns a FRESH empty one (commit before close is discarded). */
class MutantReopenFixture implements ReopenableInstance<StateStoreInstance> {
  constructor(private readonly discarded: FileStateLike, private readonly fresh: string) {}

  view(): StateView {
    return this.discarded.view();
  }

  lookup(kid: string): RegistryEntry | undefined {
    return this.discarded.lookup(kid);
  }

  lookupInvite(inviteId: string): InviteRecord | undefined {
    return this.discarded.lookupInvite(inviteId);
  }

  update(fn: (edit: StateEdit) => void): void {
    this.discarded.update(fn);
  }

  dispose(): void {}

  async reopen(): Promise<ReopenableInstance<StateStoreInstance>> {
    return new FileStateLike(this.fresh);
  }
}

const stateFilePath = (prefix: string): string => join(strictDirectory(prefix), "state.json");

/** Factory whose StateStore carries exactly one SS fault. */
export function mutantStateFactory(fault: SSFault): Factory {
  if (fault === "SS-1") {
    return {
      newStateStore: () => {
        const instance = new MutantStateInstance(new MutantState("SS-1"));
        instance.update((edit) => edit.putKey({
          kid: SS10_KID,
          publicKey: encodeBase64URL(SS10_PUBLIC_KEY),
          name: "seed",
        }));
        return instance;
      },
    };
  }
  if (fault === "SS-10") {
    return {
      newStateStore: () => new FileStateLike(stateFilePath("mcp-jack-kit-mutant-ss10-")),
      newReopenableStateStore: () => new MutantReopenFixture(
        new FileStateLike(stateFilePath("mcp-jack-kit-mutant-ss10-a-")),
        stateFilePath("mcp-jack-kit-mutant-ss10-b-"),
      ),
    };
  }
  return {
    newStateStore: () => new MutantStateInstance(new MutantState(fault)),
  };
}

// ---------------------------------------------------------------------------
// Durable admission mutants (NA)
// ---------------------------------------------------------------------------

export type NAFault = "NA-1" | "NA-2" | "NA-3" | "NA-4" | "NA-5" | "NA-7" | "NA-8" | "NA-9" | "NA-10" | "NA-11";

/** The kit clock time the NA-8/NA-9 scenario markers are pinned to (nonce.ts BASE). */
const MARKER_TIME = 1000;

interface PairState {
  admissions: number;
  firstSignature: string | undefined;
  extendedUntil: number | undefined;
}

const fabricatedAccepted = (clock: () => number): DurableAdmissionOutcome =>
  ({ accepted: true, finalNow: clock(), finish: () => {} });

const fabricatedReplayRefusal = (): DurableAdmissionOutcome => ({
  accepted: false, httpStatus: 401, code: "replayed_nonce",
  message: "mutant replay", nonceRecorded: false, finish: () => {},
});

/** Admission wrapper applying exactly one marker-specific NA fault. `pairs`/`nonces` MAY be shared
 * across reopen generations so per-pair admission history survives reopen (see wrapReopenGeneration). */
class MutantAdmission implements DurableAdmission {
  private readonly pairs: Map<string, PairState>;
  private readonly nonces: Map<string, string>;

  constructor(
    private readonly inner: DurableAdmission,
    private readonly fault: NAFault,
    private readonly clock: () => number,
    sharedPairs?: Map<string, PairState>,
    sharedNonces?: Map<string, string>,
  ) {
    this.pairs = sharedPairs ?? new Map();
    this.nonces = sharedNonces ?? new Map();
  }

  reserveForVerify(request: DurableAdmissionRequest): DurableAdmissionOutcome {
    const key = `${request.kid}\u0000${request.nonce}`;
    const state = this.pairs.get(key) ?? { admissions: 0, firstSignature: undefined, extendedUntil: undefined };
    this.pairs.set(key, state);
    state.admissions++;
    const now = this.clock();
    if (this.fault === "NA-4" && state.extendedUntil !== undefined && now <= state.extendedUntil) {
      return fabricatedReplayRefusal(); // retention was extended by the earlier replay
    }
    if (this.fault === "NA-5") {
      const seenKid = this.nonces.get(request.nonce);
      if (seenKid !== undefined && seenKid !== request.kid) {
        return fabricatedReplayRefusal(); // no kid scoping: nonce collides across kids
      }
    }
    const outcome = this.inner.reserveForVerify(request);
    if (outcome.accepted) {
      state.firstSignature ??= request.signature;
      this.nonces.set(request.nonce, request.kid);
      if (this.fault === "NA-1") {
        outcome.finish(); // release the real lease before reporting a fake replay
        return fabricatedReplayRefusal(); // first use reported as replay
      }
      return outcome;
    }
    const replayRefusal = outcome.code === "replayed_nonce";
    if (replayRefusal) {
      if (this.fault === "NA-2") return fabricatedAccepted(this.clock); // replay reported as fresh
      if (this.fault === "NA-3" && now === request.timestamp + request.window) {
        return fabricatedAccepted(this.clock); // boundary treated as exclusive
      }
      if (this.fault === "NA-4" && state.admissions >= 2) {
        // The replay refreshed retention: nothing flips now, but every later
        // admission of this pair within the extended window is refused.
        state.extendedUntil = now + request.window;
      }
      if (this.fault === "NA-7" && state.firstSignature !== undefined && request.signature !== state.firstSignature) {
        return fabricatedAccepted(this.clock); // a different request identity is allowed through
      }
      if (this.fault === "NA-10" && now > request.timestamp && now < request.timestamp + request.window) {
        return fabricatedAccepted(this.clock); // live reservation evicted
      }
      if (this.fault === "NA-8" && now > MARKER_TIME) {
        return fabricatedAccepted(this.clock); // live entry forgotten on reopen (post high-water marker)
      }
    }
    return outcome;
  }
}

/**
 * Wraps one generation of a reopenable reference fixture with the
 * reopen-scenario fault. The per-pair state maps are created ONCE and shared
 * across every recursive generation wrapper, so the admission history
 * recorded before dispose/reopen is still visible to the post-reopen
 * wrapper — otherwise the post-reopen replay would look like a first
 * admission and the NA-8/NA-9 flip branches could never fire. The markers
 * stay mutually exclusive: NA-8 flips strictly AFTER the stored high-water
 * (NA-8 scenario clock 1005, NA-8 re-admission only), NA-9 flips only the
 * reopenAt startup-sample probe (below the persisted high-water), so neither
 * trips the other's clause.
 */
/** A fabricated post-reset generation for the NA-9 reopenAt mutant: its only
 * observable is that reopenAt RESOLVED (the store started below the persisted
 * high-water), so every admission reports fabricated acceptance. */
function fabricatedResetGeneration(clock: () => number): ReopenableInstance<DurableAdmissionInstance> {
  const stub: ReopenableInstance<DurableAdmissionInstance> = {
    reserveForVerify: () => fabricatedAccepted(clock),
    dispose: (): void => {},
    reopen: async () => stub,
    reopenAt: async () => stub,
  };
  return stub;
}
function wrapReopenGeneration(
  inner: ReopenableInstance<DurableAdmissionInstance>,
  fault: NAFault,
  clock: () => number,
  pairs?: Map<string, PairState>,
  nonces?: Map<string, string>,
): ReopenableInstance<DurableAdmissionInstance> {
  const sharedPairs = pairs ?? new Map<string, PairState>();
  const sharedNonces = nonces ?? new Map<string, string>();
  const mutant = new MutantAdmission(inner, fault, clock, sharedPairs, sharedNonces);
  return {
    reserveForVerify: (request) => mutant.reserveForVerify(request),
    dispose: (): void => {
      inner.dispose();
    },
    reopen: async () => wrapReopenGeneration(await inner.reopen(), fault, clock, sharedPairs, sharedNonces),
    // NA-9 startup-sample fault: the reset high-water is emulated by
    // SWALLOWING the reference reopenAt's fail-closed 503 clock_unsafe and
    // resolving with a fabricated generation — the runner's parity oracle
    // (reopenAt must reject) then trips with its pinned reason. Other faults
    // delegate reopenAt untouched (wrapped), so they never trip NA-9.
    ...(fault === "NA-9" && inner.reopenAt !== undefined
      ? {
          reopenAt: async (startupNow: number) => {
            try {
              return await inner.reopenAt!(startupNow);
            } catch (error) {
              // ONLY the exact structured expected reference result
              // (fail-closed 503 clock_unsafe) is emulated as a reset
              // high-water; any fixture/corruption/permission error is
              // rethrown unchanged so it cannot falsely satisfy the NA-9
              // mutant mapping.
              const e = error as { httpStatus?: unknown; code?: unknown };
              if (e?.httpStatus === 503 && e?.code === "clock_unsafe") {
                return fabricatedResetGeneration(clock);
              }
              throw error;
            }
          },
        }
      : (inner.reopenAt !== undefined
        ? { reopenAt: async (startupNow: number) => wrapReopenGeneration(await inner.reopenAt!(startupNow), fault, clock, sharedPairs, sharedNonces) }
        : {})),
    ...(inner.writeCount !== undefined ? { writeCount: (): number => inner.writeCount!() } : {}),
  };
}

/**
 * Durable factory whose admission carries exactly one NA fault. NA-8/9 wrap
 * the reference reopen fixture with a marker pinned to the reopen scenario:
 * NA-8 flips re-admissions strictly AFTER the stored high-water (the live
 * entry is forgotten), NA-9 flips the reopenAt startup-sample probe (it
 * swallows the reference's fail-closed 503 clock_unsafe and resolves,
 * emulating a reset high-water). NA-11 ignores the injected
 * clock and runs the backend on its own constant clock.
 */
export function mutantDurableFactory(fault: NAFault): Factory {
  if (fault === "NA-11") {
    return {
      newStateStore: newStateStoreMemory,
      newDurableAdmission: (injectedClock): DurableAdmissionInstance => {
        void injectedClock; // the mutant does not honor the kit clock
        const ownClock = (): number => MARKER_TIME;
        const store = createDurable(join(strictDirectory("mcp-jack-kit-mutant-na11-"), "nonce-store"), ownClock);
        const admission = new DurableNonceAdmission({ store, now: ownClock });
        return Object.assign(admission, {
          dispose: (): void => {
            store.close();
          },
        });
      },
    };
  }
  if (fault === "NA-8" || fault === "NA-9") {
    const reference = durableReopenFactory();
    return {
      newStateStore: newStateStoreMemory,
      newDurableAdmission: reference.newDurableAdmission!,
      newReopenableDurableAdmission: (clock) =>
        wrapReopenGeneration(reference.newReopenableDurableAdmission!(clock), fault, clock),
    };
  }
  return {
    newStateStore: newStateStoreMemory,
    newDurableAdmission: (clock): DurableAdmissionInstance => {
      const store = createDurable(join(strictDirectory("mcp-jack-kit-mutant-durable-"), "nonce-store"), clock);
      const admission = new DurableNonceAdmission({ store, now: clock });
      const mutant = new MutantAdmission(admission, fault, clock);
      return {
        reserveForVerify: (request) => mutant.reserveForVerify(request),
        dispose: (): void => {
          store.close();
        },
      };
    },
  };
}
