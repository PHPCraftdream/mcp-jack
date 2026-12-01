/**
 * Test-only faulty implementations (mutants, design section 6): one
 * deliberately faulty, marker-specific behavior per clause ID so the
 * only-scoped mutant run fails exactly its target clause. Never part of
 * package exports; consumed only by mutants.test.ts.
 */
import { join } from "node:path";
import { MemoryState, StateEdit } from "../../../src/server/registry/state.js";
import { SS10_KID, SS10_PUBLIC_KEY, kitB64 } from "../../../src/conformance/clauses.js";
import { DURABLE_NONCE_WINDOW } from "../../../src/conformance/nonce.js";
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

/** Extra test-only mutants probing the HARDENED probes (beyond the canonical one-per-clause set). */
export type SSExtraFault = "SS-5-dup-view" | "SS-9-metadata" | "SS-10-metadata-loss" | "SS-12-mutating";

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
  constructor(private readonly fault: SSFault | SSExtraFault) {}
  private keys: RegistryEntry[] = [];
  private invites: InviteRecord[] = [];

  view(): StateView {
    const leaked = this.fault === "SS-7";
    if (this.fault === "SS-5-dup-view") {
      // Same-LENGTH three-key view where the THIRD kid duplicates the FIRST
      // (one seeded kid is missing, length preserved). The OLD two-key SS-5
      // oracle seeded exactly two keys and compared only those two kids of
      // the sorted array, so it never touched a third record: a defect
      // standing in on a NEW third entry (kid[2] duplicating kid[0]) was
      // outside its entire comparison shape and slipped through. The
      // hardened three-key oracle checks the EXACT full sorted set of all
      // three kids (element-wise + uniqueness via set size) and rejects it.
      const keys = this.keys.map(cloneEntry).sort(byKid);
      const duplicated = keys.length >= 3 ? [keys[0]!, keys[1]!, keys[0]!] : keys;
      return { keys: duplicated, invites: this.invites.map(cloneInvite).sort(byInvite) };
    }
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
    if (this.fault === "SS-9-metadata") {
      // The callback's pre-state keeps every key ID and reflects every edit,
      // but the key METADATA is corrupted (name shadowed) and one invite is
      // hidden — while keys()/invites() stay LIVE: they preserve the
      // original key IDs, include the callback's own putKey(keyB) and
      // putInvite/removeInvite changes on top of the (corrupted) pre-state
      // shadow. An old ID-only pre/post probe therefore sees exactly the
      // committed ID sets ([A] then [A, keyB]) and PASSES this mutant; the
      // full-metadata pre-state oracle (names, optional fields, invites)
      // rejects it on its pinned FIRST failure.
      const real = new StateEdit(this.keys.map(cloneEntry), this.invites.map(cloneInvite));
      const shadowKeys = this.keys.map(cloneEntry).map((k) => ({ ...k, name: `shadow-${k.name}` }));
      const shadowInvites = this.invites
        .slice(0, Math.max(0, this.invites.length - 1))
        .map(cloneInvite);
      const addedKeys: RegistryEntry[] = [];
      const addedInvites: InviteRecord[] = [];
      const removedKids = new Set<string>();
      const removedInviteIds = new Set<string>();
      const liveKeys = (): RegistryEntry[] =>
        [...shadowKeys.filter((k) => !removedKids.has(k.kid)), ...addedKeys].sort(byKid);
      const liveInvites = (): InviteRecord[] =>
        [...shadowInvites.filter((v) => !removedInviteIds.has(v.inviteId)), ...addedInvites].sort(byInvite);
      const staleShadow = {
        key: (kid: string) => liveKeys().find((k) => k.kid === kid),
        keyByName: (name: string) => liveKeys().find((k) => k.name === name),
        keys: () => liveKeys(),
        invite: (inviteId: string) => liveInvites().find((v) => v.inviteId === inviteId),
        invites: () => liveInvites(),
        putKey: (entry: RegistryEntry) => {
          real.putKey(entry);
          removedKids.delete(entry.kid);
          const i = addedKeys.findIndex((k) => k.kid === entry.kid);
          if (i === -1) addedKeys.push(cloneEntry(entry));
          else addedKeys[i] = cloneEntry(entry);
        },
        removeKey: (kid: string) => {
          real.removeKey(kid);
          removedKids.add(kid);
          const i = addedKeys.findIndex((k) => k.kid === kid);
          if (i !== -1) addedKeys.splice(i, 1);
        },
        putInvite: (invite: InviteRecord) => {
          real.putInvite(invite);
          removedInviteIds.delete(invite.inviteId);
          const i = addedInvites.findIndex((v) => v.inviteId === invite.inviteId);
          if (i === -1) addedInvites.push(cloneInvite(invite));
          else addedInvites[i] = cloneInvite(invite);
        },
        removeInvite: (inviteId: string) => {
          real.removeInvite(inviteId);
          removedInviteIds.add(inviteId);
          const i = addedInvites.findIndex((v) => v.inviteId === inviteId);
          if (i !== -1) addedInvites.splice(i, 1);
        },
      };
      fn(staleShadow as unknown as StateEdit);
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
    if (this.fault === "SS-12-mutating") {
      // Repeats the callback ONLY when the edit actually MUTATES the state;
      // the old probe used a no-op callback, observed a single invocation and
      // passed this mutant. Commit semantics stay correct so no other
      // clause's marker trips.
      fn(edit);
      const before = JSON.stringify([this.keys, this.invites]);
      this.commit(edit);
      const after = JSON.stringify([this.keys, this.invites]);
      if (before !== after) fn(edit);
      return;
    }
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

/** SS-10 metadata-loss mutant: the reopen generation serves the SAME records
 * with every previously checked field intact (presence, key name, invite
 * createdBy) but silently corrupts every OTHER field (key admin/notBefore/
 * notAfter, invite admin/createdAt/expiresAt/keyTtlSeconds). The old probe
 * (presence + name/createdBy only) passed this state; the full-record
 * post-reopen comparison must reject it. The FILE on disk stays valid, so the
 * strict state-file loader still accepts the fixture. */
class MetadataLossFileState extends FileStateLike {
  lookup(kid: string): RegistryEntry | undefined {
    const entry = super.lookup(kid);
    if (entry === undefined) return undefined;
    return {
      kid: entry.kid,
      publicKey: entry.publicKey,
      name: entry.name,
      admin: false,
      notBefore: 9999,
      notAfter: 1,
    };
  }

  lookupInvite(inviteId: string): InviteRecord | undefined {
    const invite = super.lookupInvite(inviteId);
    if (invite === undefined) return undefined;
    return {
      inviteId: invite.inviteId,
      createdBy: invite.createdBy,
      createdAt: 99,
      expiresAt: 98,
      admin: false,
      keyTtlSeconds: -1,
    };
  }
}

/** Reopenable wrapper whose initial generation is faithful and whose reopen
 * generation loses the non-checked metadata (see MetadataLossFileState). */
class MutantMetadataReopenFixture implements ReopenableInstance<StateStoreInstance> {
  constructor(private readonly initial: FileStateLike, private readonly path: string) {}

  view(): StateView {
    return this.initial.view();
  }

  lookup(kid: string): RegistryEntry | undefined {
    return this.initial.lookup(kid);
  }

  lookupInvite(inviteId: string): InviteRecord | undefined {
    return this.initial.lookupInvite(inviteId);
  }

  update(fn: (edit: StateEdit) => void): void {
    this.initial.update(fn);
  }

  dispose(): void {}

  async reopen(): Promise<ReopenableInstance<StateStoreInstance>> {
    return new MetadataLossFileState(this.path);
  }
}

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

/**
 * Factory for the extra hardening mutants (beyond the canonical one-per-clause
 * set). Memory faults reuse MutantState; the SS-10 metadata-loss fault uses
 * the reopen fixture whose reopen generation corrupts the non-checked
 * metadata while keeping every previously checked field.
 */
export function mutantStateExtraFactory(fault: SSExtraFault): Factory {
  if (fault === "SS-10-metadata-loss") {
    return {
      newStateStore: () => new FileStateLike(stateFilePath("mcp-jack-kit-mutant-ss10m-")),
      newReopenableStateStore: () => {
        const path = stateFilePath("mcp-jack-kit-mutant-ss10m-reopen-");
        return new MutantMetadataReopenFixture(new FileStateLike(path), path);
      },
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

/** Extra test-only NA mutants probing the HARDENED probes (beyond the canonical one-per-clause set).
 * Each comment on the fault behavior below states WHAT THE OLD PROBE MISSED. */
export type NAExtraFault =
  | "NA-3-original-pair-expiry"
  | "NA-5-lost-A"
  | "NA-9-advance-loss"
  | "NA-10-interleaved"
  | "NA-11-same-pair-clock-bypass";

/** The kit clock time the NA-8/NA-9 scenario markers are pinned to (nonce.ts BASE). */
const MARKER_TIME = 1000;

interface PairState {
  admissions: number;
  firstSignature: string | undefined;
  extendedUntil: number | undefined;
  /** NA-11-same-pair-clock-bypass: the injected NOW of the pair's first ACCEPTED admission. */
  firstNow: number | undefined;
  /** NA-3-original-pair-expiry / NA-11-same-pair-clock-bypass: the Timestamp of the pair's first ACCEPTED admission. */
  firstTimestamp: number | undefined;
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
  /** NA-5-lost-A: nonces whose OTHER kid's live entry was lost at a collision. */
  private readonly lostNonces = new Set<string>();
  /** NA-10-interleaved: the earliest first-admitted timestamp (the "first" pair). */
  private firstInterleavedTs: number | undefined;

  constructor(
    private readonly inner: DurableAdmission,
    private readonly fault: NAFault | NAExtraFault,
    private readonly clock: () => number,
    sharedPairs?: Map<string, PairState>,
    sharedNonces?: Map<string, string>,
  ) {
    this.pairs = sharedPairs ?? new Map();
    this.nonces = sharedNonces ?? new Map();
  }

  reserveForVerify(request: DurableAdmissionRequest): DurableAdmissionOutcome {
    const key = `${request.kid}\u0000${request.nonce}`;
    const state = this.pairs.get(key) ??
      { admissions: 0, firstSignature: undefined, extendedUntil: undefined, firstNow: undefined, firstTimestamp: undefined };
    this.pairs.set(key, state);
    state.admissions++;
    const now = this.clock();
    if (this.fault === "NA-10-interleaved" &&
      (this.firstInterleavedTs === undefined || request.timestamp < this.firstInterleavedTs)) {
      this.firstInterleavedTs = request.timestamp;
    }
    if (this.fault === "NA-5-lost-A") {
      // NOT A NEW TS-GAP: the current TS NA-5 probe ALREADY re-checked kid
      // A's replay after kid B's admission (the A-recheck at base+5 existed
      // before this mutant was added), so this targeted loss-of-A fault was
      // already detectable by that probe. This extra mutant pins and
      // RE-TESTS the existing check against a deliberately faulty
      // implementation that models the fault directly; it does NOT close any
      // gap the old TS probe missed (and the old probe never skipped
      // lost-A).
      const seenKid = this.nonces.get(request.nonce);
      if (seenKid !== undefined && seenKid !== request.kid) {
        this.lostNonces.add(request.nonce); // A's live entry is lost when B is admitted
      }
      if (this.lostNonces.has(request.nonce) && state.admissions > 1) {
        return fabricatedAccepted(this.clock); // A's replay answered as fresh
      }
    }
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
    if (
      this.fault === "NA-11-same-pair-clock-bypass" && !outcome.accepted &&
      outcome.httpStatus === 503 && outcome.code === "clock_unsafe" &&
      state.firstNow !== undefined && state.firstTimestamp !== undefined &&
      now < state.firstNow && request.timestamp === state.firstTimestamp
    ) {
      // OLD PROBE MISSED: the old NA-11 durable probe re-presented a
      // DIFFERENT pair with a LOWERED Timestamp ("lowering both fields"),
      // so its request differed in TWO fields from the seeded identity and
      // the durable high-water check fired on an entry it had never
      // admitted — so a defect that bypasses the clock ONLY when the very
      // SAME original pair is re-presented with the Timestamp UNCHANGED and
      // only the injected NOW lowered (answering a fabricated 401 replay
      // instead of the required 503 clock_unsafe) was outside its shape.
      // This fault flips ONLY the durable fail-closed 503 clock_unsafe refusal of the ORIGINAL pair at a now
      // below its first accepted sample with the Timestamp untouched into
      // that fabricated 401 replayed_nonce; on the old different-pair / lowered-Timestamp
      // shape the pair state has no first sample, so it delegates the real
      // 503 faithfully and the old shape passed. The hardened same-pair,
      // Timestamp-kept backward half rejects it (it sees 401 where 503
      // clock_unsafe is required). The check sits on the COMMON refused
      // outcome path (before the replayRefusal branch) because the target
      // probe's fresh same-pair request is refused with 503 clock_unsafe,
      // NOT with 401 replayed_nonce.
      return fabricatedReplayRefusal(); // clock bypass disguised as a replay on the original pair
    }
    if (outcome.accepted) {
      state.firstSignature ??= request.signature;
      state.firstNow ??= now;
      state.firstTimestamp ??= request.timestamp;
      this.nonces.set(request.nonce, request.kid);
      if (
        this.fault === "NA-3-original-pair-expiry" && state.admissions >= 2 &&
        state.firstTimestamp !== undefined && now > state.firstTimestamp + request.window
      ) {
        // OLD PROBE MISSED: the old NA-3 probe already proved the INCLUSIVE
        // boundary (now == retainUntil is still a replay) with the original
        // request, but its after-boundary re-admission used a DIFFERENT
        // (kid, nonce) pair — so a defect where the EXPIRED ORIGINAL entry is
        // not purged/re-reservable (any same-pair re-admission after expiry
        // keeps answering 401 replayed_nonce forever) was outside its shape.
        // This fault preserves the boundary verdict (delegated above) and
        // flips ONLY a re-admission of the ORIGINAL pair strictly after the
        // original entry's retainUntil; on the old probe's DIFFERENT
        // after-window pair (admissions === 1 for that pair) it delegates
        // conformingly, so the old shape still passed. The hardened probe
        // re-presents the ORIGINAL request (only Timestamp shifted) and
        // rejects it with the pinned reason `refused 401 replayed_nonce; want
        // acceptance`.
        outcome.finish(); // release the real lease before the targeted failure
        return fabricatedReplayRefusal(); // expired original entry never became re-reservable
      }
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
      if (
        this.fault === "NA-10-interleaved" && this.firstInterleavedTs !== undefined &&
        request.timestamp > this.firstInterleavedTs && state.admissions >= 2
      ) {
        // OLD PROBE MISSED: the old NA-10 probe admitted and re-checked a
        // SINGLE pair, so loss of a LATER INTERLEAVED reservation was outside
        // its shape entirely. This fault evicts only a later interleaved
        // pair on its recheck; the hardened EVERY-pair recheck rejects it.
        return fabricatedAccepted(this.clock); // later interleaved reservation evicted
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
  fault: NAFault | NAExtraFault,
  clock: () => number,
  pairs?: Map<string, PairState>,
  nonces?: Map<string, string>,
  initBase?: number,
): ReopenableInstance<DurableAdmissionInstance> {
  const sharedPairs = pairs ?? new Map<string, PairState>();
  const sharedNonces = nonces ?? new Map<string, string>();
  const base = initBase ?? clock(); // the ORIGINAL startup sample (NA-9-advance-loss marker)
  const mutant = new MutantAdmission(inner, fault, clock, sharedPairs, sharedNonces);
  return {
    reserveForVerify: (request) => mutant.reserveForVerify(request),
    dispose: (): void => {
      inner.dispose();
    },
    reopen: async () =>
      wrapReopenGeneration(await inner.reopen(), fault, clock, sharedPairs, sharedNonces, base),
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
      : fault === "NA-9-advance-loss" && inner.reopenAt !== undefined
        ? {
            reopenAt: async (startupNow: number) => {
              try {
                return await inner.reopenAt!(startupNow);
              } catch (error) {
                // OLD PROBE MISSED: the old NA-9 path reserved at the base
                // (no advance above the startup sample), reopened ordinarily
                // at the base and only then called reopenAt(base-1), so a
                // defect LOSING the persisted ADVANCE was invisible: the
                // reopened store behaved faithfully (its high-water equaled
                // the startup sample) and the below-base probe still failed
                // closed. Emulate the lost advance: the store would start at
                // ANY sample at/above the ORIGINAL startup base, so exactly
                // such 503 clock_unsafe rejections are swallowed; anything
                // else (samples below the base, other errors) is rethrown.
                // The hardened DIRECT reopenAt(base+5) path (no ordinary
                // reopen, advance to base+10 committed) rejects it.
                const e = error as { httpStatus?: unknown; code?: unknown };
                if (e?.httpStatus === 503 && e?.code === "clock_unsafe" && startupNow >= base) {
                  return fabricatedResetGeneration(clock);
                }
                throw error;
              }
            },
          }
        : (inner.reopenAt !== undefined
          ? { reopenAt: async (startupNow: number) => wrapReopenGeneration(await inner.reopenAt!(startupNow), fault, clock, sharedPairs, sharedNonces, base) }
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
export function mutantDurableFactory(fault: NAFault | NAExtraFault): Factory {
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
  if (fault === "NA-8" || fault === "NA-9" || fault === "NA-9-advance-loss") {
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

// ---------------------------------------------------------------------------
// Test-only self-checks for the OLD probe shapes (used by mutants.test.ts;
// the public runner cannot be re-pointed at a historical shape). Each helper
// replays the old probe's request sequence against the target-only mutant
// and THROWS on any outcome the old shape would not have accepted.
// ---------------------------------------------------------------------------

const oldShapeRequest = (
  seed: number,
  timestamp: number,
  overrides?: Partial<DurableAdmissionRequest>,
): DurableAdmissionRequest => ({
  kid: kitB64(seed, 32),
  nonce: kitB64(seed + 1, 16),
  signature: kitB64(seed + 2, 64),
  signingBytes: `mcp-jack conformance kit signing bytes ${seed}`,
  timestamp,
  window: DURABLE_NONCE_WINDOW,
  caller: undefined,
  ...overrides,
});

/** OLD NA-3 SHAPE self-check for `NA-3-original-pair-expiry`: the old probe's
 * after-boundary re-admission used a DIFFERENT (kid, nonce) pair, so the
 * mutant must (a) preserve the inclusive-boundary verdict, (b) delegate
 * conformingly on the DIFFERENT after-window pair (old shape passed) and
 * (c) flip ONLY the ORIGINAL pair re-presented after expiry. */
export function na3OriginalPairExpiryOldShapeCheck(base: number): void {
  let now = base;
  const admission = mutantDurableFactory("NA-3-original-pair-expiry").newDurableAdmission!(() => now);
  try {
    const original = oldShapeRequest(31000, base);
    let outcome = admission.reserveForVerify(original);
    if (!outcome.accepted) throw new Error(`NA-3 old shape: first admission refused ${outcome.httpStatus} ${outcome.code}`);
    outcome.finish();
    now = base + DURABLE_NONCE_WINDOW; // the inclusive boundary (now == retainUntil)
    outcome = admission.reserveForVerify(original);
    if (outcome.accepted || outcome.httpStatus !== 401 || outcome.code !== "replayed_nonce") {
      throw new Error("NA-3 old shape: boundary verdict changed; the mutant must preserve the now == retainUntil replay refusal");
    }
    outcome.finish();
    now = base + DURABLE_NONCE_WINDOW + 1;
    const otherPair = oldShapeRequest(31010, base + DURABLE_NONCE_WINDOW + 1);
    outcome = admission.reserveForVerify(otherPair);
    if (!outcome.accepted) {
      throw new Error(`NA-3 old shape: DIFFERENT after-window pair refused ${outcome.httpStatus} ${outcome.code}; the mutant must delegate conformingly on the old probe shape`);
    }
    outcome.finish();
    const rePresented = { ...original, timestamp: base + DURABLE_NONCE_WINDOW + 1 };
    outcome = admission.reserveForVerify(rePresented);
    if (outcome.accepted || outcome.httpStatus !== 401 || outcome.code !== "replayed_nonce") {
      throw new Error("NA-3 old shape: ORIGINAL pair after expiry was accepted; the mutant must model the non-cleared retention entry");
    }
    outcome.finish();
  } finally {
    admission.dispose();
  }
}

/** OLD NA-11 SHAPE self-check for `NA-11-same-pair-clock-bypass`: the old
 * durable probe re-presented a DIFFERENT pair with a LOWERED Timestamp, so
 * the mutant must (a) delegate the real 503 clock_unsafe faithfully there
 * (old shape passed) and (b) fabricate the 401 replay ONLY on the SAME
 * original pair with the Timestamp UNCHANGED at a lowered injected now. */
export function na11SamePairClockBypassOldShapeCheck(base: number): void {
  if (base <= 0) throw new Error("NA-11 old shape: base must be positive so a nonnegative lower sample exists");
  let now = base;
  const clock = (): number => now;
  // Deterministic in-memory DurableAdmission model (no real durable store, no
  // close/fencing): highWater starts at `base`; a request whose injected now OR
  // Timestamp falls below the stored high-water gets the structured 503
  // clock_unsafe; otherwise the (kid, nonce) pair's retention is recorded and
  // a re-presentation within the window is a structured 401 replayed_nonce,
  // strictly after it a fresh admission. `finish()` is a no-op — the model
  // holds no real leases.
  const makeAdmission = (): DurableAdmission => {
    // (kid, nonce) -> retainUntil; private per model identity so each fixture
    // admission truly isolates its backing state.
    const retention = new Map<string, number>();
    const model: DurableAdmission = {
      reserveForVerify: (request): DurableAdmissionOutcome => {
        const sample = clock();
        if (sample < base || request.timestamp < base) {
          return {
            accepted: false, httpStatus: 503, code: "clock_unsafe",
            message: "modeled clock_unsafe: sample below the stored high-water",
            nonceRecorded: false, finish: (): void => {},
          };
        }
        const retainUntil = request.timestamp + request.window;
        const key = `${request.kid}\u0000${request.nonce}`;
        const retained = retention.get(key);
        if (retained !== undefined && sample <= retained) return fabricatedReplayRefusal();
        retention.delete(key); // entry expired: the pair becomes re-reservable
        retention.set(key, retainUntil);
        return fabricatedAccepted(clock);
      },
    };
    return new MutantAdmission(model, "NA-11-same-pair-clock-bypass", clock);
  };
  const wrapped = (admission: DurableAdmission): DurableAdmissionInstance => ({
    reserveForVerify: (request) => admission.reserveForVerify(request),
    dispose: (): void => {}, // modeled identities hold no real resources; nothing to close
  });
  // (a) OLD SHAPE on its own model identity: the old probe's different-pair
  // lowered-Timestamp request (Timestamp alone below the high-water) must see
  // the REAL modeled 503 clock_unsafe, faithfully delegated by the mutant.
  const oldShapeAdmission = wrapped(makeAdmission());
  {
    const loweredBoth = oldShapeRequest(32010, base - 1);
    const outcome = oldShapeAdmission.reserveForVerify(loweredBoth);
    if (outcome.accepted || outcome.httpStatus !== 503 || outcome.code !== "clock_unsafe") {
      throw new Error(`NA-11 old shape: different-pair lowered-Timestamp probe got ${outcome.accepted ? "acceptance" : `${outcome.httpStatus} ${outcome.code}`}; the mutant must delegate the real 503 clock_unsafe faithfully on the old shape`);
    }
    outcome.finish();
    oldShapeAdmission.dispose();
  }
  // (b) HARDENED SHAPE on a SEPARATE model identity: seed the pair at
  // (base, base), then re-present the SAME request with the Timestamp
  // UNCHANGED at a lowered injected now — the mutant must remap the modeled
  // 503 clock_unsafe into its fabricated 401 replayed_nonce.
  const admission = wrapped(makeAdmission());
  {
    const first = oldShapeRequest(32000, base);
    let outcome = admission.reserveForVerify(first);
    if (!outcome.accepted) throw new Error(`NA-11 old shape: seeded admission refused ${outcome.httpStatus} ${outcome.code}`);
    outcome.finish();
    now = base - 1;
    outcome = admission.reserveForVerify(first); // same pair, Timestamp UNCHANGED, lowered now
    if (outcome.accepted || outcome.httpStatus !== 401 || outcome.code !== "replayed_nonce") {
      throw new Error("NA-11 old shape: same-pair lowered-now probe was not flipped to the fabricated 401 replay; the modeled clock bypass did not fire");
    }
    outcome.finish();
    admission.dispose();
  }
}
