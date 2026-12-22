import { randomBytes } from "node:crypto";
import { RotationFileOwner } from "../trust-store/file.js";
import { RotationError, ROTATION_MAX_ORDINAL, ROTATION_MAX_TIMESTAMP } from "../wire/record.js";
import { validateRotationServerPublication, validateRotationServerSnapshot } from "../snapshot/server-state.js";
import type { RotationServerSnapshot } from "../snapshot/server-state.js";
import { anchorServerSnapshot, encodedServer, packServer, serverProfile, unpackServer } from "./store-format.js";
import type { RotationServerStoreOptions } from "./store-format.js";
import { clockBytes, invalidStore, readClock } from "../trust-store/store-format.js";
import type { RotationStoreOptions, StoreBundle } from "../trust-store/store-format.js";
import { rotationTrustClockCompatible } from "../snapshot/trust.js";
import type { RotationClockTuple } from "../snapshot/trust.js";

export type { RotationServerStoreOptions } from "./store-format.js";
/** Public diagnostics of the ring; neither serving permission nor rollback evidence. Signer references are not exposed. */
export interface RotationServerInspection {
  readonly storeId: string;
  readonly ownerGeneration: number;
  readonly window: number;
  readonly highWater: number;
  readonly clockRevision: number;
  readonly unsafe: boolean;
  readonly dirty: boolean;
  readonly fenced: boolean;
  readonly stateRevision: number;
  readonly headOrdinal: number;
  readonly headHash: string;
  readonly retainedKeys: number;
  readonly publicationPresent: boolean;
}

type NormalizedOptions = RotationStoreOptions & { readonly now: () => number };

function normalized(input: RotationServerStoreOptions): { options: NormalizedOptions; anchor: RotationServerSnapshot; profile: string } {
  try {
    const anchor = anchorServerSnapshot(input);
    const now = input.now;
    if (now !== undefined && typeof now !== "function") invalidStore();
    const options = Object.freeze({ binding: anchor.trust.binding, window: anchor.trust.window, checkpoint: anchor.trust.checkpoint,
      now: now ?? (() => Math.floor(Date.now() / 1000)) });
    return { options, anchor, profile: serverProfile(anchor, options) };
  } catch {
    return invalidStore();
  }
}

/**
 * Concrete platform-profiled server ring store: exclusive owner, independent monotone ClockGuard,
 * exact whole-ring CAS of a single fixed-P publication. Sync callbacks/I/O must be bounded and non-reentrant.
 * Does not select signers, authorize responses, or recover dirty/unknown state.
 */
export class RotationServerStore {
  private fenced = false;
  private closing = false;
  private closed = false;
  private busy = false;
  private leases = 0;
  /** Successor activations of the last validated ring; open streams read them before every frame. */
  private cutoffs: ReadonlyMap<string, number> | undefined;

  private constructor(private readonly file: RotationFileOwner, private readonly options: NormalizedOptions,
    private readonly profile: string, private readonly storeId: string, private readonly owner: number) {}

  static initializeUnused(path: string, input: RotationServerStoreOptions): void {
    const { options, anchor, profile } = normalized(input);
    const id = randomBytes(16);
    if (id.every((byte) => byte === 0)) invalidStore();
    const base: StoreBundle = { storeId: id.toString("base64url"), profile, owner: 1, dirty: true, fenced: false,
      clockBytes: clockBytes(anchor.trust.clock), snapshotBytes: encodedServer(anchor, options) };
    const first = packServer(base);
    // Marker/dirty state confirmed before the first clock callback.
    const file = RotationFileOwner.createUnusedOwner(path, first);
    try {
      const now = options.now();
      if (!Number.isSafeInteger(now) || now < 0 || now > ROTATION_MAX_TIMESTAMP) invalidStore();
      const clock = Object.freeze({ ...anchor.trust.clock, highWater: now, revision: 1 });
      const ready = Object.freeze({ ...anchor, trust: Object.freeze({ ...anchor.trust, clock }) });
      file.replace(first, packServer({ ...base, dirty: false, clockBytes: clockBytes(clock), snapshotBytes: encodedServer(ready, options) }));
      file.close();
    } catch {
      file.fence();
      throw new RotationError("rotation_state_unknown");
    }
  }

  /**
   * Offline read under the exclusive owner (Go durable.InspectServer): no clock call and no change of
   * the store. Dirty, fenced and unsafe are reported, not refused.
   */
  static inspect(path: string, input: RotationServerStoreOptions): RotationServerInspection {
    const { options, profile } = normalized(input);
    const file = RotationFileOwner.open(path);
    let report: RotationServerInspection;
    try {
      const { bundle, clock, snapshot } = unpackServer(file.read(), options, profile);
      const trust = snapshot.trust;
      report = Object.freeze({ storeId: bundle.storeId, ownerGeneration: bundle.owner, window: clock.window,
        highWater: clock.highWater, clockRevision: clock.revision, unsafe: clock.unsafe || trust.clock.unsafe,
        dirty: bundle.dirty, fenced: bundle.fenced || trust.fenced, stateRevision: trust.revision,
        headOrdinal: trust.head.ordinal, headHash: trust.head.hash, retainedKeys: trust.keys.length,
        publicationPresent: trust.records.length !== 0 });
    } catch {
      try { file.close(); } catch { /* A left marker stays a startup gate. */ }
      return invalidStore();
    }
    file.close();
    return report;
  }

  /** Does not clear dirty/fenced/unsafe: recovery requires a separate supported evidence contract. */
  static open(path: string, input: RotationServerStoreOptions): RotationServerStore {
    const { options, profile } = normalized(input);
    const file = RotationFileOwner.open(path);
    let mutation = false;
    try {
      const bytes = file.read();
      const state = unpackServer(bytes, options, profile);
      if (state.bundle.dirty || state.bundle.fenced || !rotationTrustClockCompatible(state.snapshot.trust, state.clock) || state.bundle.owner === ROTATION_MAX_ORDINAL) invalidStore();
      const bundle = { ...state.bundle, owner: state.bundle.owner + 1, dirty: true };
      mutation = true;
      file.replace(bytes, packServer(bundle));
      const store = new RotationServerStore(file, options, profile, bundle.storeId, bundle.owner);
      store.advanceAndCheck();
      return store;
    } catch (error) {
      if (mutation) file.fence();
      try { file.close(); } catch { /* Unknown/dirty marker remains a startup gate. */ }
      if (error instanceof RotationError) throw error;
      return invalidStore();
    }
  }

  private begin(code: string): void {
    if (this.closed || this.closing || this.fenced) throw new RotationError(code);
    if (this.busy) {
      this.fence();
      throw new RotationError(code);
    }
    this.busy = true;
  }

  private load(): { bytes: Uint8Array; bundle: StoreBundle; clock: RotationClockTuple; snapshot: RotationServerSnapshot } {
    const bytes = this.file.read();
    const state = unpackServer(bytes, this.options, this.profile);
    if (state.bundle.storeId !== this.storeId || state.bundle.owner !== this.owner || !state.bundle.dirty || state.bundle.fenced) invalidStore();
    return { bytes, ...state };
  }

  private sample(): number {
    try { return this.options.now(); }
    catch { this.fence(); throw new RotationError("rotation_clock_unavailable"); }
  }

  /** Sample for outer checks only, not a durable time authority. */
  rawClock(): number {
    this.begin("rotation_clock_unavailable");
    try {
      const now = this.sample();
      if (this.fenced) throw new RotationError("rotation_clock_unavailable");
      return now;
    } finally { this.busy = false; }
  }

  /** Committed read, not a fresh ClockGuard operation. */
  snapshot(): { readonly snapshot: RotationServerSnapshot; readonly clock: RotationClockTuple } {
    this.begin("rotation_state_unavailable");
    try {
      const state = this.load();
      if (!rotationTrustClockCompatible(state.snapshot.trust, state.clock)) invalidStore();
      this.rememberCutoffs(state.snapshot);
      return Object.freeze({ snapshot: state.snapshot, clock: state.clock });
    } catch {
      this.fence();
      return invalidStore();
    } finally { this.busy = false; }
  }

  private rememberCutoffs(ring: RotationServerSnapshot): void {
    const cutoffs = new Map<string, number>();
    for (const key of ring.trust.keys) if (key.knownCutoff !== null) cutoffs.set(key.kid, key.knownCutoff);
    this.cutoffs = cutoffs;
  }

  /**
   * Successor activation of `kid` without reading the store again. A closing, closed or fenced store throws:
   * no signature may be made with its keys any more.
   */
  knownCutoff(kid: string): number | undefined {
    if (this.closed || this.closing || this.fenced) throw new RotationError("rotation_state_unavailable");
    if (this.cutoffs === undefined) this.snapshot();
    return this.cutoffs?.get(kid);
  }

  /** The only operation that changes authoritative H/revision/unsafe. */
  advanceAndCheck(): RotationClockTuple { return this.advance(); }

  /** Exact ring plus a fresh server ClockGuard. */
  checkSnapshotClock(expected: RotationServerSnapshot): RotationClockTuple {
    const { binding, window, checkpoint } = this.options;
    return this.advance(encodedServer(validateRotationServerSnapshot(expected, binding, window, checkpoint), this.options));
  }

  private advance(expected?: string): RotationClockTuple {
    this.begin("rotation_clock_unavailable");
    try {
      const state = this.load();
      let clock = state.clock;
      if (!clock.unsafe) {
        const now = this.sample();
        if (this.fenced) throw new Error("owner fenced during clock callback");
        const unsafe = !Number.isSafeInteger(now) || now < 0 || now > ROTATION_MAX_TIMESTAMP || now < clock.highWater;
        if (unsafe || now !== clock.highWater) {
          if (clock.revision === ROTATION_MAX_ORDINAL) throw new Error("clock revision exhausted");
          clock = Object.freeze({ ...clock, highWater: unsafe ? clock.highWater : now, revision: clock.revision + 1, unsafe });
          this.file.replace(state.bytes, packServer({ ...state.bundle, clockBytes: clockBytes(clock) }));
        }
      }
      if (this.fenced) throw new Error("owner fenced during clock operation");
      if (clock.unsafe) throw new RotationError("rotation_clock_unsafe");
      if (expected !== undefined && expected !== state.bundle.snapshotBytes) throw new RotationError("rotation_state_changed");
      return clock;
    } catch (error) {
      if (error instanceof RotationError && (error.code === "rotation_clock_unsafe" || error.code === "rotation_state_changed")) throw error;
      this.fence();
      throw new RotationError("rotation_clock_unavailable");
    } finally { this.busy = false; }
  }

  /** Exact ring/current-clock CAS of a single fixed-P publication; logical ClockGuard bytes are unchanged. */
  compareAndSwap(expected: RotationServerSnapshot, desired: RotationServerSnapshot, clock: RotationClockTuple): void {
    const { binding, window, checkpoint } = this.options;
    const previousValue = validateRotationServerSnapshot(expected, binding, window, checkpoint);
    const nextValue = validateRotationServerSnapshot(desired, binding, window, checkpoint);
    let captured: RotationClockTuple;
    try { captured = readClock(clockBytes(clock), this.options); }
    catch { throw new RotationError("rotation_state_changed"); }
    const capturedClock = clockBytes(captured);
    if (clockBytes(nextValue.trust.clock) !== capturedClock) throw new RotationError("rotation_state_changed");
    validateRotationServerPublication(previousValue, nextValue, binding, window, checkpoint);
    const previous = encodedServer(previousValue, this.options);
    const next = encodedServer(nextValue, this.options);
    this.begin("rotation_state_unavailable");
    try {
      const state = this.load();
      if (state.clock.unsafe || state.bundle.snapshotBytes !== previous || state.bundle.clockBytes !== capturedClock) throw new RotationError("rotation_state_changed");
      this.file.replace(state.bytes, packServer({ ...state.bundle, snapshotBytes: next }));
      if (this.fenced) throw new Error("owner fenced after commit");
      this.rememberCutoffs(nextValue);
    } catch (error) {
      if (error instanceof RotationError && error.code === "rotation_state_changed") throw error;
      this.fence();
      throw new RotationError("rotation_state_unknown");
    } finally { this.busy = false; }
  }

  /** Holds the dirty epoch until the response write physically completes; release is idempotent. */
  acquireServingLease(): () => void {
    if (this.closed || this.closing || this.fenced) throw new RotationError("rotation_state_unavailable");
    this.leases++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.leases--;
    };
  }

  fence(): void { this.fenced = true; this.file.fence(); }

  /**
   * New operations and final gates fail immediately. While serving leases exist, close() does not complete
   * or fence: the caller releases the leases and calls close() again.
   */
  close(): void {
    if (this.closed) return;
    if (this.busy || this.fenced) { this.fence(); return invalidStore(); }
    this.closing = true;
    if (this.leases > 0) throw new RotationError("rotation_state_unavailable");
    this.busy = true;
    try {
      const state = this.load();
      if (!rotationTrustClockCompatible(state.snapshot.trust, state.clock)) invalidStore();
      this.file.replace(state.bytes, packServer({ ...state.bundle, dirty: false }));
      this.file.close();
      this.closed = true;
    } catch {
      this.fence();
      invalidStore();
    } finally { this.busy = false; }
  }
}
