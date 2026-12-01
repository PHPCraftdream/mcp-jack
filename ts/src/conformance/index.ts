/**
 * Public TypeScript conformance kit (`mcp-jack/conformance`), phase 1:
 * the `StateStore` slot (SS clauses) and the durable nonce admission slot
 * `DurableAdmission` (durable NA clauses). Runner-agnostic: no test runner
 * is imported; consumers pass a tiny {@link ConformanceAssert} adapter and
 * the public skip channel `RunOptions.onSkip`. All verdicts are lane-scoped;
 * every skipped clause ID is reported through `onSkip` with a reason, never
 * passed silently. Phase 2 lanes (signer, response keys, audit sink) and the
 * volatile nonce reference lane are intentionally absent (the volatile
 * `NonceStore` is a concrete reference class, not a plug-in slot; design
 * section 11.3).
 */
import type { StateStore, DurableAdmission } from "../index.js";
import { KIT_CONTRACT_VERSION } from "./clauses.js";

export { runStateStore } from "./state.js";
export {
  runNonceDurable,
  DURABLE_NONCE_WINDOW,
  DURABLE_NONCE_DEPLOYMENT_ID,
} from "./nonce.js";
export { KIT_CONTRACT_VERSION } from "./clauses.js";

/** The kit clause contract version every run reports (design section 7). */
export const kitContractVersion = KIT_CONTRACT_VERSION;

/** Public kit-facing instance shape of a StateStore slot: the documented public instance plus explicit cleanup. */
export type StateStoreInstance = StateStore & { dispose(): void | Promise<void> };

/**
 * The durable nonce-lane slot instance: the public `DurableAdmission`
 * interface (`VerifierConfig.durable`, third-party implementable) plus
 * explicit `dispose()` cleanup. Kit clause bodies release every reservation
 * (`finish()`) before disposal, so a compliant backend must be able to close.
 */
export type DurableAdmissionInstance = DurableAdmission & {
  dispose(): void | Promise<void>;
};

/**
 * Restart hook for one slot. Lifecycle (single dispose): the kit calls
 * `dispose()` on the current instance FIRST, then `reopen()` — which must
 * not dispose anything itself and returns the instance onto the SAME
 * backing identity for a confirmed pre-close commit; the kit adopts the
 * returned instance and final cleanup disposes the LAST returned instance.
 * On rejection the current instance is already disposed and the clause
 * fails. Volatile implementations must not supply a reopen hook; the
 * factory method is both capability declaration and hook.
 */
export type ReopenableInstance<S extends object> = S & {
  reopen(): Promise<ReopenableInstance<S>>;
  /**
   * OPTIONAL NA-9 startup-sample capability: reopen the SAME backing identity
   * using `startupNow` as the reopened store's clock (so the store's startup
   * sample equals `startupNow`). Obligated to reopen with the SAME runner
   * profile and NOT to dispose anything itself. For NA-9 the runner calls it
   * with a startup sample BELOW the persisted high-water and requires
   * fail-closed rejection (503 clock_unsafe); implementations that cannot
   * express it simply omit the method (that NA-9 half is then skipped with a
   * stable reason, never claimed).
   */
  reopenAt?(startupNow: number): Promise<ReopenableInstance<S>>;
  /** Optional write observer (NA-9's no-new-write half); absent ⇒ that clause half is reported skipped, never passed. */
  writeCount?: () => number;
};

/**
 * Kit factory. `newStateStore` is required; the rest are OPTIONAL capability
 * declarations. Absent `newDurableAdmission` ⇒ `runNonceDurable` reports
 * every durable-lane clause ID (NA-1..12) as skipped, never passed; present
 * without `newReopenableDurableAdmission` ⇒ NA-8/9 are skipped (persistence
 * clauses) while NA-1..7, NA-10, NA-11 still execute. Every factory method
 * receives the kit's injected clock; implementations must never read a wall
 * clock.
 */
export interface Factory {
  /**
   * OPTIONAL, source-compatible TEST clock input: the deterministic clock
   * BASE for `runNonceDurable` only (default: the kit's fixed BASE = 1000);
   * `runStateStore` runs on its own zero-state clock and ignores it. Only a
   * documented reference fixture (e.g. a zero-clock durable run) supplies
   * it; it moves the durable lane's base, it never weakens any oracle. Scenario
   * times stay `base + offset`; at base 0 the NA-11 backwards-sample half
   * is half-skipped (no nonnegative lower sample exists).
   */
  initialNow?(): number;
  /** A fresh, empty StateStore instance; called once per clause. */
  newStateStore(clock: () => number): StateStoreInstance;
  /** Reopen hook for the state-store lane; omitting it opts SS-10 out as `skipped (volatile)`. */
  newReopenableStateStore?(clock: () => number): ReopenableInstance<StateStoreInstance>;
  /** The durable nonce admission slot; omitting it declares a volatile-only implementation. The returned implementation MUST be configured with the exported runner profile `DURABLE_NONCE_DEPLOYMENT_ID` and `DURABLE_NONCE_WINDOW` — otherwise its runs are invalid. NA-6 (N/A in TS) and NA-12 (not checkable) are ALWAYS reported skipped when selected, regardless of any other capability. */
  newDurableAdmission?(clock: () => number): DurableAdmissionInstance;
  /** Reopen hook for the durable lane; omitting it opts NA-8/9 out as `skipped (volatile)`. NA-6/NA-12 stay skipped regardless. The hook returns an instance onto the SAME backing identity configured with the SAME runner profile (`DURABLE_NONCE_DEPLOYMENT_ID`, `DURABLE_NONCE_WINDOW`) and MUST NOT dispose anything itself (the kit disposes the current instance first). A MALFORMED fixture (missing `reopen`) is reported as an explicit skip with its own reason, never thrown; the optional `reopenAt`/`writeCount` members enable NA-9's startup-sample and no-new-write halves. */
  newReopenableDurableAdmission?(clock: () => number): ReopenableInstance<DurableAdmissionInstance>;
}

export type {
  ConformanceAssert,
  RunOptions,
  SkipReport,
  RunSummary,
  ClauseVerdict,
} from "./clauses.js";
