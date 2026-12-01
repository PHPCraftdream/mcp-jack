/**
 * Kit self-check fixtures: reference implementations for the conformance
 * runners — `MemoryState`, the file `StateStore` (with a reopen hook), and
 * the SDK `DurableAdmission` adapter over the SDK durable store in a strict
 * private directory (owned 0700 directory under a 0700 parent on Linux).
 * Shared by kit.test.ts (reference runs) and mutants.test.ts (faulty
 * implementations); never part of package exports.
 */
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { STORE_PLATFORM } from "../../../src/internal/platform.js";
import { MemoryState } from "../../../src/server/registry/state.js";
import { openFileState } from "../../../src/server/registry/state-file.js";
import type { FileState } from "../../../src/server/registry/state-file.js";
import type { StateEdit, StateView } from "../../../src/server/registry/state.js";
import { DurableNonceStore } from "../../../src/server/durable/store.js";
import { DurableNonceAdmission } from "../../../src/server/durable/admission.js";
import type { DurableAdmission, DurableAdmissionOutcome, DurableAdmissionRequest }
  from "../../../src/server/durable/admission.js";
import type {
  ConformanceAssert,
  DurableAdmissionInstance,
  Factory,
  ReopenableInstance,
  RunSummary,
  StateStoreInstance,
} from "../../../src/conformance/index.js";
import { DURABLE_NONCE_DEPLOYMENT_ID, DURABLE_NONCE_WINDOW } from "../../../src/conformance/index.js";

const DEPLOYMENT = DURABLE_NONCE_DEPLOYMENT_ID;
const WINDOW = DURABLE_NONCE_WINDOW;

/** Directories created by fixtures; removed in the shared cleanup. */
const tempDirs: string[] = [];

/** Removes every scratch directory created by the fixtures (register with node:test `after`). */
export function cleanupTempDirs(): void {
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // best effort on Windows file-lock timing
    }
  }
}

/**
 * An owned private directory with an owned 0700 PARENT: the mkdtemp root is
 * chmod'ed 0700 on Linux and the store directory inside it is created 0700,
 * matching the durable store's strict private-directory practice.
 */
export function strictDirectory(prefix: string): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  if (STORE_PLATFORM === "linux") chmodSync(root, 0o700);
  const inner = join(root, "private");
  mkdirSync(inner, { mode: 0o700 });
  tempDirs.push(root);
  return inner;
}

/** Runner-agnostic assert adapter over node:assert/strict; `fail` records and throws. */
export function makeHarness(): { assert: ConformanceAssert; failures: string[] } {
  const failures: string[] = [];
  return {
    failures,
    assert: {
      equal: (actual, expected, msg) => assert.equal(actual, expected, msg),
      ok: (value, msg) => assert.ok(value, msg),
      fail: (msg) => {
        failures.push(msg);
        assert.fail(msg);
      },
    },
  };
}

/** MemoryState reference instance; disposal is a no-op. */
class MemoryStateInstance extends MemoryState implements StateStoreInstance {
  dispose(): void {}
}

/** Memory-only factory (no reopen capability). */
export function memoryFactory(): Factory {
  return {
    newStateStore: () => new MemoryStateInstance(),
  };
}

/** The base-factory StateStore constructor shared by durable fixtures (Factory requires it). */
export function newStateStoreMemory(clock: () => number): StateStoreInstance {
  void clock;
  return new MemoryStateInstance();
}

/** File-backed StateStore instance: ONE FileState opened in the constructor serves all methods (strict
 * decode happens only at open, so seed placeholders written via update are never re-validated on reads);
 * reopen opens a NEW FileState on the SAME path. */
class FileStateInstance implements StateStoreInstance {
  private readonly file: FileState;

  constructor(readonly path: string) {
    this.file = openFileState(path);
  }

  view(): StateView {
    return this.file.view();
  }

  lookup(kid: string) {
    return this.file.lookup(kid);
  }

  lookupInvite(inviteId: string) {
    return this.file.lookupInvite(inviteId);
  }

  update(fn: (edit: StateEdit) => void): void {
    this.file.update(fn);
  }

  async reopen(): Promise<ReopenableInstance<StateStoreInstance>> {
    return new FileStateInstance(this.path);
  }

  dispose(): void {}
}

/** File factory WITHOUT a reopen hook (SS-10 opt-out reference). */
export function fileFactory(): Factory {
  return {
    newStateStore: () => new FileStateInstance(join(strictDirectory("mcp-jack-kit-state-"), "state.json")),
  };
}

/** File factory WITH the reopen hook (SS-10 reference; reopen onto the same backing file). */
export function fileReopenFactory(): Factory {
  return {
    newStateStore: () => new FileStateInstance(join(strictDirectory("mcp-jack-kit-state-"), "state.json")),
    newReopenableStateStore: () =>
      new FileStateInstance(join(strictDirectory("mcp-jack-kit-state-reopen-"), "state.json")),
  };
}

/** Durable admission over the SDK durable store; every instance gets its own strict directory.
 * Initial creation is SPLIT from reopen (DurableNonceStore.initializeUnused is an exclusive-create
 * initialization for a provably unused deployment, store.ts:232-255, and would fail on an already
 * initialized path): */

/** One-time exclusive initialization of a fresh deployment; only for a path never initialized before. */
export function initializeDurable(path: string, clock: () => number): void {
  DurableNonceStore.initializeUnused(path, { deploymentId: DEPLOYMENT, window: WINDOW, now: clock });
}

/** Opens an EXISTING initialized store (store.ts:264-300); never initializes. */
export function openDurable(path: string, clock: () => number): DurableNonceStore {
  return DurableNonceStore.open(path, { deploymentId: DEPLOYMENT, window: WINDOW, now: clock });
}

/** Initializes once, then opens a fresh store at a new strict-directory path. */
export function createDurable(path: string, clock: () => number): DurableNonceStore {
  initializeDurable(path, clock);
  return openDurable(path, clock);
}

/** Durable factory WITHOUT a reopen hook (NA-8/9 opt-out reference). */
export function durableFactory(): Factory {
  return {
    newStateStore: newStateStoreMemory,
    newDurableAdmission: (clock): DurableAdmissionInstance => {
      const store = createDurable(join(strictDirectory("mcp-jack-kit-durable-"), "nonce-store"), clock);
      const admission = new DurableNonceAdmission({ store, now: clock });
      return Object.assign(admission, {
        dispose: (): void => {
          store.close();
        },
      });
    },
  };
}

/** Durable reopen fixture: dispose/reopen the SAME backing store file; writeCount via the store's write counter. */
class DurableReopenFixture implements ReopenableInstance<DurableAdmissionInstance> {
  private store: DurableNonceStore;
  private admission: DurableAdmission;

  constructor(private readonly path: string, private readonly clock: () => number) {
    this.store = createDurable(path, clock);
    this.admission = new DurableNonceAdmission({ store: this.store, now: clock });
  }

  reserveForVerify(request: DurableAdmissionRequest): DurableAdmissionOutcome {
    return this.admission.reserveForVerify(request);
  }

  writeCount(): number {
    return this.store.diskWrites;
  }

  dispose(): void {
    this.store.close();
  }

  async reopen(): Promise<this> {
    // The runner already awaited dispose() before calling reopen; reopen must
    // NOT close its prior handle itself. It opens the EXISTING store on the
    // SAME path with the SAME clock — initializeUnused must never run again
    // (exclusive create would refuse the initialized path).
    this.store = openDurable(this.path, this.clock);
    this.admission = new DurableNonceAdmission({ store: this.store, now: this.clock });
    return this;
  }

  async reopenAt(startupNow: number): Promise<this> {
    // NA-9 startup-sample capability: reopen the SAME identity with the
    // supplied startup sample as the reopened store's clock (open() samples
    // it in startupClock). A sample below the persisted high-water throws
    // 503 clock_unsafe and leaves no live handle — propagated to the runner.
    const startupClock = (): number => startupNow;
    this.store = DurableNonceStore.open(this.path, { deploymentId: DEPLOYMENT, window: WINDOW, now: startupClock });
    this.admission = new DurableNonceAdmission({ store: this.store, now: startupClock });
    return this;
  }
}

/** Durable factory WITH the reopen hook and the write observer (full durable reference). */
export function durableReopenFactory(): Factory {
  return {
    newStateStore: newStateStoreMemory,
    newDurableAdmission: durableFactory().newDurableAdmission!,
    newReopenableDurableAdmission: (clock) =>
      new DurableReopenFixture(join(strictDirectory("mcp-jack-kit-durable-reopen-"), "nonce-store"), clock),
  };
}

/** Captures a kit run: the first thrown failure, every onSkip verdict, and every fail-callback diagnostic. */
/** Captures a kit run: thrown failure, fail-callback diagnostics, onSkip verdicts and the returned RunSummary. */
export async function captureKitRun(
  run: (onSkip: (clauseID: string, reason: string) => void, assert: ConformanceAssert) => Promise<RunSummary>,
): Promise<{
  failure: string | undefined;
  skips: Map<string, string>;
  failMessages: string[];
  summary: RunSummary | undefined;
}> {
  const skips = new Map<string, string>();
  const harness = makeHarness();
  let failure: string | undefined;
  let summary: RunSummary | undefined;
  try {
    summary = await run((clauseID, reason) => {
      skips.set(clauseID, reason);
    }, harness.assert);
  } catch (error) {
    failure = (error as Error).message;
  }
  return { failure, skips, failMessages: harness.failures, summary };
}
