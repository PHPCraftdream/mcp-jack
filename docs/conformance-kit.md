# Conformance kit user guide

The public conformance kit is a black-box test kit for **third-party implementors of the SDK's extension slots** (state stores, nonce admission). You hand the kit factories for your own implementations, run its lane functions in your test suite, and the kit reports pass/skip/fail per stable clause ID. Design source: [docs/design/conformance-kit.md](design/conformance-kit.md) (section 1 inventories the slots; section 11 lists open points).

Kit contract version: **1.0** (Go `conformance.ContractVersion` = `"1.0"`, `conformance/kit.go`; Rust `conformance::KIT_CONTRACT_VERSION`, `rust/src/conformance/mod.rs:36`; TypeScript `kitContractVersion` / `KIT_CONTRACT_VERSION`, `ts/src/conformance/index.ts` and `ts/src/conformance/clauses.ts`).

## Slots and coverage

| Slot (pluggable seam) | Go | Rust | TypeScript |
|---|---|---|---|
| `StateStore` (SS clauses) | `RunStateStore` — SS-1..10,12 (SS-10 needs the reopen capability; SS-11 retired). For the **durable nonce** server profile the store must additionally implement `server.AdmissionStateStore` (`WithAdmission`) for coordinated state — the verifier refuses durable wiring without it (`server/internal/verify/verify.go:202-205`, alias `server/verify.go:81`). Note: `RunStateStore` exercises concurrent `Update` (SS-8) but **not** the `WithAdmission` mutual-exclusion half, which is reported skipped under SS-8 (`conformance/state.go:235-274`) | `run_state_store` — SS-1, SS-2, SS-4, SS-5, SS-6, SS-8, SS-9, SS-12 + optional SS-10 (SS-3/SS-7 not checkable through the trait; SS-11 retired) | `runStateStore` — SS-1..7, SS-9, SS-10 (optional), SS-12 (SS-8 not applicable in TS, skipped under its ID) |
| Volatile nonce store (NA clauses) | **not a pluggable slot** — `Config.Nonces` takes the concrete `*server.NonceStore` (design gap G-1); the kit's `RunNonceVolatileReference` checks the reference behavior only and is explicitly not third-party plugin conformance | `run_nonce_admission` over the public `NonceAdmission` trait — NA-1..7, NA-10 (trait half: no live entry evicted; the trait has no purge), NA-11 | **not a pluggable slot** — `VerifierConfig.nonces` is the concrete `NonceStore` class (G-1); the TS kit has no volatile lane |
| Durable nonce admission (NA clauses) | `RunNonceDurable` over the public `server.DurableNonceStore` interface (`Reserve`/`Fence`) — a genuine third-party slot | **not a pluggable slot** — wiring takes the concrete `SharedDurableNonceStore` (gap G-2); no durable lane | `runNonceDurable` over the public `DurableAdmission` interface — a genuine third-party slot |
| Client trust state (CTS clauses) | `RunClientTrustState` over `rotationclient.ClientTrustState` (No counterpart slot found in the surveyed client/rotation modules; absence elsewhere UNVERIFIED — design §2.3, gap G-5) | **not a pluggable slot** — the rotation client takes the concrete `RotationTrustStore` (`rust/src/rotation/trust_client/controller.rs:115-125`); absence of any trust storage elsewhere UNVERIFIED (design §2.3/G-5) | **not a pluggable slot** — the rotation controller takes the concrete `RotationTrustStore` class (`ts/src/rotation/trust-store/controller.ts:71-80`); absence elsewhere UNVERIFIED (design §2.3/G-5) |
| Signer, response keys, audit sink | not covered | not covered | not covered |

Where the table says "not a pluggable slot", the SDK uses concrete types at that wiring point, so there is no third-party seam to conform to — the kit either tests only the SDK's own reference behavior (Go volatile lane) or ships no lane at all. These wiring points stay concrete in 0.1.0 by decision (design section 10).

## Minimal usage

### Go

```go
package mystore_test

import (
    "testing"

    "github.com/PHPCraftdream/mcp-jack/conformance"
    "github.com/PHPCraftdream/mcp-jack/server"
)

type myFactory struct{ now func() int64 }

func (f *myFactory) NewStateStore(t testing.TB) conformance.StateStoreCloser {
    // Reference adapter for a runnable sample only: substitute your own
    // server.StateStore implementation here.
    var store server.StateStore = server.NewMemoryState()
    return conformance.StateStoreCloser{Store: store, Close: nil} // Close may be nil
}
func (f *myFactory) Now() func() int64 { return f.now }

func TestConformance(t *testing.T) {
    var skips []string
    conformance.RunStateStore(t, &myFactory{now: func() int64 { return 1000 }},
        func(clauseID, reason string) { skips = append(skips, clauseID+": "+reason) })
}
```

Run-function signatures (source: `conformance/state.go:19`, `conformance/nonce.go:21`, `conformance/nonce.go:381`, `conformance/truststate.go:109`); `server.NewMemoryState()` is `server/stores_native.go:112-114`:

(No language example in this guide — Go, Rust or TypeScript — was compiled or run; API names and signatures were checked against the cited sources only. UNVERIFIED as compiled code.)

```go
func RunStateStore(t testing.TB, f Factory, onSkip SkipReport)
func RunNonceVolatileReference(t testing.TB, f Factory, onSkip SkipReport)
func RunNonceDurable(t testing.TB, f Factory, onSkip SkipReport)
func RunClientTrustState(t testing.TB, f Factory, onSkip SkipReport)
```

`Factory` requires only `NewStateStore(t testing.TB) StateStoreCloser` and `Now() func() int64`; `VolatileNonceCap`, `DurableNonceCap`, `StateStoreReopenCap` and `ClientTrustStateCap` are optional capability interfaces the same factory value may implement. For the durable lane, configure your backend with the normative runner profile `DurableNonceWindow = 30` and `DurableNonceDeploymentID = "conformance-kit"` (exported by `conformance/nonce.go:256-259`), and supply a **positive** `Factory.Now()` sample (≥ 1): the NA-9 and NA-11 backward-sample probes need it (with a base sample below 1, NA-9 skips while NA-8 (given an ordinary reopen hook) and NA-11 fail — `conformance/nonce.go:574-584,612-624,723-735`). The example's `1000` works. If your durable store samples its own out-of-band clock (as the SDK reference `durable.Store` does), wrap it in `conformance.DurableClockSync{Store: store, SetClock: setClock}`, which copies each request's caller-supplied `Now` into the backend clock before each `Reserve`; a store that already decides purely from the request's `Now` needs no adapter.

### Rust

Enable the opt-in Cargo feature `conformance` (no new dependencies), then:

```rust
use std::sync::Arc;

use mcp_jack::conformance::{self, CheckOutcome, CheckResult};
use mcp_jack::server::state::{MemoryState, StateStore};

#[test]
fn conformance_state_store() {
    // Reference adapter for a runnable sample only: the factory must yield a
    // fresh instance of YOUR OWN StateStore implementation, one per clause.
    let mut factory = || Arc::new(MemoryState::new()) as Arc<dyn StateStore>;
    let mut clock = || 1000i64; // state lane is clock-free; clock stays for cross-lane parity
    let mut skipped: Vec<(&'static str, String)> = Vec::new();
    let summary = conformance::run_state_store(
        &mut clock,        // injected clock: &mut dyn FnMut() -> i64
        &mut factory,      // fresh store per clause: &mut dyn FnMut() -> Arc<dyn StateStore>
        None,              // no reopen hook: SS-10 is reported skipped, never passed
        &mut |result: CheckResult| match result.outcome {
            CheckOutcome::Failed => panic!("{}", result.detail), // detail starts with the clause ID
            CheckOutcome::Skipped => skipped.push((result.clause_id, result.detail.clone())),
            CheckOutcome::Passed => {}
        },
    );
    assert_eq!(summary.kit_contract, conformance::KIT_CONTRACT_VERSION); // "1.0"
    assert!(skipped.iter().any(|(id, _reason)| *id == "SS-10"));
}
```

(`MemoryState::new()` is the kit-adjacent reference store from `rust/src/server/registry/state.rs:252-262`, re-exported at `mcp_jack::server::state`; substitute your own `StateStore` implementation in `factory`. Closure-to-`&mut dyn FnMut` coercions and the `SS-10` skip expectation follow the source (`rust/src/conformance/mod.rs:107-112`), but the sample has not been compiled — UNVERIFIED as compiled code.)

Signatures (source: `rust/src/conformance/mod.rs:107` and `:165`):

```rust
pub fn run_state_store(
    now: &mut dyn FnMut() -> i64,
    factory: &mut dyn FnMut() -> std::sync::Arc<dyn StateStore>,
    reopen: Option<&mut dyn FnMut() -> Option<Box<dyn ReopenableStateStore>>>,
    report: &mut dyn FnMut(CheckResult),
) -> RunSummary

pub fn run_nonce_admission(
    now: &mut dyn FnMut() -> i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
    report: &mut dyn FnMut(CheckResult),
) -> RunSummary
```

Each clause gets a fresh instance from `factory`; the required `report` callback receives one `CheckResult` per clause (`Passed`, `Failed` or `Skipped`, with the clause ID and detail); the returned `RunSummary` carries `kit_contract`, `lane`, `executed` and `skipped` IDs — a failed clause ID is excluded from `executed`, and skip IDs appear in `skipped` with their reasons (`rust/src/conformance/mod.rs:249-267,309-347`). The run loop continues past a failed clause and the summary is still returned, unless your own `report` callback panics (it is never inside the kit's panic containment). Passing `Some(reopen)` enables SS-10; `None` reports SS-10 skipped. The Rust volatile lane has no optional capabilities, so it never skips.

### TypeScript

```ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { MemoryState } from "mcp-jack"; // MemoryState is re-exported at the package root (ts/src/index.ts:22)
import {
  type ConformanceAssert,
  type StateStoreInstance,
  kitContractVersion,
  runStateStore,
} from "mcp-jack/conformance";

// Reference adapter for a runnable sample only: MemoryState already satisfies
// the public StateStore interface; the subclass adds only the dispose() that
// StateStoreInstance requires. Substitute your OWN StateStore implementation
// (plus dispose) in the factory.
class ReferenceStateStore extends MemoryState {
  dispose(): void {}
}

const factory = {
  newStateStore(clock: () => number): StateStoreInstance {
    return new ReferenceStateStore(); // fresh instance per clause
  },
};

const t: ConformanceAssert = {
  equal: (actual, expected, msg) => assert.equal(actual, expected, msg),
  ok: (value, msg) => assert.ok(value, msg),
  fail: (msg) => assert.fail(msg), // fail MUST throw
};

const skips: string[] = [];

test("conformance state store", async () => {
  const summary = await runStateStore(
    factory, // newStateStore is the only required factory method
    t,
    { onSkip: (clauseID, reason) => skips.push(`${clauseID}: ${reason}`) },
  );
  t.equal(summary.kitContract, kitContractVersion); // "1.0"
});
```

(`MemoryState` is the reference store at `ts/src/server/registry/state.ts:279`, re-exported at the package root via `ts/src/index.ts:22`; `Factory.newStateStore(clock: () => number): StateStoreInstance` is `ts/src/conformance/index.ts:74`, where `StateStoreInstance = StateStore & { dispose(): void | Promise<void> }` (`ts/src/conformance/index.ts:24`). Substitute the reference adapter with your own `StateStore` implementation. The sample has not been type-checked or run — UNVERIFIED as compiled code.)

Signatures (source: `ts/src/conformance/state.ts:70`, `ts/src/conformance/nonce.ts:165`):

```ts
export async function runStateStore(f: Factory, t: ConformanceAssert, opts: RunOptions = {}): Promise<RunSummary>
export async function runNonceDurable(f: Factory, t: ConformanceAssert, opts: RunOptions = {}): Promise<RunSummary>
```

The kit imports no test runner: you supply a three-method `ConformanceAssert` adapter (`equal`, `ok`, `fail` — `fail` must throw) and the public skip channel `opts.onSkip`, which you MUST pass for conformance claims (`ts/src/conformance/clauses.ts:41-55,109-119`). `newStateStore` is the only required factory method; `newReopenableStateStore`, `newDurableAdmission` and `newReopenableDurableAdmission` are optional capability declarations. The runner profile constants `DURABLE_NONCE_WINDOW` and `DURABLE_NONCE_DEPLOYMENT_ID` are exported from `mcp-jack/conformance` (`ts/src/conformance/index.ts`). `opts.only` filters clause IDs: IDs excluded by `only` are neither executed, skipped nor listed in any summary (`clauses.ts:44-48,109-119`). On the **first failed clause the run rejects with a `KitFailure`** whose message starts with the clause ID — there is no `RunSummary` and `onSummary` is not called (`ts/src/conformance/state.ts:62-70`, `clauses.ts:49-55,147-181`); only a completed run resolves with a summary (`ts/test/conformance/kit/mutants.test.ts:51-75`).

## Reading a report

- **Invite records.** A `StateStore` must keep every member of an invite record, `used_by` and `used_at` included: a store that loses them turns a used invite into an open one. SS-9 (and SS-7, SS-10 where they run) check it.
- **Pass** means the kit's probes found no contract violation — it does not prove conformance. Known oracle-strength gaps (defective implementations the current probes would still accept) are listed in the design document, section 11.4; see [docs/design/conformance-kit.md, section 11.4](design/conformance-kit.md#114-known-oracle-gaps-of-the-go-kit-v10-found-by-the-final-review-not-yet-closed).
- **Failures** always name their stable clause ID: Go via `t.Errorf("SS-6: ...")`, Rust as the `CheckResult::detail` prefix and a `Failed` outcome (e.g. `"SS-6: ..."`), TypeScript as a thrown `KitFailure` whose message starts with the clause ID after being reported through your assert callback.
- **Failure control flow differs by language.** Go records `t.Errorf` per clause and keeps executing the remaining checks, then logs a lane summary in a defer (`conformance/kit.go:184-205`, `conformance/state.go:19-23`). Rust keeps running later clauses and still returns the `RunSummary`; only a panic in your own `report` callback aborts. TypeScript stops at the first failure and rejects with `KitFailure` — no summary is produced.
- **A skip never counts as a pass.** Go: pass a non-nil `onSkip SkipReport` for any conformance claim; with nil, skips are only written to the test log (`conformance/kit.go:17-22,176-182`). Rust: the required `report` callback receives a `Skipped` `CheckResult` per skip and the returned `RunSummary` lists them. TypeScript: every skip goes through `opts.onSkip`, and a successful run's `RunSummary` (also given to `opts.onSummary` when set) lists them. A partial clause (one half executed, one unobservable, e.g. NA-9) appears in **both** lists under the same ID.
- **Contract version and lane scope**: every completed run reports `kit_contract=1.0` with its lane and the executed/skipped ID lists, but the delivery differs: Go has no `RunSummary` return type — a completed run logs `kit_contract=1.0 lane=<lane> executed=[...] skipped=[...]` via `t.Logf` (`conformance/kit.go:201-205`); Rust returns it as a `RunSummary` (`rust/src/conformance/mod.rs:138-143`); successful TypeScript runs resolve (and call `onSummary`) with a `RunSummary` carrying `kitContract`, `tier`, `executed` and `skipped`. Verdicts are always lane-scoped.
- **Optional capabilities are pure coverage additions**: the reopen hooks add SS-10 (state store), NA-8/NA-9 (durable nonce) and CTS-10 (client trust state). A missing optional capability is reported as a **skip of that clause ID — never a pass**. NA-9 specifically: Go's lost-high-water half requires the `ReopenAt` capability (plain `Reopen` is not sufficient) and its no-write half is always skipped (`conformance/nonce.go:607-629`); TypeScript runs the replay half after an ordinary reopen, with `writeCount` enabling the no-new-write half and `reopenAt` enabling a separate lowered-startup-sample fail-closed half (`ts/src/conformance/nonce.ts:449-495`). Missing support for any half is a skip, never a pass. With the durable capability absent entirely, the durable lane reports every selected durable-lane ID (NA-1..7, NA-10, NA-11, NA-12 and NA-8/9; in TypeScript only those chosen by `only`) as skipped and none as passed. Go skips NA-12 (no public fault-injection seam) and NA-9's no-write half whenever those IDs are selected; TS likewise skips SS-8, NA-6 and NA-12 when selected — a TS `only` list can exclude them from both lists (see the `only` rule above).

## Platform notes

- **File-profile platforms.** On Linux the durable stores use the strict private-file profile. File-backed **test fixtures** using that profile — the kit's own CI self-checks and your durable-lane runs against file stores — need a store directory **owned by the test user with mode 0700** (the Go SDK enforces the exact mode only on the immediate store directory; for higher ancestors it checks owner, write permission and the sticky bit — `durable/internal/ownedfile/private_linux.go:20-40`). The kit's fixture creates it with mode 0700 under a 0700 temporary parent, which satisfies those checks (`conformance/internal/mutants/mutants_test.go:966-977`). This is a requirement of file-backed stores under the strict Linux profile, **not** of durable implementations in general (e.g. a Postgres-backed store has no file mode to enforce). On Windows and the portable profile (macOS and every other platform) the SDK does not check who can read the store directory — the operator protects it.
- **Injected clock.** The kit injects a clock into the lanes that need one, by an SDK-specific mechanism: Go's `Factory` exposes it as `Now() func() int64`, while the TS runners take no clock argument — the TS factory receives a `clock` in `newStateStore(clock: () => number)` (`ts/src/conformance/index.ts:74`) and the state lane's runner drives clauses through the kit's internal `stateClock`; the Rust `run_state_store` takes a `now` closure for cross-lane parity but the SS clauses themselves are clock-free (it is unused: `rust/src/conformance/mod.rs:107-115`). The kit makes no wall-clock reads and no timer sleeps (the Go SS-8 scenario synchronizes concurrent updates). Nonce-lane scenario times are offsets from the supplied base sample (the Go volatile reference scenarios NA-3 and NA-4 use fixed times), so your nonce implementation must derive every time from that same source; the state lane's clauses are clock-free. For Go durable stores that sample their own configured clock instead of the request's, use the `conformance.DurableClockSync` adapter described above; a Go `ClientTrustState` factory must likewise derive its guard clock exclusively from `Factory.Now()`, with the store at the `NewTrustProfile` baseline using `Clock{Revision: 1, HighWater: the Factory.Now() sample at run start}` (`conformance/doc.go:110-113`); TS durable fixtures additionally release reservations (`finish()`) before disposal so a compliant backend can close.

## The SDK's own use of the kit

The SDK's CI runs the same kit against its reference implementations (Go memory, file and durable stores plus the trust store; Rust memory and file state and the volatile nonce lane; TS memory and file state and the durable lane) to prove the kit is satisfiable, per design section 6. Test-only mutants — deliberately faulty implementations kept out of every shipped public API — are detected by their targeted checkable clauses (design sections 11.1-11.3): in TypeScript each mutant run isolates its clause with `only: [clauseID]` (`ts/test/conformance/kit/mutants.test.ts:51-96`), rather than claiming every mutant fails exactly one clause under a full run.
