// Package conformance is the phase-1 black-box conformance kit for
// third-party implementors of the SDK's phase-1 extension slots
// (docs/design/conformance-kit.md). Kit contract version: ContractVersion
// ("1.0"). The kit imports only public packages (jack root, server, rotation,
// client/rotation); it never imports module-internal packages.
//
// # Consumer supply semantics
//
// A consumer implements the small Factory interface (kit.go) and hands it to
// one of the run functions. Factory requires only a state-store constructor
// and an injected clock; every further lane is an OPTIONAL capability
// interface (VolatileNonceCap, DurableNonceCap, StateStoreReopenCap,
// ClientTrustStateCap) that the same Factory value may also implement. A run
// function type-asserts for the capability it needs.
//
//   - RunStateStore: always runs; SS-10 additionally needs StateStoreReopenCap.
//   - RunNonceVolatileReference: needs VolatileNonceCap. Reference-behavior
//     lane only (the Go volatile nonce store is the concrete reference type,
//     NOT a third-party plug-in seam — design gap G-1).
//   - RunNonceDurable: needs DurableNonceCap (the genuine third-party
//     server.DurableNonceStore slot). NA-8/NA-9 additionally need the
//     reopen hook (NewReopenableDurableNonceStore returning non-nil);
//     NA-9's lost-high-water half additionally needs Reopenable.ReopenAt
//     (a startup-sample-controlled reopen); NA-9's no-write half is never
//     executable (no public write-observation seam) and is always skipped.
//   - RunClientTrustState: needs ClientTrustStateCap; CTS-10 additionally
//     needs the reopen hook.
//
// # Skip semantics
//
// Every run function takes onSkip SkipReport. When a clause cannot run, the
// kit calls onSkip(clauseID, reason) once and mirrors it via t.Logf; skips
// are never log-only. Clauses that DO run are reported as passed via t.Log
// and appear in the end-of-run summary line
//
//	kit_contract=1.0 lane=<lane> executed=[...] skipped=[...]
//
// so a conformance claim is derivable from the onSkip callback plus the
// summary line alone. Durable capability absent means EVERY durable-lane ID
// (NA-1..7, NA-10..12 and NA-8/9) is skipped and none is passed; verdicts
// are always lane-scoped.
//
// Partial clauses: a clause with one executed half and one unobservable half
// appears in BOTH lists with the SAME stable clause ID — never a suffixed
// ID; onSkip is called exactly once per skipped ID, and the executed half is
// reported separately as a pass of the same ID. Today: SS-8 (concurrency
// half executed — workers are released through a channel barrier, which
// improves contention but does not mathematically prove scheduling overlap;
// the WithAdmission mutual-exclusion half skipped — it cannot be asserted
// without elapsed time through this interface), NA-9 (the no-write half is
// ALWAYS skipped — the public interface exposes no write-observation seam;
// an observer extension must count ACTUAL backend writes, never successful
// Reserve results — and the lost-high-water half additionally needs
// Reopenable.ReopenAt, skipped when absent because an ordinary same-base
// reopen re-derives the high-water from the startup clock sample),
// CTS-6 (snapshot-mismatch half executed; guard-unavailable/unsafe halves
// skipped — no guard-clock injection seam), CTS-7 (equal-high-water
// no-revision half executed: with the Factory.Now() sample unchanged,
// CheckSnapshotClock must return the pre-call guard tuple exactly — no
// high-water advance, no revision bump, no unsafe latch — and leave the
// snapshot and stored guard untouched; the lower/out-of-range sample and
// Unsafe-latch halves skipped — no guard-clock injection seam), CTS-2
// (next-revision, desired-clock-equality, and fenced-desired precondition
// halves executed; expected.Revision==MaxOrdinal, fenced-expected, and
// stored-guard equality/unsafe halves skipped — building those fixtures
// trips ValidateTrustSnapshot bytes/compatibility checks first; the
// TrustClockCompatible half is also skipped because it is NOT isolable — a
// below-guard supplied clock fails the stored-guard-equality precondition
// identically and both refusals are the same rotation_state_changed),
// CTS-10 (committed
// reopen-persistence and continued-CAS halves executed; uncertain-write
// recovery half skipped — no public fault-injection seam). The skip reason
// states precisely which half was skipped.
//
// # Durable runner profile
//
// The durable nonce runner's configured profile is normative: the request
// window DurableNonceWindow (30) and the deployment identity
// DurableNonceDeploymentID ("conformance-kit") bind Reserve fixtures and
// receipt intents (server.NonceIntentID). Callers configure their backend
// with the SAME profile: an implementation whose deployment identity is
// hard-coded to a different value cannot satisfy this runner without
// configuring its backend profile accordingly.
//
// # Factory cleanup duties
//
// The kit registers cleanup via t.Cleanup for every value it can close:
// StateStoreCloser.Close, DurableNonceStoreCloser.Close, and the
// Reopenable[T].Close(handle) callbacks (including the ClientTrustState
// reopen hook). ClientTrustState itself has NO Close method and the kit
// receives only the interface, so a ClientTrustStateCap.NewClientTrustState
// factory implementation MUST register its own cleanup with the testing.TB
// passed in. VolatileNonceRef implementations should likewise dispose via
// t.Cleanup in the factory; the kit closes only what it is handed a Close
// callback for.
//
// # Injected-clock contract
//
// The kit derives every lane time from Factory.Now(); there are no
// wall-clock waits and no sleeps. Consumers must wire their implementations
// so every injected clock path derives from Factory.Now():
//
//   - A durable nonce factory whose store samples its own out-of-band clock
//     (the SDK reference durable.Store samples its configured Options.Now,
//     NOT the request's Now callback) must wrap it in DurableClockSync
//     (kit.go), which copies the request's caller-supplied Now into the
//     backend clock before each Reserve. A store that already decides purely
//     from the request's Now needs no adapter. The kit never claims the SDK
//     durable Store reads request.Now directly.
//   - A ClientTrustState factory must derive its guard clock exclusively
//     from Factory.Now(), and the store must sit at the TrustProfile
//     baseline (NewTrustProfile) with Clock{Revision: 1, HighWater: the
//     Factory.Now() sample the kit takes at run start}.
//
// # Clauses not black-box observable through the present public interface
//
// The kit omits their assertions and reports them skipped with a stable
// reason:
//
//   - NA-12 (unknown outcome distinguishable from definite refusal): the
//     public server.DurableNonceStore interface exposes only Reserve and
//     Fence. No public seam induces an UNCERTAIN outcome — an admission
//     that is neither durably committed nor definitely refused — so the
//     documented unknown-outcome error cannot be elicited black-box. Fence
//     makes later Reserves fail with definite refusals; it does not model
//     an uncertain write. Always skipped ("no fault injection seam").
//   - NA-9: a partial clause when the factory supplies the reopen hook.
//     The no-write half is ALWAYS reported skipped: the public
//     server.DurableNonceStore interface exposes no write-observation seam,
//     and counting successful Reserve results is NOT a write observer
//     (refused calls can still perform backend writes). A consumer MAY keep
//     an observer extension, but it must count actual backend writes and
//     the kit never labels a Reserve count one.
//     High-water persistence is black-box observable ONLY through
//     Reopenable.ReopenAt (an explicitly supplied startup-sample reopen):
//     the kit reserves the pair at base on its own store instance, closes,
//     and reopens the SAME backing identity with startup Now = base-1. A
//     conforming store reports its public recovery-required failure on
//     that open (the hook translates the durable.ErrRecoveryRequired-class
//     refusal to 503 clock_unsafe and passes NA-9); a store that opens
//     anyway must answer the backward probe (Timestamp = Now = base-1 on
//     the SAME original pair) with 503 clock_unsafe — a store that lost its
//     high-water answers replay/fresh instead and fails NA-9. Without
//     ReopenAt the half is reported skipped with the stable ID NA-9: an
//     ordinary same-base reopen re-derives the high-water from the startup
//     sample (the reference durable.Store samples Options.Now at open,
//     durable/store.go:188-197) and cannot detect a lost one. That probe
//     may fence/dirty the instance, so it runs last and the run never
//     relies on that instance's close succeeding.
//   - CTS-5 (Snapshot fails closed on corrupt/incompatible stored bytes):
//     corrupt bytes cannot be injected through client rotation's
//     ClientTrustState interface. Always skipped ("no corrupt-state
//     injection seam").
//   - CTS-7 (guard-clock high-water monotonicity / Unsafe latching): the
//     guard clock is internal to the implementation; the interface offers
//     no clock injection. Only the equal-high-water no-revision half is
//     observable and executes (see "Partial clauses"); the lower/out-of-range
//     sample and Unsafe-latch halves are reported skipped with the stable ID
//     CTS-7 ("no guard-clock injection seam").
//   - CTS-8 (dirty/fenced/unknown-owner/closed fail closed; single owner):
//     none of those states can be induced through the interface; a second
//     owner cannot be constructed (the factory supplies the only handle).
//     Always skipped ("no state-corruption/second-owner seam").
//   - CTS-9 (exactly one attempt, no internal retry): attempt counting is
//     not observable black-box. Always skipped ("no attempt-observation
//     seam").
//   - CTS-6 guard halves (rotation_clock_unavailable / rotation_clock_unsafe
//     precedence): guard availability/safety cannot be injected; only the
//     snapshot-mismatch half (rotation_state_changed) is asserted. The
//     guard halves are reported skipped with the stable ID CTS-6.
//   - CTS-7 lower/out-of-range and Unsafe-latch halves: no guard-clock
//     injection seam; reported skipped with the stable ID CTS-7 while the
//     equal-high-water no-revision half executes.
//   - CTS-10 uncertain-write half: uncertain writes cannot be induced
//     black-box; only committed-record/guard persistence across reopen is
//     asserted. The uncertain-write half is reported skipped with the
//     stable ID CTS-10 (one onSkip call next to the pass of the executed
//     reopen-persistence half).
//   - SS-8 WithAdmission mutual-exclusion half: cannot be asserted without
//     elapsed time through the public interface; reported skipped with the
//     stable ID SS-8 while the concurrent-update half executes.
//   - NA-9 no-write half: never executable — no public write-observation
//     seam; always reported skipped with the stable ID NA-9 while the
//     lost-high-water half (ReopenAt-gated) executes.
//
// Phase-2 lanes (SG, RK, AS) are deliberately absent from this package.
package conformance
