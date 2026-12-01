package conformance

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// ContractVersion is the kit contract version reported by every run.
const ContractVersion = "1.0"

// SkipReport is the PUBLIC skip-reporting channel: a run function calls it
// once per skipped clause ID with the reason. Skips are also mirrored via
// t.Logf, but the callback — not the log — is the API contract; conformance
// claims must be derivable from onSkip callbacks alone. May be nil in ad-hoc
// runs, but conformance claims MUST pass a non-nil one.
type SkipReport func(clauseID, reason string)

// Reopenable couples an instance with its restart hook for ONE slot.
// Lifecycle (single close, no double close, no final-handle leak):
//  1. the kit closes the CURRENT Value via Close(Value) (nil = no-op);
//  2. the kit calls Reopen(Value), which receives the JUST-CLOSED handle and
//     returns the NEXT live handle onto the SAME backing identity (same
//     path) for a confirmed pre-close commit; Reopen closes nothing itself;
//  3. the kit adopts the returned handle as the new Value; final cleanup
//     (t.Cleanup) always closes the LAST live Value via Close(lastValue).
//
// Close takes the handle as an argument because a zero-arg closure cannot
// know a Value returned later (and client rotation's ClientTrustState has no
// Close method). On reopen failure the instance is considered closed:
// cleanup still runs, the clause fails. Volatile implementations must NOT
// supply a hook (nil *Reopenable). Kit-owned struct so func-typed-Close
// fixtures and ClientTrustState need no Close() method.
//
// ReopenAt is an OPTIONAL second reopen hook for the NA-9 lost-high-water
// oracle: it reopens the SAME backing identity as Reopen, but with an
// explicitly supplied STARTUP clock sample instead of the instance's own
// clock state. A backend whose open samples a startup clock and fences a
// sample below the persisted high-water (the reference durable.Store does,
// durable/store.go:190-195) must report its public recovery-required failure
// on such an open; a consumer hook translates that known sentinel to
// *jack.Error{HTTPStatus: 503, Code: "clock_unsafe"} and returns unrelated
// errors unchanged. Without ReopenAt, a same-base ordinary reopen re-derives
// its high-water from the startup sample and can silently re-establish a
// lost high-water, so the kit reports NA-9's high-water half skipped. There
// is no write-observation hook: the public interface exposes no write seam
// and the kit never treats a successful-Reserve count as a write observer
// (NA-9's no-write half is always reported skipped).
type Reopenable[T any] struct {
	Value    T
	Close    func(T) error             // closes the handle passed as argument; nil = no-op
	Reopen   func(T) (T, error)        // receives the just-closed handle; returns the NEXT handle; closes nothing
	ReopenAt func(T, int64) (T, error) // reopen with an explicit startup clock sample; nil = NA-9 high-water half skipped
}

// StateStoreCloser couples a store instance with optional explicit cleanup;
// the kit registers it via t.Cleanup. Close may be nil (= no-op).
type StateStoreCloser struct {
	Store server.StateStore // server.StateStore public alias
	Close func() error      // nil = no-op
}

// DurableNonceStoreCloser couples a durable nonce store with optional
// explicit cleanup (nil Close = no-op). Store is the public durable slot: a
// third party MAY implement server.DurableNonceStore (Reserve/Fence) and
// hand it here. The durable runner's configured profile is NORMATIVE: the
// request window DurableNonceWindow and the deployment identity
// DurableNonceDeploymentID bind Reserve fixtures and receipt intents. A
// caller-configured backend must agree with this profile — an implementation
// with a different hard-coded deployment identity cannot satisfy this runner
// without configuring its backend profile accordingly.
type DurableNonceStoreCloser struct {
	Store server.DurableNonceStore // server.DurableNonceStore public alias
	Close func() error             // nil = no-op
}

// VolatileNonceRef is the kit's runner input for the volatile REFERENCE lane.
// The nonce is a Go string, exactly matching the reference store's
// CheckAndRecord(kid, nonce string, now, retainUntil int64) bool — never a
// byte slice. NOT a plug-in slot and NOT a public SDK interface: a factory
// wraps the concrete *server.NonceStore reference store, and a consumer's
// test suite may supply a function-based adapter of this shape if useful.
// Third-party volatile implementations are explicitly not conformance
// targets in Go (design gap G-1 — server Config.Nonces takes the concrete
// type).
type VolatileNonceRef interface {
	CheckAndRecord(kid string, nonce string, now, retainUntil int64) (replay bool, err error)
	Purge(now int64) (deleted int, err error)
}

// Factory is the REQUIRED base: only the state-store constructor and the
// clock. A factory embedding only this interface is a valid volatile-only
// kit target. Now() supplies the kit's injected clock sample source; every
// factory method (fresh instances AND reopen hooks) runs with this clock,
// and the kit drives all times explicitly.
type Factory interface {
	NewStateStore(t testing.TB) StateStoreCloser
	Now() func() int64
}

// VolatileNonceCap supplies the volatile REFERENCE lane (G-1, reference
// behavior only — not third-party plug-in conformance).
type VolatileNonceCap interface {
	NewVolatileNonceReference(t testing.TB) VolatileNonceRef // wraps *server.NonceStore reference
}

// DurableNonceCap supplies the durable nonce slot: a factory constructor
// over the PUBLIC server.DurableNonceStore interface (third-party
// implementable) plus an OPTIONAL reopen hook. A nil *Reopenable from
// NewReopenableDurableNonceStore is the explicit reopen opt-out: NA-8/9
// skipped (persistence clauses); NA-1..7,10,11 still execute (NA-12 is
// always skipped — see the package documentation). NA-9's lost-high-water
// half additionally needs Reopenable.ReopenAt (an ordinary same-base reopen
// re-derives the high-water from the startup sample and cannot detect a
// lost one); NA-9's no-write half is never executable (no public
// write-observation seam) and is always reported skipped. Capability absent
// entirely: RunNonceDurable reports every durable-lane ID skipped, never a
// pass. The durable runner's configured profile (DurableNonceWindow = 30,
// DurableNonceDeploymentID = "conformance-kit") is normative for Reserve
// fixtures and receipt intent binding; the caller-configured backend must
// agree with it (see DurableNonceStoreCloser).
type DurableNonceCap interface {
	NewDurableNonceStore(t testing.TB) DurableNonceStoreCloser
	NewReopenableDurableNonceStore(t testing.TB) *Reopenable[DurableNonceStoreCloser] // nil = reopen opt-out; gates NA-8/9 only
}

// TrustClockControl is an OPTIONAL kit capability for the CTS lane: it lets
// the kit retarget the injected trust clock mid-clause so CTS-10 can advance
// the persisted guard clock INDEPENDENTLY of the snapshot (SetTrustClock to a
// later sample, then CheckSnapshotClock with the just-committed snapshot
// bytes — the snapshot bytes themselves stay unchanged) and observe, across
// reopen, that the ADVANCED guard (not a guard re-derived from the snapshot
// clock) persisted. The clock retargeted by SetTrustClock is the same clock
// Factory.Now() supplies and every ordinary/reopen trust-store constructor
// must sample. Absent capability: CTS-10's committed-reopen persistence and
// guard-persistence halves still execute, and the guard-advance half is
// reported skipped under the stable ID CTS-10 — conformance claims must
// surface this as a skip, never as a pass.
type TrustClockControl interface {
	SetTrustClock(now int64)
}

// StateStoreReopenCap gates the state-store reopen clause SS-10 (SS-11 is
// retired). Nil = EXPLICIT opt-out ("skipped (volatile)"); the kit never
// infers persistence.
type StateStoreReopenCap interface {
	NewReopenableStateStore(t testing.TB) *Reopenable[StateStoreCloser] // nil = opt-out; gates SS-10
}

// ClientTrustStateCap gates the Go-only CTS lane.
type ClientTrustStateCap interface {
	// NewClientTrustState returns a fresh instance at the TrustProfile
	// baseline. ClientTrustState has no Close method and the kit receives
	// only the interface, so the factory implementation MUST register its
	// own cleanup with the testing.TB passed in (t.Cleanup); the kit cannot
	// close this handle. (The Reopenable variant below is the exception: its
	// cleanup is kit-owned via the Reopenable.Close(handle) callback.)
	NewClientTrustState(t testing.TB) rotationclient.ClientTrustState
	// nil = opt-out; gates CTS-10. ClientTrustState has no Close method —
	// the kit closes via the Reopenable struct's Close(handle) callback.
	NewReopenableClientTrustState(t testing.TB) *Reopenable[rotationclient.ClientTrustState]
}

// reporter tracks lane-scoped executed/skipped clause IDs and mirrors skips
// to the public onSkip channel and t.Logf.
type reporter struct {
	t        testing.TB
	onSkip   SkipReport
	lane     string
	executed []string
	skipped  []string
	failed   map[string]bool
}

func newReporter(t testing.TB, lane string, onSkip SkipReport) *reporter {
	return &reporter{t: t, onSkip: onSkip, lane: lane}
}

func (r *reporter) pass(id string) {
	if r.failed[id] {
		return
	}
	r.executed = append(r.executed, id)
	r.t.Logf("%s: PASS", id)
}

func (r *reporter) skip(id, reason string) {
	r.skipped = append(r.skipped, id)
	r.t.Logf("%s: skipped (%s)", id, reason)
	if r.onSkip != nil {
		r.onSkip(id, reason)
	}
}

// fail records a clause failure; the caller should return after it.
func (r *reporter) fail(id, format string, args ...any) {
	r.t.Helper()
	if r.failed == nil {
		r.failed = map[string]bool{}
	}
	r.failed[id] = true
	kept := r.executed[:0]
	for _, e := range r.executed {
		if e != id {
			kept = append(kept, e)
		}
	}
	r.executed = kept
	r.t.Errorf("%s: %s", id, fmt.Sprintf(format, args...))
}

func (r *reporter) summary() {
	sort.Strings(r.executed)
	sort.Strings(r.skipped)
	r.t.Logf("kit_contract=%s lane=%s executed=[%s] skipped=[%s]",
		ContractVersion, r.lane, strings.Join(r.executed, " "), strings.Join(r.skipped, " "))
}

// closeHandle invokes a closer, treating nil as a no-op.
func closeHandle(close func() error) error {
	if close == nil {
		return nil
	}
	return close()
}

// reopenSession drives one slot's reopen lifecycle: it owns the current
// live handle and guarantees at most one final close via t.Cleanup. After a
// successful Close the handle is dead, so a failed Reopen never triggers a
// second close; a failed Close is reported truthfully and cleanup still
// attempts to close the (possibly still live) handle.
type reopenSession[T any] struct {
	t       testing.TB
	rop     *Reopenable[T]
	cur     T
	curLive bool
}

// hookless reports whether the consumer supplied no usable ordinary Reopen
// hook; a handle it did supply still gets its final close at cleanup.
func hookless[T any](t testing.TB, rop *Reopenable[T]) bool {
	if rop == nil {
		return true
	}
	if rop.Reopen == nil {
		newReopenSession(t, rop)
		return true
	}
	return false
}

func newReopenSession[T any](t testing.TB, rop *Reopenable[T]) *reopenSession[T] {
	s := &reopenSession[T]{t: t, rop: rop, cur: rop.Value, curLive: true}
	t.Cleanup(func() {
		if rop.Close != nil && s.curLive {
			_ = rop.Close(s.cur)
		}
	})
	return s
}

func (s *reopenSession[T]) current() T { return s.cur }

// reopen closes the current handle and adopts the next one onto the same
// backing identity.
func (s *reopenSession[T]) reopen() (T, error) {
	if s.rop.Close != nil {
		if err := s.rop.Close(s.cur); err != nil {
			return s.cur, fmt.Errorf("close: %w", err)
		}
	}
	s.curLive = false // closed (or closing was delegated); never close twice
	next, err := s.rop.Reopen(s.cur)
	if err != nil {
		return s.cur, fmt.Errorf("reopen: %w", err)
	}
	s.cur = next
	s.curLive = true
	return s.cur, nil
}

// closeError marks a failed Close so a runner never mistakes it for the
// outcome of the reopen itself, even when the error looks like a refusal.
type closeError struct{ err error }

func (e *closeError) Error() string { return "close: " + e.err.Error() }
func (e *closeError) Unwrap() error { return e.err }

// reopenAt closes the current handle and adopts the next one reopened with
// the supplied startup clock sample (ReopenAt). The hook's error is returned
// UNWRAPPED so a translated recovery-required (*jack.Error 503 clock_unsafe)
// stays recognizable to the caller; only close failures are wrapped.
func (s *reopenSession[T]) reopenAt(at int64) (T, error) {
	if s.rop.ReopenAt == nil {
		return s.cur, fmt.Errorf("reopenAt: no ReopenAt hook")
	}
	if s.rop.Close != nil {
		if err := s.rop.Close(s.cur); err != nil {
			return s.cur, &closeError{err}
		}
	}
	s.curLive = false // closed (or closing was delegated); never close twice
	next, err := s.rop.ReopenAt(s.cur, at)
	if err != nil {
		return s.cur, err
	}
	s.cur = next
	s.curLive = true
	return s.cur, nil
}

// DurableClockSync adapts a durable store whose clock is injected
// OUT-OF-BAND — notably the SDK reference durable.Store, which samples its
// own configured Options.Now (NOT the request's Now callback) during
// Reserve — behind the public server.DurableNonceStore interface. Before
// each Reserve it copies the request's caller-supplied Now sample into the
// backing store's injected clock, so all lane timestamps stay deterministic
// without sleeps. A store that already decides purely from the request's
// caller-supplied Now needs no adapter. Supply SetClock as the setter for
// the backend's injected clock (e.g. the variable behind durable Options.Now).
type DurableClockSync struct {
	Store    server.DurableNonceStore
	SetClock func(now int64) // retargets the backing store's injected clock; called before each Reserve
}

// Reserve syncs the backing clock from the request's Now, then delegates.
func (a DurableClockSync) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if a.SetClock != nil && req.Now != nil {
		a.SetClock(req.Now())
	}
	return a.Store.Reserve(req)
}

// Fence delegates to the backing store.
func (a DurableClockSync) Fence() { a.Store.Fence() }
