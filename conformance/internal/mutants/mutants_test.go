package mutants

// Test-only self-check suite for the public conformance kit, kept under
// internal/ so consumers cannot import the mutant code (test files only;
// nothing is shipped or built). It (a) runs every lane against public SDK
// reference implementations and requires zero clause failures plus the
// EXACT expected executed/skip sets (asserted from the lane summary AND the
// captured public onSkip callbacks), and (b) runs one distinct mutant per
// implemented clause and requires the kit to reject it with the TARGET
// clause ID and a pinned stable reason (requireRejected) — an earlier
// fixture/setup failure, a fatal/panic, or any unrelated clause failure
// never satisfies a mutant. Every mutant is clause-targeted: outside its
// own clause's fixture shape it delegates faithfully to the reference
// implementation. NA-12, NA-9's no-write half (no public write-observation
// seam), and the non-checkable CTS halves (CTS-5/7/8/9, CTS-6 guard halves,
// CTS-2 masked/isolability halves) are skipped by the kit itself, not
// mutant targets.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	kit "github.com/PHPCraftdream/mcp-jack/conformance"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// ---------- harness ----------

// capturingTB swallows kit logging/failures so a mutant run can be scanned
// without failing the outer test. Logf lines are kept so the lane-scoped
// summary (executed/skipped) can be asserted from the kit's own output.
type capturingTB struct {
	testing.TB
	mu   sync.Mutex
	logs []string
	errs []string
}

func (c *capturingTB) Helper() {}

func (c *capturingTB) Logf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logs = append(c.logs, fmt.Sprintf(format, args...))
}

func (c *capturingTB) Errorf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

func (c *capturingTB) Fatalf(format string, args ...any) {
	panic("conformance: fatal: " + fmt.Sprintf(format, args...))
}

// capturedFailure is one structured kit outcome: the clause ID plus the
// stable reason after the "<ID>: " prefix the kit's reporter emits
// (conformance/kit.go, reporter.fail).
type capturedFailure struct {
	id      string
	message string
}

// parseFailure splits a recorded kit error into its clause ID and reason.
// Anything without the "<ID>: " shape (notably Fatalf panics) is kept under
// a non-clause ID so assertions fail loudly instead of silently matching.
func parseFailure(e string) capturedFailure {
	if i := strings.Index(e, ": "); i > 0 {
		return capturedFailure{id: e[:i], message: e[i+2:]}
	}
	return capturedFailure{id: "panic", message: e}
}

func isClauseID(id string) bool {
	return strings.HasPrefix(id, "SS-") || strings.HasPrefix(id, "NA-") || strings.HasPrefix(id, "CTS-")
}

// kitRun is the full lane-scoped outcome of one kit execution: the summary
// line's contract version, lane, executed and skipped sets, the onSkip
// captures in call order, and every clause failure as a structured record.
type kitRun struct {
	contract string
	lane     string
	executed []string
	skipped  []string
	skips    []capturedFailure
	failures []capturedFailure
}

// runKit executes one kit lane inside a subtest and returns its structured
// outcome. The public onSkip channel is captured (never a no-op), so
// reference runs can assert the exact skip set from the API contract, not
// just from logs. Cleanup registered by the kit/factories is bound to the
// subtest via the embedded testing.TB.
func runKit(t *testing.T, label string, f kit.Factory, run func(testing.TB, kit.Factory, kit.SkipReport)) kitRun {
	t.Helper()
	var res kitRun
	t.Run(label, func(t *testing.T) {
		cap := &capturingTB{TB: t}
		defer func() {
			if r := recover(); r != nil {
				res.failures = append(res.failures, capturedFailure{id: "panic", message: fmt.Sprint(r)})
			}
		}()
		run(cap, f, func(id, reason string) {
			cap.mu.Lock()
			defer cap.mu.Unlock()
			res.skips = append(res.skips, capturedFailure{id: id, message: reason})
		})
		cap.mu.Lock()
		for _, e := range cap.errs {
			res.failures = append(res.failures, parseFailure(e))
		}
		logs := append([]string(nil), cap.logs...)
		cap.mu.Unlock()
		res.contract, res.lane, res.executed, res.skipped = parseSummary(logs)
	})
	return res
}

// parseSummary extracts contract/lane/executed/skipped from the kit's single
// summary line: "kit_contract=<v> lane=<lane> executed=[a b] skipped=[c d]".
func parseSummary(lines []string) (contract, lane string, executed, skipped []string) {
	for _, line := range lines {
		i := strings.Index(line, "kit_contract=")
		if i < 0 {
			continue
		}
		line = line[i+len("kit_contract="):]
		contract = scanToken(line)
		if j := strings.Index(line, "lane="); j >= 0 {
			lane = scanToken(line[j+len("lane="):])
		}
		executed = scanList(line, "executed=[")
		skipped = scanList(line, "skipped=[")
	}
	return contract, lane, executed, skipped
}

func scanToken(s string) string {
	if i := strings.IndexAny(s, " ]"); i >= 0 {
		return s[:i]
	}
	return s
}

func scanList(line, marker string) []string {
	i := strings.Index(line, marker)
	if i < 0 {
		return nil
	}
	rest := line[i+len(marker):]
	j := strings.Index(rest, "]")
	if j < 0 {
		return nil
	}
	return strings.Fields(rest[:j])
}

func sameIDs(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// Local copies of the kit's unexported constants/helper (they cannot be
// referenced from a sibling internal package).
const (
	kitDeployment = "conformance-kit"
	kitWindow     = int64(30)
)

func closeHandle(close func() error) error {
	if close == nil {
		return nil
	}
	return close()
}

// Expected reference lane outcomes, computed from the kit source
// (conformance/state.go, nonce.go, truststate.go): executed = every clause
// the lane passes for the reference SDK implementations (a partial-skip
// clause still passes and appears in executed), skipped = exactly the
// stable IDs the kit reports as not executed/masked.
var (
	execStateVolatile = []string{"SS-1", "SS-2", "SS-3", "SS-4", "SS-5", "SS-6", "SS-7", "SS-8", "SS-9", "SS-12"}
	// SS-8's WithAdmission half (MemoryState implements AdmissionStateStore)
	// and SS-10 (memory factory has no reopen hook).
	skipStateVolatile  = []string{"SS-8", "SS-10"}
	execStatePersisted = []string{"SS-1", "SS-2", "SS-3", "SS-4", "SS-5", "SS-6", "SS-7", "SS-8", "SS-9", "SS-10", "SS-12"}
	skipStatePersisted = []string{"SS-8"} // WithAdmission half only; SS-10 executes
	execVolatileNonce  = []string{"NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-6", "NA-7", "NA-10", "NA-11"}
	skipVolatileNonce  = []string{}
	execDurableNonce   = []string{"NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-6", "NA-7", "NA-8", "NA-9", "NA-10", "NA-11"}
	// NA-9's no-write half (never executable: no public write-observation
	// seam — an observer must count actual writes, not successful Reserve
	// results) and NA-12 (no fault-injection seam).
	skipDurableNonce = []string{"NA-9", "NA-12"}
	execCTS          = []string{"CTS-1", "CTS-2", "CTS-3", "CTS-4", "CTS-6", "CTS-7", "CTS-10"}
	// CTS-2 masked halves, CTS-5/8/9 not black-box observable, CTS-6 guard
	// halves, CTS-7 lower/Unsafe halves, CTS-10 uncertain-write half.
	skipCTS = []string{"CTS-2", "CTS-5", "CTS-6", "CTS-7", "CTS-8", "CTS-9", "CTS-10"}
)

// requireRejected asserts the mutant was rejected by its TARGET clause and
// nothing else: exactly one structured failure, whose ID is the target
// clause and whose stable reason contains wantReason. A fatal/panic, an
// earlier fixture/setup failure, or any unrelated clause failure must not
// satisfy it.
func requireRejected(t *testing.T, res kitRun, clauseID, wantReason string) {
	t.Helper()
	if len(res.failures) == 0 {
		t.Fatalf("mutant for %s was not rejected: no clause failures (lane=%s executed=%v)", clauseID, res.lane, res.executed)
	}
	for _, f := range res.failures {
		if f.id != clauseID || !isClauseID(f.id) {
			t.Fatalf("mutant for %s was not rejected by its target clause alone: got %s: %s", clauseID, f.id, f.message)
		}
	}
	if len(res.failures) > 1 {
		t.Fatalf("mutant for %s produced %d failures; want exactly the one target failure", clauseID, len(res.failures))
	}
	if !strings.Contains(res.failures[0].message, wantReason) {
		t.Fatalf("mutant for %s rejected with reason %q; want a failure containing %q", clauseID, res.failures[0].message, wantReason)
	}
}

// requireClean asserts a reference run: a well-formed lane summary (exact
// contract version and lane string), zero clause failures (no panics), the
// exact executed pass set, and exactly the expected skip IDs — checked
// against both the lane summary line and the captured public onSkip
// callbacks.
func requireClean(t *testing.T, res kitRun, what, wantLane string, wantExecuted, wantSkips []string) {
	t.Helper()
	if res.contract == "" || res.lane == "" {
		t.Fatalf("%s: no lane summary found in the kit output (output-contract regression)", what)
	}
	if res.contract != kit.ContractVersion {
		t.Fatalf("%s: summary contract = %q; want %q", what, res.contract, kit.ContractVersion)
	}
	if res.lane != wantLane {
		t.Fatalf("%s: summary lane = %q; want %q", what, res.lane, wantLane)
	}
	for _, f := range res.failures {
		t.Fatalf("reference implementation failed %s: %s: %s", what, f.id, f.message)
	}
	if !sameIDs(res.executed, wantExecuted) {
		t.Fatalf("%s: executed = %v; want %v", what, res.executed, wantExecuted)
	}
	if !sameIDs(res.skipped, wantSkips) {
		t.Fatalf("%s: summary skipped = %v; want %v", what, res.skipped, wantSkips)
	}
	gotSkips := make([]string, 0, len(res.skips))
	for _, s := range res.skips {
		gotSkips = append(gotSkips, s.id)
	}
	if !sameIDs(gotSkips, wantSkips) {
		t.Fatalf("%s: onSkip reported %v; want exactly %v", what, gotSkips, wantSkips)
	}
}

const refNow = int64(1000)

func stableClock() func() int64 { return func() int64 { return refNow } }

// ---------- reference factories ----------

type memoryStateFactory struct{}

func (memoryStateFactory) NewStateStore(testing.TB) kit.StateStoreCloser {
	return kit.StateStoreCloser{Store: server.NewMemoryState()}
}
func (memoryStateFactory) Now() func() int64 { return stableClock() }

type fileStateFactory struct{}

func (fileStateFactory) NewStateStore(t testing.TB) kit.StateStoreCloser {
	st, err := server.OpenFileState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("open file state: %v", err)
	}
	return kit.StateStoreCloser{Store: st}
}
func (fileStateFactory) Now() func() int64 { return stableClock() }
func (fileStateFactory) NewReopenableStateStore(t testing.TB) *kit.Reopenable[kit.StateStoreCloser] {
	path := filepath.Join(t.TempDir(), "state.json")
	open := func() kit.StateStoreCloser {
		st, err := server.OpenFileState(path)
		if err != nil {
			t.Fatalf("open file state: %v", err)
		}
		return kit.StateStoreCloser{Store: st}
	}
	return &kit.Reopenable[kit.StateStoreCloser]{
		Value:  open(),
		Close:  func(kit.StateStoreCloser) error { return nil },
		Reopen: func(kit.StateStoreCloser) (kit.StateStoreCloser, error) { return open(), nil },
	}
}

type volatileRefFactory struct{}

func (volatileRefFactory) NewStateStore(testing.TB) kit.StateStoreCloser {
	return kit.StateStoreCloser{Store: server.NewMemoryState()}
}
func (volatileRefFactory) Now() func() int64 { return stableClock() }
func (volatileRefFactory) NewVolatileNonceReference(testing.TB) kit.VolatileNonceRef {
	return volatileAdapter{store: server.NewNonceStore()}
}

type volatileAdapter struct{ store *server.NonceStore }

func (a volatileAdapter) CheckAndRecord(kid, nonce string, now, retainUntil int64) (bool, error) {
	return a.store.CheckAndRecord(kid, nonce, now, retainUntil), nil
}
func (a volatileAdapter) Purge(now int64) (int, error) { return a.store.Purge(now), nil }

// durableClock is a settable injected clock behind ONE reference durable
// store identity (wrapped by the kit's kit.DurableClockSync in the lane).
// Each store/path owns its own clock instance so no store inherits a
// high-water advanced by another scenario's lane.
type durableClock struct {
	mu  sync.Mutex
	now int64
}

func newDurableClock() *durableClock { return &durableClock{now: refNow} }

func (c *durableClock) sample() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *durableClock) set(v int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = v
}

// durableNonceFactory serves the reference durable nonce store through
// kit.DurableClockSync (the reference samples its own Options.Now, not
// request.Now). Every store identity gets its own durableClock (fresh
// refNow; one per reopen path, reused across reopen). mutate wraps each
// lane store (mutants); reopenMangle wraps each reopened handle;
// freshReopen makes reopen target a NEW path (NA-8). ReopenAt reopens the
// SAME path with an explicitly supplied startup clock sample (NA-9): the
// reference behavior is durable.Open at that sample, with ONLY the public
// sentinel durable.ErrRecoveryRequired translated to
// *jack.Error{503 clock_unsafe} and unrelated errors returned unchanged
// (the consumer-side translation duty the kit documents).
type durableNonceFactory struct {
	mutate       func(server.DurableNonceStore) server.DurableNonceStore
	reopenMangle func(server.DurableNonceStore) server.DurableNonceStore
	freshReopen  bool
}

func newDurableNonceFactory() *durableNonceFactory {
	return &durableNonceFactory{}
}

func (f *durableNonceFactory) initOnce(t testing.TB, path string, clock *durableClock) {
	opts := durable.Options{DeploymentID: kitDeployment, Window: kitWindow, Now: clock.sample}
	if err := durable.InitializeUnused(path, opts); err != nil {
		t.Fatalf("initialize durable nonce store: %v", err)
	}
}

func (f *durableNonceFactory) open(t testing.TB, path string, clock *durableClock) kit.DurableNonceStoreCloser {
	store, err := durable.Open(path, durable.Options{DeploymentID: kitDeployment, Window: kitWindow, Now: clock.sample})
	if err != nil {
		t.Fatalf("open durable nonce store: %v", err)
	}
	closer := kit.DurableNonceStoreCloser{
		Store: kit.DurableClockSync{Store: store, SetClock: clock.set},
		Close: store.Close,
	}
	return closer
}

func (f *durableNonceFactory) NewDurableNonceStore(t testing.TB) kit.DurableNonceStoreCloser {
	path := filepath.Join(privateDir(t), "nonce.db")
	clock := newDurableClock() // fresh clock per store identity: no stale high-water
	f.initOnce(t, path, clock)
	dc := f.open(t, path, clock)
	if f.mutate != nil {
		dc.Store = f.mutate(dc.Store)
	}
	return dc
}

func (f *durableNonceFactory) NewReopenableDurableNonceStore(t testing.TB) *kit.Reopenable[kit.DurableNonceStoreCloser] {
	path := filepath.Join(privateDir(t), "nonce.db")
	// Every capability call supplies a FRESH identity: its own temp path and
	// its own clock, never shared with another call's store (the kit's NA-9
	// oracle relies on a dedicated second identity untouched by NA-8).
	clock := newDurableClock() // one clock per path, reused across reopen
	f.initOnce(t, path, clock) // the reopen path is initialized exactly once up front;
	// reopen never reinitializes, so persistence is actually exercised
	opts := func() durable.Options {
		return durable.Options{DeploymentID: kitDeployment, Window: kitWindow, Now: clock.sample}
	}
	openMangled := func() kit.DurableNonceStoreCloser {
		dc := f.open(t, path, clock)
		if f.reopenMangle != nil {
			dc.Store = f.reopenMangle(dc.Store)
		}
		return dc
	}
	reopen := func() (kit.DurableNonceStoreCloser, error) {
		if f.freshReopen { // NA-8 mutant: brand-new path with its OWN fresh clock
			fresh := filepath.Join(privateDir(t), "nonce-fresh.db")
			freshClock := newDurableClock()
			f.initOnce(t, fresh, freshClock)
			return f.open(t, fresh, freshClock), nil
		}
		return openMangled(), nil
	}
	// ReopenAt: reopen the SAME path with startup clock sample = at. Reference
	// behavior: the real Open at that sample; ONLY durable.ErrRecoveryRequired
	// (public sentinel) is translated to *jack.Error{503 clock_unsafe};
	// unrelated errors are returned unchanged. Mutant behavior (reopenMangle
	// set): a store that LOST its high-water opens anyway at the backward
	// startup sample — the reopened handle is modeled as a post-reopen public
	// proxy wrapped in the mangled layer whose per-handle high-water is 0, so
	// the kit's backward probe answers 401 replayed_nonce instead of failing
	// closed. freshReopen (an NA-8-only
	// mutant) does not apply to ReopenAt: NA-9 must stay conforming there so
	// the NA-8 mutant is rejected by its target clause alone.
	openAtWith := func(store *durable.Store) kit.DurableNonceStoreCloser {
		dc := kit.DurableNonceStoreCloser{Store: kit.DurableClockSync{Store: store, SetClock: clock.set}, Close: store.Close}
		if f.reopenMangle != nil { // mutants: reopened handles are wrapped
			dc.Store = f.reopenMangle(dc.Store)
		}
		return dc
	}
	reopenAt := func(current kit.DurableNonceStoreCloser, at int64) (kit.DurableNonceStoreCloser, error) {
		clock.set(at)
		store, err := durable.Open(path, opts())
		if err != nil {
			if errors.Is(err, durable.ErrRecoveryRequired) {
				if f.reopenMangle != nil {
					// Mutant (NA-9): model a lost-high-water reopen WITHOUT a
					// retry. The failed lower-clock open already latched
					// Unsafe on the persisted file (durable/store.go), so a
					// second Open at at+1 is rejected by readStoreSnapshot
					// before it even samples Now — retrying cannot succeed.
					// Instead the proxy wraps the ALREADY-CLOSED public seam
					// (reopenSession closed the old handle before calling
					// ReopenAt); its backward replay for the preserved pair
					// is served from the shared map and never delegates, so
					// the Unsafe store is never touched. Tests exercise the
					// behavioral distinction at the public seam only.
					return kit.DurableNonceStoreCloser{Store: f.reopenMangle(current.Store)}, nil
				}
				return kit.DurableNonceStoreCloser{}, &jack.Error{HTTPStatus: 503, Code: "clock_unsafe", Message: "recovery required: startup sample below the persisted high-water"}
			}
			return kit.DurableNonceStoreCloser{}, err // unrelated errors unchanged
		}
		return openAtWith(store), nil
	}
	rop := &kit.Reopenable[kit.DurableNonceStoreCloser]{
		Value:    openMangled(),
		Close:    func(c kit.DurableNonceStoreCloser) error { return closeHandle(c.Close) },
		Reopen:   func(kit.DurableNonceStoreCloser) (kit.DurableNonceStoreCloser, error) { return reopen() },
		ReopenAt: reopenAt,
	}
	return rop
}

func (f *durableNonceFactory) NewStateStore(testing.TB) kit.StateStoreCloser {
	return kit.StateStoreCloser{Store: server.NewMemoryState()}
}
func (f *durableNonceFactory) Now() func() int64 {
	// A stable independent sample, deliberately NOT any backend clock: the
	// lane derives base from this and drives backends via DurableClockSync.
	return stableClock()
}

var trustProfile = kit.NewTrustProfile()

// trustFactory serves the reference durable.TrustStore as ClientTrustState,
// provisioned at the TrustProfile baseline via public durable API. mutate
// wraps ordinary instances; reopenMangle wraps only REOPENED handles — the
// initial handle stays the raw store so kit.Reopenable.Close can always reach
// the underlying *durable.TrustStore (CTS-10 must be rejected via its
// clause ID, not by a type-assertion panic on a wrapped initial handle).
type trustFactory struct {
	mutate       func(rotationclient.ClientTrustState) rotationclient.ClientTrustState
	reopenMangle func(rotationclient.ClientTrustState) rotationclient.ClientTrustState
}

func (f *trustFactory) openAt(t testing.TB, path string) rotationclient.ClientTrustState {
	opts := durable.TrustOptions{Binding: trustProfile.Binding, Window: trustProfile.Window, Checkpoint: trustProfile.Checkpoint, Now: stableClock()}
	if err := durable.InitializeTrustUnused(path, opts); err != nil {
		t.Fatalf("initialize trust store: %v", err)
	}
	store, err := durable.OpenTrust(path, opts)
	if err != nil {
		t.Fatalf("open trust store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func (f *trustFactory) NewClientTrustState(t testing.TB) rotationclient.ClientTrustState {
	state := f.openAt(t, filepath.Join(privateDir(t), "trust.db"))
	if f.mutate != nil {
		return f.mutate(state)
	}
	return state
}

func (f *trustFactory) NewStateStore(testing.TB) kit.StateStoreCloser {
	return kit.StateStoreCloser{Store: server.NewMemoryState()}
}
func (f *trustFactory) Now() func() int64 { return stableClock() }

func (f *trustFactory) NewReopenableClientTrustState(t testing.TB) *kit.Reopenable[rotationclient.ClientTrustState] {
	path := filepath.Join(privateDir(t), "trust.db")
	opts := durable.TrustOptions{Binding: trustProfile.Binding, Window: trustProfile.Window, Checkpoint: trustProfile.Checkpoint, Now: stableClock()}
	if err := durable.InitializeTrustUnused(path, opts); err != nil {
		t.Fatalf("initialize trust store: %v", err)
	}
	openUnwrapped := func() rotationclient.ClientTrustState {
		store, err := durable.OpenTrust(path, opts)
		if err != nil {
			t.Fatalf("open trust store: %v", err)
		}
		// No t.Cleanup here: kit.Reopenable.Close(handle) and the kit's own
		// cleanup own every handle produced by this path (including the
		// initial one); registering another close would double-close.
		return store
	}
	return &kit.Reopenable[rotationclient.ClientTrustState]{
		// Initial handle: always the raw store, never wrapped.
		Value: openUnwrapped(),
		Close: func(c rotationclient.ClientTrustState) error {
			return unwrapTrustState(c).Close()
		},
		Reopen: func(rotationclient.ClientTrustState) (rotationclient.ClientTrustState, error) {
			store := openUnwrapped()
			if f.reopenMangle != nil { // mutants: only reopened handles are wrapped
				return f.reopenMangle(store), nil
			}
			return store, nil
		},
	}
}

// unwrapTrustState returns the closable raw *durable.TrustStore behind a
// (possibly mutant-wrapped) ClientTrustState. Wrappers used with
// reopenMangle expose it via a closeStore method; raw stores are returned
// directly.
type trustStateUnwrapper interface{ closeStore() *durable.TrustStore }

func unwrapTrustState(c rotationclient.ClientTrustState) *durable.TrustStore {
	if ts, ok := c.(*durable.TrustStore); ok {
		return ts
	}
	if u, ok := c.(trustStateUnwrapper); ok {
		return u.closeStore()
	}
	return c.(*durable.TrustStore)
}

// ---------- reference self-checks ----------

func TestReferenceMemoryState(t *testing.T) {
	requireClean(t, runKit(t, "reference-memory", memoryStateFactory{}, kit.RunStateStore),
		"kit.RunStateStore (memory)", "state", execStateVolatile, skipStateVolatile)
}

func TestReferenceFileState(t *testing.T) {
	requireClean(t, runKit(t, "reference-file", fileStateFactory{}, kit.RunStateStore),
		"kit.RunStateStore (file, SS-10 reopen)", "state", execStatePersisted, skipStatePersisted)
}

func TestReferenceVolatileNonce(t *testing.T) {
	requireClean(t, runKit(t, "reference-volatile", volatileRefFactory{}, kit.RunNonceVolatileReference),
		"kit.RunNonceVolatileReference", "nonce-volatile-reference", execVolatileNonce, skipVolatileNonce)
}

func TestReferenceDurableNonce(t *testing.T) {
	requireClean(t, runKit(t, "reference-durable", newDurableNonceFactory(), kit.RunNonceDurable),
		"kit.RunNonceDurable (durable.Store + kit.DurableClockSync, NA-8/NA-9 reopen)", "nonce-durable", execDurableNonce, skipDurableNonce)
}

func TestReferenceTrustState(t *testing.T) {
	requireClean(t, runKit(t, "reference-trust", &trustFactory{}, kit.RunClientTrustState),
		"kit.RunClientTrustState (durable.TrustStore)", "client-trust-state", execCTS, skipCTS)
}

// ---------- state mutants ----------

type stateMutantFactory struct {
	base        kit.Factory
	wrap        func(server.StateStore) server.StateStore
	firstOnly   bool // wrap only the FIRST fresh store (SS-1: keep later instances conforming)
	freshReopen bool
	instances   int
}

func (f *stateMutantFactory) NewStateStore(t testing.TB) kit.StateStoreCloser {
	sc := f.base.NewStateStore(t)
	if f.wrap != nil && (!f.firstOnly || f.instances == 0) {
		f.instances++
		sc.Store = f.wrap(sc.Store)
	}
	return sc
}
func (f *stateMutantFactory) Now() func() int64 { return f.base.Now() }
func (f *stateMutantFactory) NewReopenableStateStore(t testing.TB) *kit.Reopenable[kit.StateStoreCloser] {
	rp, ok := f.base.(kit.StateStoreReopenCap)
	if !ok {
		// No reopen capability: SS-10 is reported skipped ("volatile") by the
		// kit. Mutants never fabricate a fallback reopen hook — a fabricated
		// lossy reopen would fail SS-10 as an UNRELATED clause in every
		// memory-based mutant run.
		return nil
	}
	if !f.freshReopen {
		return rp.NewReopenableStateStore(t)
	}
	// SS-10 mutant (file base): reopen yields a brand-new, empty store on a
	// NEW path — committed state is lost.
	return &kit.Reopenable[kit.StateStoreCloser]{
		Value:  f.NewStateStore(t),
		Close:  func(kit.StateStoreCloser) error { return nil },
		Reopen: func(kit.StateStoreCloser) (kit.StateStoreCloser, error) { return f.base.NewStateStore(t), nil },
	}
}

func stateMutant(t *testing.T, id string, wrap func(server.StateStore) server.StateStore, reason string, base kit.Factory) {
	t.Helper()
	requireRejected(t, runKit(t, "mutant-"+id, &stateMutantFactory{base: base, wrap: wrap}, kit.RunStateStore), id, reason)
}

func TestMutantSS1(t *testing.T) {
	// Mutant: the FIRST fresh store is pre-seeded, so SS-1's empty-store
	// oracle fails. firstOnly:true keeps every later instance conforming, so
	// no other clause is polluted by the seeded key (exactly one SS-1
	// failure).
	requireRejected(t, runKit(t, "mutant-SS-1", &stateMutantFactory{
		base: memoryStateFactory{},
		wrap: func(inner server.StateStore) server.StateStore {
			_ = inner.Update(func(edit *server.StateEdit) error { edit.PutKey(server.RegistryEntry{Kid: "seeded"}); return nil })
			return inner
		},
		firstOnly: true,
	}, kit.RunStateStore), "SS-1", "want empty")
}

type ss2LookupFound struct{ inner server.StateStore }

func (w ss2LookupFound) View() server.StateView { return w.inner.View() }
func (w ss2LookupFound) Lookup(kid string) (server.RegistryEntry, bool) {
	entry, ok := w.inner.Lookup(kid)
	if !ok {
		return server.RegistryEntry{Kid: kid, Name: "phantom"}, true
	}
	return entry, ok
}
func (w ss2LookupFound) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss2LookupFound) Update(u server.StateUpdate) error { return w.inner.Update(u) }

func TestMutantSS2(t *testing.T) {
	stateMutant(t, "SS-2", func(inner server.StateStore) server.StateStore { return ss2LookupFound{inner} },
		"Lookup of unknown kid reported found", memoryStateFactory{})
}

// ss3SharedNotBefore emulates a no-copy Lookup where it is truly observable:
// every Lookup result for a kid shares ONE live NotBefore pointer, so a
// caller mutating the pointee of a returned entry changes what later lookups
// return (a conforming store returns a fresh copy per lookup). All other
// behavior stays conforming.
type ss3SharedNotBefore struct {
	inner  server.StateStore
	mu     sync.Mutex
	shared map[string]*int64
}

func (w *ss3SharedNotBefore) View() server.StateView { return w.inner.View() }
func (w *ss3SharedNotBefore) Lookup(kid string) (server.RegistryEntry, bool) {
	entry, ok := w.inner.Lookup(kid)
	if !ok || entry.NotBefore == nil {
		return entry, ok
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	p, has := w.shared[kid]
	if !has { // mutant: one shared, live pointee across all lookups
		p = new(int64)
		*p = *entry.NotBefore
		w.shared[kid] = p
	}
	entry.NotBefore = p
	return entry, ok
}
func (w *ss3SharedNotBefore) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w *ss3SharedNotBefore) Update(u server.StateUpdate) error { return w.inner.Update(u) }

func TestMutantSS3(t *testing.T) {
	stateMutant(t, "SS-3", func(inner server.StateStore) server.StateStore {
		return &ss3SharedNotBefore{inner: inner, shared: map[string]*int64{}}
	}, "Lookup leaked a live reference", memoryStateFactory{})
}

type ss4InviteConsumer struct{ inner server.StateStore }

func (w ss4InviteConsumer) View() server.StateView { return w.inner.View() }
func (w ss4InviteConsumer) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss4InviteConsumer) LookupInvite(id string) (server.InviteRecord, bool) {
	invite, ok := w.inner.LookupInvite(id)
	if ok { // mutant: lookup consumes the invite
		_ = w.inner.Update(func(edit *server.StateEdit) error { edit.RemoveInvite(id); return nil })
	}
	return invite, ok
}
func (w ss4InviteConsumer) Update(u server.StateUpdate) error { return w.inner.Update(u) }

func TestMutantSS4(t *testing.T) {
	stateMutant(t, "SS-4", func(inner server.StateStore) server.StateStore { return ss4InviteConsumer{inner} },
		"seeded invite disappeared", memoryStateFactory{})
}

// ss5DropLaneKey models a lost commit targeting exactly the SS-5 scenario:
// an update that adds the SS-5 lane's marker key ("ss5-kid") is acknowledged
// but silently dropped; every other update is delegated faithfully (no
// other clause uses that marker).
type ss5DropLaneKey struct{ inner server.StateStore }

func (w ss5DropLaneKey) View() server.StateView { return w.inner.View() }
func (w ss5DropLaneKey) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss5DropLaneKey) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss5DropLaneKey) Update(u server.StateUpdate) error {
	return w.inner.Update(func(edit *server.StateEdit) error {
		if err := u(edit); err != nil {
			return err
		}
		for _, k := range edit.Keys() { // mutant: the SS-5 key vanishes from the committed edit
			if k.Kid == "ss5-kid" {
				edit.RemoveKey(k.Kid)
			}
		}
		return nil
	})
}

func TestMutantSS5(t *testing.T) {
	stateMutant(t, "SS-5", func(inner server.StateStore) server.StateStore { return ss5DropLaneKey{inner} },
		"committed key invisible", memoryStateFactory{})
}

type ss6CommitAnyway struct{ inner server.StateStore }

func (w ss6CommitAnyway) View() server.StateView { return w.inner.View() }
func (w ss6CommitAnyway) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss6CommitAnyway) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss6CommitAnyway) Update(u server.StateUpdate) error {
	err := w.inner.Update(u)
	if err != nil { // mutant: re-runs the edit ignoring its error (commits anyway)
		_ = w.inner.Update(func(edit *server.StateEdit) error { _ = u(edit); return nil })
	}
	return err
}

func TestMutantSS6(t *testing.T) {
	stateMutant(t, "SS-6", func(inner server.StateStore) server.StateStore { return ss6CommitAnyway{inner} },
		"failed update changed the logical state", memoryStateFactory{})
}

// ss7ViewLeak returns CACHED View values, invalidated only by Update calls:
// caller mutations of a returned view stay visible until the next update —
// live references instead of the fresh deep copies a conforming store
// returns. Invalidation-on-update keeps every other clause conforming
// (each of them Views only consistent post-commit state).
type ss7ViewLeak struct {
	inner server.StateStore
	mu    sync.Mutex
	last  server.StateView
	has   bool
}

func (w *ss7ViewLeak) View() server.StateView {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.has {
		return w.last
	}
	w.last = w.inner.View()
	w.has = true
	return w.last
}
func (w *ss7ViewLeak) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w *ss7ViewLeak) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w *ss7ViewLeak) Update(u server.StateUpdate) error {
	err := w.inner.Update(u)
	w.mu.Lock()
	w.has = false // mutant: the cached view is refreshed only here
	w.mu.Unlock()
	return err
}

func TestMutantSS7(t *testing.T) {
	stateMutant(t, "SS-7", func(inner server.StateStore) server.StateStore {
		return &ss7ViewLeak{inner: inner}
	}, "View leaked live references", memoryStateFactory{})
}

// ss8DropLaneUpdates models a serialization bug that loses concurrent
// updates: updates adding the SS-8 lane's "ss8-kid-" marker keys are
// acknowledged without committing; every other update is delegated
// faithfully (only the SS-8 clause uses that marker), so the non-timing
// deterministic half of SS-8 (all N concurrent appends visible) is the
// detecting oracle.
type ss8DropLaneUpdates struct{ inner server.StateStore }

func (w ss8DropLaneUpdates) View() server.StateView { return w.inner.View() }
func (w ss8DropLaneUpdates) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss8DropLaneUpdates) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss8DropLaneUpdates) Update(u server.StateUpdate) error {
	return w.inner.Update(func(edit *server.StateEdit) error {
		if err := u(edit); err != nil {
			return err
		}
		for _, k := range edit.Keys() { // mutant: SS-8 lane updates silently lost
			if strings.HasPrefix(k.Kid, "ss8-kid-") {
				edit.RemoveKey(k.Kid)
			}
		}
		return nil
	})
}

func TestMutantSS8(t *testing.T) {
	stateMutant(t, "SS-8", func(inner server.StateStore) server.StateStore {
		return ss8DropLaneUpdates{inner}
	}, "concurrent updates", memoryStateFactory{})
}

type ss9WipePreState struct{ inner server.StateStore }

func (w ss9WipePreState) View() server.StateView { return w.inner.View() }
func (w ss9WipePreState) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss9WipePreState) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss9WipePreState) Update(u server.StateUpdate) error {
	// mutant: the callback's edit is stripped of the committed pre-state —
	// ONLY in the SS-9 scenario, detected by its unique pre-state seed kid
	// "ss9-a" in the edit. Every other edit (e.g. SS-8's concurrent marker
	// keys) reaches the callback unchanged, so the mutant is rejected by
	// SS-9's own reason, not by an earlier clause.
	return w.inner.Update(func(edit *server.StateEdit) error {
		triggered := false
		for _, k := range edit.Keys() {
			if k.Kid == "ss9-a" {
				triggered = true
			}
		}
		if !triggered { // conforming path: hand the edit through untouched
			return u(edit)
		}
		for _, k := range edit.Keys() {
			edit.RemoveKey(k.Kid)
		}
		for _, v := range edit.Invites() {
			edit.RemoveInvite(v.InviteID)
		}
		return u(edit)
	})
}

func TestMutantSS9(t *testing.T) {
	stateMutant(t, "SS-9", func(inner server.StateStore) server.StateStore { return ss9WipePreState{inner} },
		"was not the committed pre-state", memoryStateFactory{})
}

func TestMutantSS10(t *testing.T) {
	// Reopen onto a brand-new empty store: committed state lost.
	requireRejected(t, runKit(t, "mutant-SS-10", &stateMutantFactory{base: fileStateFactory{}, freshReopen: true}, kit.RunStateStore),
		"SS-10", "committed key lost")
}

type ss12DoubleInvoke struct{ inner server.StateStore }

func (w ss12DoubleInvoke) View() server.StateView { return w.inner.View() }
func (w ss12DoubleInvoke) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss12DoubleInvoke) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss12DoubleInvoke) Update(u server.StateUpdate) error {
	return w.inner.Update(func(edit *server.StateEdit) error {
		beforeKeys, beforeInvites := edit.Keys(), edit.Invites()
		err := u(edit)
		if err != nil {
			return err
		}
		afterKeys, afterInvites := edit.Keys(), edit.Invites()
		// Mutant (target-only): the callback is invoked a SECOND time only for
		// the SS-12 clause's shape — a successful callback that leaves the
		// edit exactly as it found it (empty keys and invites). Every other
		// callback (SS-3/4/5/9 seed or editing callbacks, SS-6's failing one)
		// is delegated exactly once, so their in-callback edit observations
		// stay conforming and only SS-12's exactly-once oracle detects it.
		if len(beforeKeys) == 0 && len(beforeInvites) == 0 &&
			len(afterKeys) == 0 && len(afterInvites) == 0 {
			_ = u(edit)
		}
		return err
	})
}

func TestMutantSS12(t *testing.T) {
	stateMutant(t, "SS-12", func(inner server.StateStore) server.StateStore { return ss12DoubleInvoke{inner} },
		"want exactly once", memoryStateFactory{})
}

// privateDir returns a directory the strict Linux profile accepts: owned by the test user, mode 0700, under a 0700 parent.
func privateDir(t testing.TB) string {
	t.Helper()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
