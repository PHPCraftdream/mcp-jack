package mutants

// Test-only self-check suite for the public conformance kit, kept under
// internal/ so consumers cannot import the mutant code (test files only;
// nothing is shipped or built). It (a) runs every lane against public SDK reference implementations and
// requires zero clause failures, and (b) runs one distinct mutant per
// implemented clause and requires the kit to reject it with the target
// clause ID. NA-12 and the non-checkable CTS halves (CTS-5/7/8/9, CTS-6
// guard halves) are skipped by the kit itself, not mutant targets.

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	kit "github.com/PHPCraftdream/mcp-jack/conformance"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// ---------- harness ----------

// capturingTB swallows kit logging/failures so a mutant run can be scanned
// for its target clause ID without failing the outer test.
type capturingTB struct {
	testing.TB
	mu   sync.Mutex
	errs []string
}

func (c *capturingTB) Helper() {}

func (c *capturingTB) Logf(format string, args ...any) {}

func (c *capturingTB) Errorf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

func (c *capturingTB) Fatalf(format string, args ...any) {
	panic("conformance: fatal: " + fmt.Sprintf(format, args...))
}

// runKit executes one kit lane inside a subtest and returns the recorded
// clause-failure messages. Cleanup registered by the kit/factories is bound
// to the subtest via the embedded testing.TB.
func runKit(t *testing.T, label string, f kit.Factory, run func(testing.TB, kit.Factory, kit.SkipReport)) []string {
	t.Helper()
	var errs []string
	t.Run(label, func(t *testing.T) {
		cap := &capturingTB{TB: t}
		defer func() {
			if r := recover(); r != nil {
				errs = append(errs, fmt.Sprint("panic: ", r))
			}
		}()
		run(cap, f, func(string, string) {})
		cap.mu.Lock()
		defer cap.mu.Unlock()
		errs = append(errs, cap.errs...)
	})
	return errs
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

func hasErr(errs []string, clauseID string) bool {
	for _, e := range errs {
		if strings.HasPrefix(e, clauseID+":") {
			return true
		}
	}
	return false
}

func requireRejected(t *testing.T, errs []string, clauseID string) {
	t.Helper()
	if !hasErr(errs, clauseID) {
		t.Fatalf("mutant for %s was not rejected: errors=%v", clauseID, errs)
	}
}

func requireClean(t *testing.T, errs []string, what string) {
	t.Helper()
	if len(errs) != 0 {
		t.Fatalf("reference implementation failed %s: %v", what, errs)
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
// freshReopen makes reopen target a NEW path (NA-8).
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
	path := filepath.Join(t.TempDir(), "nonce.db")
	clock := newDurableClock() // fresh clock per store identity: no stale high-water
	f.initOnce(t, path, clock)
	dc := f.open(t, path, clock)
	if f.mutate != nil {
		dc.Store = f.mutate(dc.Store)
	}
	return dc
}

func (f *durableNonceFactory) NewReopenableDurableNonceStore(t testing.TB) *kit.Reopenable[kit.DurableNonceStoreCloser] {
	path := filepath.Join(t.TempDir(), "nonce.db")
	clock := newDurableClock() // one clock per path, reused across reopen (NA-9
	// sees the same backing clock before and after reopen)
	f.initOnce(t, path, clock) // the reopen path is initialized exactly once up front;
	// reopen never reinitializes, so persistence is actually exercised
	openMangled := func() kit.DurableNonceStoreCloser {
		dc := f.open(t, path, clock)
		if f.reopenMangle != nil {
			dc.Store = f.reopenMangle(dc.Store)
		}
		return dc
	}
	reopen := func() (kit.DurableNonceStoreCloser, error) {
		if f.freshReopen { // NA-8 mutant: brand-new path with its OWN fresh clock
			fresh := filepath.Join(t.TempDir(), "nonce-fresh.db")
			freshClock := newDurableClock()
			f.initOnce(t, fresh, freshClock)
			return f.open(t, fresh, freshClock), nil
		}
		return openMangled(), nil
	}
	return &kit.Reopenable[kit.DurableNonceStoreCloser]{
		Value:  openMangled(),
		Close:  func(c kit.DurableNonceStoreCloser) error { return closeHandle(c.Close) },
		Reopen: func(kit.DurableNonceStoreCloser) (kit.DurableNonceStoreCloser, error) { return reopen() },
	}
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
	state := f.openAt(t, filepath.Join(t.TempDir(), "trust.db"))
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
	path := filepath.Join(t.TempDir(), "trust.db")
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
	requireClean(t, runKit(t, "reference-memory", memoryStateFactory{}, kit.RunStateStore), "kit.RunStateStore (memory)")
}

func TestReferenceFileState(t *testing.T) {
	requireClean(t, runKit(t, "reference-file", fileStateFactory{}, kit.RunStateStore), "kit.RunStateStore (file, SS-10 reopen)")
}

func TestReferenceVolatileNonce(t *testing.T) {
	requireClean(t, runKit(t, "reference-volatile", volatileRefFactory{}, kit.RunNonceVolatileReference), "kit.RunNonceVolatileReference")
}

func TestReferenceDurableNonce(t *testing.T) {
	requireClean(t, runKit(t, "reference-durable", newDurableNonceFactory(), kit.RunNonceDurable), "kit.RunNonceDurable (durable.Store + kit.DurableClockSync, NA-8/NA-9 reopen)")
}

func TestReferenceTrustState(t *testing.T) {
	requireClean(t, runKit(t, "reference-trust", &trustFactory{}, kit.RunClientTrustState), "kit.RunClientTrustState (durable.TrustStore)")
}

// ---------- state mutants ----------

type stateMutantFactory struct {
	base        kit.Factory
	wrap        func(server.StateStore) server.StateStore
	freshReopen bool
}

func (f *stateMutantFactory) NewStateStore(t testing.TB) kit.StateStoreCloser {
	sc := f.base.NewStateStore(t)
	if f.wrap != nil {
		sc.Store = f.wrap(sc.Store)
	}
	return sc
}
func (f *stateMutantFactory) Now() func() int64 { return f.base.Now() }
func (f *stateMutantFactory) NewReopenableStateStore(t testing.TB) *kit.Reopenable[kit.StateStoreCloser] {
	if rp, ok := f.base.(kit.StateStoreReopenCap); ok && !f.freshReopen {
		return rp.NewReopenableStateStore(t)
	}
	// SS-10 mutant (and mutant fallback): reopen yields a brand-new, empty
	// store — committed state is lost.
	return &kit.Reopenable[kit.StateStoreCloser]{
		Value:  f.NewStateStore(t),
		Close:  func(kit.StateStoreCloser) error { return nil },
		Reopen: func(kit.StateStoreCloser) (kit.StateStoreCloser, error) { return f.base.NewStateStore(t), nil },
	}
}

func stateMutant(t *testing.T, id string, wrap func(server.StateStore) server.StateStore, base kit.Factory) {
	t.Helper()
	requireRejected(t, runKit(t, "mutant-"+id, &stateMutantFactory{base: base, wrap: wrap}, kit.RunStateStore), id)
}

func TestMutantSS1(t *testing.T) {
	stateMutant(t, "SS-1", func(inner server.StateStore) server.StateStore {
		_ = inner.Update(func(edit *server.StateEdit) error { edit.PutKey(server.RegistryEntry{Kid: "seeded"}); return nil })
		return inner
	}, memoryStateFactory{})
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
	stateMutant(t, "SS-2", func(inner server.StateStore) server.StateStore { return ss2LookupFound{inner} }, memoryStateFactory{})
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
	}, memoryStateFactory{})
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
	stateMutant(t, "SS-4", func(inner server.StateStore) server.StateStore { return ss4InviteConsumer{inner} }, memoryStateFactory{})
}

type ss5DropLastKey struct{ inner server.StateStore }

func (w ss5DropLastKey) View() server.StateView { return w.inner.View() }
func (w ss5DropLastKey) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss5DropLastKey) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss5DropLastKey) Update(u server.StateUpdate) error {
	err := w.inner.Update(u)
	if err == nil { // mutant: drops the last (greatest kid) committed key
		_ = w.inner.Update(func(edit *server.StateEdit) error {
			keys := edit.Keys()
			if len(keys) > 0 {
				edit.RemoveKey(keys[len(keys)-1].Kid)
			}
			return nil
		})
	}
	return err
}

func TestMutantSS5(t *testing.T) {
	stateMutant(t, "SS-5", func(inner server.StateStore) server.StateStore { return ss5DropLastKey{inner} }, memoryStateFactory{})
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
	stateMutant(t, "SS-6", func(inner server.StateStore) server.StateStore { return ss6CommitAnyway{inner} }, memoryStateFactory{})
}

// ss7ViewLeak returns the SAME StateView value on every call: the shared
// slice backing arrays make caller mutations visible — live references.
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
func (w *ss7ViewLeak) Update(u server.StateUpdate) error { return w.inner.Update(u) }

func TestMutantSS7(t *testing.T) {
	stateMutant(t, "SS-7", func(inner server.StateStore) server.StateStore {
		return &ss7ViewLeak{inner: inner}
	}, memoryStateFactory{})
}

type ss8DropAlternate struct {
	inner server.StateStore
	mu    sync.Mutex
	count int
}

func (w *ss8DropAlternate) View() server.StateView { return w.inner.View() }
func (w *ss8DropAlternate) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w *ss8DropAlternate) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w *ss8DropAlternate) Update(u server.StateUpdate) error {
	w.mu.Lock()
	w.count++
	drop := w.count%2 == 0
	w.mu.Unlock()
	if drop { // mutant: silently loses every second update
		return nil
	}
	return w.inner.Update(u)
}

func TestMutantSS8(t *testing.T) {
	stateMutant(t, "SS-8", func(inner server.StateStore) server.StateStore {
		return &ss8DropAlternate{inner: inner}
	}, memoryStateFactory{})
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
	// mutant: the callback's edit is stripped of the committed pre-state
	return w.inner.Update(func(edit *server.StateEdit) error {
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
	stateMutant(t, "SS-9", func(inner server.StateStore) server.StateStore { return ss9WipePreState{inner} }, memoryStateFactory{})
}

func TestMutantSS10(t *testing.T) {
	// Reopen onto a brand-new empty store: committed state lost.
	requireRejected(t, runKit(t, "mutant-SS-10", &stateMutantFactory{base: fileStateFactory{}, freshReopen: true}, kit.RunStateStore), "SS-10")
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
		_ = u(edit) // mutant: the callback runs twice per update
		return u(edit)
	})
}

func TestMutantSS12(t *testing.T) {
	stateMutant(t, "SS-12", func(inner server.StateStore) server.StateStore { return ss12DoubleInvoke{inner} }, memoryStateFactory{})
}

// ---------- volatile nonce mutants ----------

type volatileMutantFactory struct {
	base kit.Factory
	wrap func(kit.VolatileNonceRef) kit.VolatileNonceRef
}

func (f *volatileMutantFactory) NewStateStore(t testing.TB) kit.StateStoreCloser {
	return f.base.NewStateStore(t)
}
func (f *volatileMutantFactory) Now() func() int64 { return f.base.Now() }
func (f *volatileMutantFactory) NewVolatileNonceReference(t testing.TB) kit.VolatileNonceRef {
	return f.wrap(f.base.(kit.VolatileNonceCap).NewVolatileNonceReference(t))
}

// mutVolatile is a self-contained nonce store whose faulty behavior is
// selected per clause. Each flag is exactly one clause mutant.
type mutVolatile struct {
	mu           sync.Mutex
	seen         map[string]int64
	admits       map[string]int
	firstReplay  bool // NA-1: first use reported as replay
	replayFresh  bool // NA-2: replay reported as fresh
	exclusive    bool // NA-3: boundary compare now < retainUntil
	refresh      bool // NA-4: replay refreshes retention
	ignoreKid    bool // NA-5: key is nonce only (no kid scoping)
	doubleFresh  bool // NA-6: a duplicate concurrent admission also wins
	collideFresh bool // NA-7: colliding second identity also wins
	purgeAll     bool // NA-10: purge deletes live entries
	wallOnFresh  bool // NA-11: fresh path uses a wall clock
}

func newMutVolatile(flag string) *mutVolatile {
	m := &mutVolatile{seen: map[string]int64{}, admits: map[string]int{}}
	switch flag {
	case "NA-1":
		m.firstReplay = true
	case "NA-2":
		m.replayFresh = true
	case "NA-3":
		m.exclusive = true
	case "NA-4":
		m.refresh = true
	case "NA-5":
		m.ignoreKid = true
	case "NA-6":
		m.doubleFresh = true
	case "NA-7":
		m.collideFresh = true
	case "NA-10":
		m.purgeAll = true
	case "NA-11":
		m.wallOnFresh = true
	default:
		panic("unknown volatile mutant " + flag)
	}
	return m
}

func (m *mutVolatile) CheckAndRecord(kid, nonce string, now, retainUntil int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := nonce
	if !m.ignoreKid {
		key = kid + "\x00" + nonce
	}
	if m.firstReplay && m.admits[key] == 0 {
		m.admits[key]++
		return true, nil
	}
	if (m.doubleFresh || m.collideFresh) && m.admits[key] == 1 {
		// mutant: the second admission of the pair also wins
		m.admits[key]++
		return false, nil
	}
	if until, ok := m.seen[key]; ok {
		live := now <= until
		if m.exclusive {
			live = now < until
		}
		if live {
			if m.refresh {
				m.seen[key] = retainUntil
			}
			if m.replayFresh {
				return false, nil
			}
			m.admits[key]++
			return true, nil
		}
	}
	retain := retainUntil
	// NA-11 mutant: ONLY the dedicated NA-11 caller-clock scenario (kid ==
	// "NA-11") gets a deterministic wrong retention (now+60 instead of the
	// caller-supplied retainUntil), keeping the entry alive past its stated
	// window so the final expiration check fails NA-11; every other clause
	// scenario stays conforming and no OS clock is consulted.
	if m.wallOnFresh && kid == "NA-11" {
		retain = now + 60
	}
	m.seen[key] = retain
	m.admits[key]++
	return false, nil
}

func (m *mutVolatile) Purge(now int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	deleted := 0
	for key, until := range m.seen {
		if m.purgeAll || until < now {
			delete(m.seen, key)
			deleted++
		}
	}
	return deleted, nil
}

func volatileMutant(t *testing.T, clauseID string) {
	t.Helper()
	f := &volatileMutantFactory{base: volatileRefFactory{}, wrap: func(kit.VolatileNonceRef) kit.VolatileNonceRef {
		return newMutVolatile(clauseID)
	}}
	requireRejected(t, runKit(t, "mutant-"+clauseID, f, kit.RunNonceVolatileReference), clauseID)
}

func TestMutantNA1Volatile(t *testing.T)  { volatileMutant(t, "NA-1") }
func TestMutantNA2Volatile(t *testing.T)  { volatileMutant(t, "NA-2") }
func TestMutantNA3Volatile(t *testing.T)  { volatileMutant(t, "NA-3") }
func TestMutantNA4Volatile(t *testing.T)  { volatileMutant(t, "NA-4") }
func TestMutantNA5Volatile(t *testing.T)  { volatileMutant(t, "NA-5") }
func TestMutantNA6Volatile(t *testing.T)  { volatileMutant(t, "NA-6") }
func TestMutantNA7Volatile(t *testing.T)  { volatileMutant(t, "NA-7") }
func TestMutantNA10Volatile(t *testing.T) { volatileMutant(t, "NA-10") }
func TestMutantNA11Volatile(t *testing.T) { volatileMutant(t, "NA-11") }
