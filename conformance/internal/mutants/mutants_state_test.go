package mutants

// State-store (SS-*) mutants (test-only; see mutants_test.go for the shared
// harness and the reference factories).

import (
	"strings"
	"sync"
	"testing"

	kit "github.com/PHPCraftdream/mcp-jack/conformance"
	"github.com/PHPCraftdream/mcp-jack/server"
)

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

// ss5DropLaneKey models a lost commit targeting the SS-5 scenario shape:
// an update that adds any SS-5 lane key (kids prefixed "ss5-", currently
// ss5-a/b/c; an earlier probe used a single "ss5-kid" marker) is
// acknowledged but silently dropped; every other update is delegated
// faithfully (no other clause uses those keys).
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
		for _, k := range edit.Keys() {
			if strings.HasPrefix(k.Kid, "ss5-") { // mutant: every SS-5 key vanishes from the committed edit
				edit.RemoveKey(k.Kid)
			}
		}
		return nil
	})
}

func TestMutantSS5(t *testing.T) {
	stateMutant(t, "SS-5", func(inner server.StateStore) server.StateStore { return ss5DropLaneKey{inner} },
		"committed key \"ss5-a\" invisible via Lookup", memoryStateFactory{})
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
	// ONLY in the SS-9 scenario, detected by its unique pre-state seed key
	// name "ss9-alpha" in the edit. Every other edit (e.g. SS-8's concurrent
	// marker keys) reaches the callback unchanged, so the mutant is rejected
	// by SS-9's own reason, not by an earlier clause.
	return w.inner.Update(func(edit *server.StateEdit) error {
		triggered := false
		for _, k := range edit.Keys() {
			if k.Name == "ss9-alpha" {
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
		"callback edit !=", memoryStateFactory{})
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

// ss5ReversedView models a store whose multi-key View is returned in
// insertion order instead of sorted by kid — ONLY for the SS-5 lane's
// multi-key shape (all kids prefixed "ss5-"); every other View (and every
// Lookup) is delegated faithfully. The OLD probe verified SS-5 with a
// single-key View, where sortedness is unobservable, so this defect passed;
// the kit's multi-key SS-5 View with a strict sortedness check rejects it.
type ss5ReversedView struct{ inner server.StateStore }

func (w ss5ReversedView) laneKeys(view server.StateView) bool {
	for _, k := range view.Keys {
		if !strings.HasPrefix(k.Kid, "ss5-") {
			return false
		}
	}
	return len(view.Keys) > 1
}

func (w ss5ReversedView) View() server.StateView {
	v := w.inner.View()
	if w.laneKeys(v) { // mutant: the SS-5 multi-key view is returned unsorted
		for i, j := 0, len(v.Keys)-1; i < j; i, j = i+1, j-1 {
			v.Keys[i], v.Keys[j] = v.Keys[j], v.Keys[i]
		}
	}
	return v
}
func (w ss5ReversedView) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss5ReversedView) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss5ReversedView) Update(u server.StateUpdate) error { return w.inner.Update(u) }

func TestMutantSS5Reversed(t *testing.T) {
	stateMutant(t, "SS-5", func(inner server.StateStore) server.StateStore { return ss5ReversedView{inner} },
		"not strictly sorted by kid", memoryStateFactory{})
}

// ss8DuplicateOmitted models a View serialization bug that KEEPS the length
// but duplicates one concurrent SS-8 key and omits another — ONLY for the
// SS-8 lane shape (exactly 8 keys, all prefixed "ss8-kid-"). The OLD probe
// checked only len(view.Keys) == N, so a same-length view with a duplicated
// and a missing key passed; the kit's exact-set and strict-sortedness checks
// reject it.
type ss8DuplicateOmitted struct{ inner server.StateStore }

func (w ss8DuplicateOmitted) View() server.StateView {
	v := w.inner.View()
	lane := len(v.Keys) == 8
	for _, k := range v.Keys {
		if !strings.HasPrefix(k.Kid, "ss8-kid-") {
			lane = false
		}
	}
	if lane { // mutant: ss8-kid-7 omitted, ss8-kid-0 duplicated, length preserved
		v.Keys[len(v.Keys)-1] = v.Keys[0]
	}
	return v
}
func (w ss8DuplicateOmitted) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss8DuplicateOmitted) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss8DuplicateOmitted) Update(u server.StateUpdate) error { return w.inner.Update(u) }

func TestMutantSS8DuplicateOmitted(t *testing.T) {
	stateMutant(t, "SS-8", func(inner server.StateStore) server.StateStore { return ss8DuplicateOmitted{inner} },
		`missing "ss8-kid-7"`, memoryStateFactory{})
}

// ss9StripsPreState models a callback-seam bug: in the SS-9 scenario (the
// edit carries the seeded "ss9-alpha"-named key) the callback receives the
// seeded key IDs but with their metadata STRIPPED (bare RegistryEntry{Kid})
// and the seeded invites OMITTED; every other edit reaches the callback
// unchanged. The OLD probe compared only the callback's key-ID SET, so
// stripped metadata and omitted invites were invisible; the kit's logical
// full-metadata comparison of the callback edit against the committed
// pre-state rejects it.
type ss9StripsPreState struct{ inner server.StateStore }

func (w ss9StripsPreState) View() server.StateView { return w.inner.View() }
func (w ss9StripsPreState) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss9StripsPreState) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss9StripsPreState) Update(u server.StateUpdate) error {
	return w.inner.Update(func(edit *server.StateEdit) error {
		triggered := false
		for _, k := range edit.Keys() {
			if k.Name == "ss9-alpha" {
				triggered = true
			}
		}
		if triggered { // mutant: pre-state handed to the callback is stripped
			for _, k := range edit.Keys() {
				edit.PutKey(server.RegistryEntry{Kid: k.Kid})
			}
			for _, v := range edit.Invites() {
				edit.RemoveInvite(v.InviteID)
			}
		}
		return u(edit)
	})
}

func TestMutantSS9StripsPreState(t *testing.T) {
	stateMutant(t, "SS-9", func(inner server.StateStore) server.StateStore { return ss9StripsPreState{inner} },
		"callback edit !=", memoryStateFactory{})
}

// ss12RetryMutating models a store that re-runs a MUTATING update callback a
// second time (a commit-conflict retry) — ONLY on the SS-12 lane's
// "ss12-kid-" identities, so no other clause's callback invocation changes.
// The OLD probe counted invocations of a no-op (empty-edit) callback only,
// which a retrying store can keep at exactly one; the kit's concurrent
// MUTATING counters catch the second invocation.
type ss12RetryMutating struct{ inner server.StateStore }

func (w ss12RetryMutating) View() server.StateView { return w.inner.View() }
func (w ss12RetryMutating) Lookup(kid string) (server.RegistryEntry, bool) {
	return w.inner.Lookup(kid)
}
func (w ss12RetryMutating) LookupInvite(id string) (server.InviteRecord, bool) {
	return w.inner.LookupInvite(id)
}
func (w ss12RetryMutating) Update(u server.StateUpdate) error {
	return w.inner.Update(func(edit *server.StateEdit) error {
		if err := u(edit); err != nil {
			return err
		}
		for _, k := range edit.Keys() {
			if strings.HasPrefix(k.Kid, "ss12-kid-") { // mutant: mutating callback re-run
				_ = u(edit)
				break
			}
		}
		return nil
	})
}

func TestMutantSS12RetryMutating(t *testing.T) {
	stateMutant(t, "SS-12", func(inner server.StateStore) server.StateStore { return ss12RetryMutating{inner} },
		"a commit-conflict retry re-runs the callback", memoryStateFactory{})
}

// ss9ForgetsUse models a store with an own record type that has no room for
// used_by and used_at: a used invite comes back as an open one.
type ss9ForgetsUse struct{ server.StateStore }

func (w ss9ForgetsUse) Update(u server.StateUpdate) error {
	return w.StateStore.Update(func(edit *server.StateEdit) error {
		for _, v := range edit.Invites() {
			if v.UsedBy == "ss9-user" {
				v.UsedBy, v.UsedAt = "", nil
				edit.PutInvite(v)
			}
		}
		return u(edit)
	})
}

func TestMutantSS9ForgetsUse(t *testing.T) {
	stateMutant(t, "SS-9", func(inner server.StateStore) server.StateStore { return ss9ForgetsUse{inner} },
		"callback edit !=", memoryStateFactory{})
}
