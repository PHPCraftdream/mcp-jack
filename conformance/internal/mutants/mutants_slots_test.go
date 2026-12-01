package mutants

// Durable nonce and ClientTrustState mutants (test-only; see mutants_test.go
// for the shared harness and the reference factories).

import (
	"errors"
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	kit "github.com/PHPCraftdream/mcp-jack/conformance"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/rotation"
	"github.com/PHPCraftdream/mcp-jack/server"
)

func replayErr() *jack.Error {
	return &jack.Error{HTTPStatus: 401, Code: jack.CodeReplayedNonce, Message: "durable admission refused"}
}

func isReplayErr(err *jack.Error) bool {
	return err != nil && err.HTTPStatus == 401 && err.Code == jack.CodeReplayedNonce
}

func requestKey(req server.NonceAdmission) string { return req.KID + "\x00" + req.Nonce }

// dFirstReplay: NA-1 — the first, fresh use is reported as a replay.
type dFirstReplay struct{ inner server.DurableNonceStore }

func (w dFirstReplay) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil {
		if lease != nil {
			lease.Release()
		}
		return server.NonceReceipt{}, nil, replayErr()
	}
	return receipt, lease, err
}
func (w dFirstReplay) Fence() { w.inner.Fence() }

// dReplayFresh: NA-2 — a replay is reported as a fresh (fabricated) accept.
type dReplayFresh struct{ inner server.DurableNonceStore }

func (w dReplayFresh) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if isReplayErr(err) {
		return server.NonceReceipt{}, nil, nil
	}
	return receipt, lease, err
}
func (w dReplayFresh) Fence() { w.inner.Fence() }

// dExclusiveBoundary: NA-3 — boundary compare becomes exclusive by shifting
// a sample at exactly retainUntil past the boundary.
type dExclusiveBoundary struct{ inner server.DurableNonceStore }

func (w dExclusiveBoundary) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.Now != nil && req.Now() == req.Timestamp+req.Window {
		sample := req.Now()
		req.Now = func() int64 { return sample + 1 }
	}
	return w.inner.Reserve(req)
}
func (w dExclusiveBoundary) Fence() { w.inner.Fence() }

// dRetentionRefresh: NA-4 — a replay refreshes retention: the wrapper keeps
// its own refreshed deadline and refuses (fabricated replay) past the
// original retainUntil.
type dRetentionRefresh struct {
	inner  server.DurableNonceStore
	mu     sync.Mutex
	wanted map[string]int64
}

func (w *dRetentionRefresh) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	key := requestKey(req)
	sample := int64(0)
	if req.Now != nil {
		sample = req.Now()
	}
	w.mu.Lock()
	deadline, ok := w.wanted[key]
	w.mu.Unlock()
	if ok && sample <= deadline {
		return server.NonceReceipt{}, nil, replayErr()
	}
	receipt, lease, err := w.inner.Reserve(req)
	if isReplayErr(err) && req.Now != nil {
		w.mu.Lock()
		w.wanted[key] = sample + req.Window
		w.mu.Unlock()
	}
	return receipt, lease, err
}
func (w *dRetentionRefresh) Fence() { w.inner.Fence() }

// dKidScopeOff: NA-5 — every kid is remapped to one shared kid.
type dKidScopeOff struct{ inner server.DurableNonceStore }

func (w dKidScopeOff) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	req.KID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	return w.inner.Reserve(req)
}
func (w dKidScopeOff) Fence() { w.inner.Fence() }

// dConcurrentBothWin: NA-6 — the second attempt of a pair is fabricated as
// accepted without a commit.
type dConcurrentBothWin struct {
	inner server.DurableNonceStore
	mu    sync.Mutex
	count map[string]int
}

func (w *dConcurrentBothWin) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	key := requestKey(req)
	w.mu.Lock()
	w.count[key]++
	second := w.count[key] == 2
	w.mu.Unlock()
	if second {
		return server.NonceReceipt{}, nil, nil
	}
	return w.inner.Reserve(req)
}
func (w *dConcurrentBothWin) Fence() { w.inner.Fence() }

// dCollisionAllowed: NA-7 — a colliding request identity is accepted.
type dCollisionAllowed struct{ inner server.DurableNonceStore }

func (w dCollisionAllowed) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if err != nil && err.HTTPStatus == 401 {
		return server.NonceReceipt{}, nil, nil
	}
	return receipt, lease, err
}
func (w dCollisionAllowed) Fence() { w.inner.Fence() }

// dEvictLive: NA-10 — the live reservation stops being refused (evicted).
type dEvictLive struct {
	inner  server.DurableNonceStore
	mu     sync.Mutex
	evict  string
	hasKey bool
}

func (w *dEvictLive) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	key := requestKey(req)
	w.mu.Lock()
	known := w.hasKey && w.evict == key
	w.mu.Unlock()
	if known { // mutant: live reservation treated as gone
		return server.NonceReceipt{}, nil, nil
	}
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil {
		w.mu.Lock()
		if !w.hasKey {
			w.hasKey, w.evict = true, key
		}
		w.mu.Unlock()
	}
	return receipt, lease, err
}
func (w *dEvictLive) Fence() { w.inner.Fence() }

// dWallClock: NA-11 — conforming on every forward-decided request; ONLY on
// a strictly backward caller-supplied sample (the kit's dedicated NA-11
// backward-sample oracle) does it feed the store a different, deterministic
// supplied-derived sample (sample+1) instead of the caller's, so the store
// no longer sees the backward step and answers replay/fresh instead of
// failing closed with clock_unsafe. NA-11 is the detecting clause.
type dWallClock struct {
	inner server.DurableNonceStore
	mu    sync.Mutex
	prev  int64
	has   bool
}

func (w *dWallClock) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.Now != nil {
		sample := req.Now()
		w.mu.Lock()
		backward := w.has && sample < w.prev
		w.prev, w.has = sample, true
		w.mu.Unlock()
		if backward { // mutant: hides the backward sample behind sample+1
			req.Now = func() int64 { return sample + 1 }
		}
	}
	return w.inner.Reserve(req)
}
func (w *dWallClock) Fence() { w.inner.Fence() }

// dResetHighWater: NA-9 — models a store that LOST/RESET its persisted
// clock high-water at reopen: the caller's backward sample (Now below the
// high-water established before reopen) is no longer fenced as
// "503 clock_unsafe"; instead it falls through to the replay lookup and is
// answered as "401 replayed_nonce". The wrapper tracks the max caller
// sample it has seen (all from request Now — never a wall clock) purely to
// recognize the NA-9 backward sample; the NA-9 oracle must reject this with
// an "NA-9:" failure.
type dResetHighWater struct {
	inner server.DurableNonceStore
	mu    sync.Mutex
	high  int64
	has   bool
}

func (w *dResetHighWater) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.Now != nil {
		sample := req.Now()
		w.mu.Lock()
		if !w.has || sample > w.high {
			w.high, w.has = sample, true
		}
		backward := w.has && sample < w.high
		w.mu.Unlock()
		if backward { // mutant: reset high-water — backward sample not fenced
			return server.NonceReceipt{}, nil, replayErr()
		}
	}
	return w.inner.Reserve(req)
}
func (w *dResetHighWater) Fence() { w.inner.Fence() }

func durableMutant(t *testing.T, clauseID string, f *durableNonceFactory) {
	t.Helper()
	requireRejected(t, runKit(t, "mutant-"+clauseID, f, kit.RunNonceDurable), clauseID)
}

func TestMutantNA1Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dFirstReplay{next} }
	durableMutant(t, "NA-1", f)
}

func TestMutantNA2Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dReplayFresh{next} }
	durableMutant(t, "NA-2", f)
}

func TestMutantNA3Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dExclusiveBoundary{next} }
	durableMutant(t, "NA-3", f)
}

func TestMutantNA4Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dRetentionRefresh{inner: next, wanted: map[string]int64{}}
	}
	durableMutant(t, "NA-4", f)
}

func TestMutantNA5Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dKidScopeOff{next} }
	durableMutant(t, "NA-5", f)
}

func TestMutantNA6Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dConcurrentBothWin{inner: next, count: map[string]int{}}
	}
	durableMutant(t, "NA-6", f)
}

func TestMutantNA7Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dCollisionAllowed{next} }
	durableMutant(t, "NA-7", f)
}

func TestMutantNA8Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.freshReopen = true // reopen forgets the committed pair (new path)
	durableMutant(t, "NA-8", f)
}

func TestMutantNA9Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.reopenMangle = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dResetHighWater{inner: next}
	}
	durableMutant(t, "NA-9", f)
}

func TestMutantNA10Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dEvictLive{inner: next}
	}
	durableMutant(t, "NA-10", f)
}

func TestMutantNA11Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return &dWallClock{inner: next} }
	durableMutant(t, "NA-11", f)
}

// ---------- CTS mutants ----------

func ctsMutant(t *testing.T, clauseID string, f *trustFactory) {
	t.Helper()
	requireRejected(t, runKit(t, "mutant-"+clauseID, f, kit.RunClientTrustState), clauseID)
}

// casAcceptRefusal: CTS-1 — a prefix violation is accepted (fabricated
// success instead of the store's refusal).
type casAcceptRefusal struct {
	inner rotationclient.ClientTrustState
}

func (w casAcceptRefusal) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w casAcceptRefusal) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w casAcceptRefusal) RawClock() (int64, error) { return w.inner.RawClock() }
func (w casAcceptRefusal) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	_ = w.inner.CompareAndSwap(e, d, c)
	return nil // mutant: prefix violation accepted
}

func TestMutantCTS1(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return casAcceptRefusal{next}
	}}
	ctsMutant(t, "CTS-1", f)
}

// casSkipPreconditions: CTS-2 — CAS precondition checks are skipped
// (fabricated success regardless of refusals).
type casSkipPreconditions struct {
	inner rotationclient.ClientTrustState
}

func (w casSkipPreconditions) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w casSkipPreconditions) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w casSkipPreconditions) RawClock() (int64, error) { return w.inner.RawClock() }
func (w casSkipPreconditions) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	_ = w.inner.CompareAndSwap(e, d, c)
	return nil // mutant: preconditions skipped
}

func TestMutantCTS2(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return casSkipPreconditions{next}
	}}
	ctsMutant(t, "CTS-2", f)
}

// casDoubleCommit: CTS-3 — a second concurrent CAS on the same expected is
// fabricated as accepted (commit happens "twice").
type casDoubleCommit struct {
	inner rotationclient.ClientTrustState
	mu    sync.Mutex
	faked map[uint64]int
}

func (w *casDoubleCommit) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w *casDoubleCommit) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w *casDoubleCommit) RawClock() (int64, error) { return w.inner.RawClock() }
func (w *casDoubleCommit) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	err := w.inner.CompareAndSwap(e, d, c)
	if err != nil {
		w.mu.Lock()
		w.faked[d.Revision]++
		n := w.faked[d.Revision]
		w.mu.Unlock()
		if n == 1 { // mutant: one extra fake commit
			return nil
		}
	}
	return err
}

func TestMutantCTS3(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return &casDoubleCommit{inner: next, faked: map[uint64]int{}}
	}}
	ctsMutant(t, "CTS-3", f)
}

// snapshotHider: CTS-4 — a committed CAS stays invisible to Snapshot.
type snapshotHider struct {
	inner  rotationclient.ClientTrustState
	mu     sync.Mutex
	cached rotation.TrustSnapshot
	guard  rotation.ClockTuple
	has    bool
	hidden bool
}

func (w *snapshotHider) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	w.mu.Lock()
	hidden, snap, guard, has := w.hidden, w.cached, w.guard, w.has
	w.mu.Unlock()
	if hidden && has { // mutant: committed state invisible
		return snap, guard, nil
	}
	snapshot, g, err := w.inner.Snapshot()
	if err == nil {
		w.mu.Lock()
		w.cached, w.guard, w.has = snapshot, g, true
		w.mu.Unlock()
	}
	return snapshot, g, err
}
func (w *snapshotHider) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w *snapshotHider) RawClock() (int64, error) { return w.inner.RawClock() }
func (w *snapshotHider) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	err := w.inner.CompareAndSwap(e, d, c)
	if err == nil {
		w.mu.Lock()
		w.hidden = true
		w.mu.Unlock()
	}
	return err
}

func TestMutantCTS4(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return &snapshotHider{inner: next}
	}}
	ctsMutant(t, "CTS-4", f)
}

// clockSwallow: CTS-6 — CheckSnapshotClock never reports a snapshot
// mismatch (compare result swallowed).
type clockSwallow struct {
	inner rotationclient.ClientTrustState
}

func (w clockSwallow) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w clockSwallow) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	tuple, err := w.inner.CheckSnapshotClock(e)
	if err != nil { // mutant: mismatch swallowed
		return rotation.ClockTuple{}, nil
	}
	return tuple, err
}
func (w clockSwallow) RawClock() (int64, error) { return w.inner.RawClock() }
func (w clockSwallow) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	return w.inner.CompareAndSwap(e, d, c)
}

func TestMutantCTS6(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return clockSwallow{next}
	}}
	ctsMutant(t, "CTS-6", f)
}

// brokenReopenSnapshot: CTS-10 — reopened handle loses guard state
// (Snapshot fails closed).
type brokenReopenSnapshot struct {
	inner rotationclient.ClientTrustState
}

func (w brokenReopenSnapshot) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return rotation.TrustSnapshot{}, rotation.ClockTuple{}, errors.New("rotation_state_unknown")
}
func (w brokenReopenSnapshot) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w brokenReopenSnapshot) RawClock() (int64, error) { return w.inner.RawClock() }
func (w brokenReopenSnapshot) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	return w.inner.CompareAndSwap(e, d, c)
}

// closeStore exposes the closable raw store through the mutant wrapper so
// kit.Reopenable.Close never panics on a type assertion (see unwrapTrustState).
func (w brokenReopenSnapshot) closeStore() *durable.TrustStore {
	return w.inner.(*durable.TrustStore)
}

func TestMutantCTS10(t *testing.T) {
	f := &trustFactory{reopenMangle: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return brokenReopenSnapshot{next}
	}}
	ctsMutant(t, "CTS-10", f)
}
