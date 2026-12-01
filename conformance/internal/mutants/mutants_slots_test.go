package mutants

// Durable nonce and ClientTrustState mutants (test-only; see mutants_test.go
// for the shared harness and the reference factories).

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	kit "github.com/PHPCraftdream/mcp-jack/conformance"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/rotation"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// localKitBytes mirrors the kit's unexported kitBytes derivation exactly
// (test-only duplication) so durable mutants can recognize the lane's
// fixture KIDs: laneKID(seed) == kit's kitB64(seed, 32).
func localKitBytes(seed uint64, n int) []byte {
	out := make([]byte, n)
	var x = seed
	for i := range out {
		x = x*6364136223846793005 + 1442695040888963407
		out[i] = byte(x >> 33)
	}
	return out
}

func laneKID(seed uint64) string { return jack.EncodeBase64URL(localKitBytes(seed, 32)) }

// laneNonce matches the kit's Nonce field: kitB64(seed+1, 16).
func laneNonce(seed uint64) string { return jack.EncodeBase64URL(localKitBytes(seed, 16)) }

func replayErr() *jack.Error {
	return &jack.Error{HTTPStatus: 401, Code: jack.CodeReplayedNonce, Message: "durable admission refused"}
}

func isReplayErr(err *jack.Error) bool {
	return err != nil && err.HTTPStatus == 401 && err.Code == jack.CodeReplayedNonce
}

func requestKey(req server.NonceAdmission) string { return req.KID + "\x00" + req.Nonce }

// dFirstReplay: NA-1 — the first, fresh use of the NA-1 lane identity is
// reported as a replay. The KID gate keeps every other clause's store
// faithful (the lane wraps each clause's fresh store with the same mutant).
type dFirstReplay struct{ inner server.DurableNonceStore }

func (w dFirstReplay) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil && req.KID == laneKID(1000) { // mutant: NA-1 lane only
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
	if isReplayErr(err) && req.KID == laneKID(2000) { // mutant: NA-2 lane only
		return server.NonceReceipt{}, nil, nil
	}
	return receipt, lease, err
}
func (w dReplayFresh) Fence() { w.inner.Fence() }

// dExclusiveBoundary: NA-3 — inclusivity mutant, target-only: at the NA-3
// fixture's EXACT boundary sample (Now == Timestamp+Window, the live-replay
// decision point) the reservation is fabricated as accepted (zero receipt,
// nil lease, nil error), modeling an exclusive boundary compare that wrongly
// treats the still-live replay as fresh. Shifting the caller sample instead
// would trip the store's timestamp-window check (timestamp_out_of_window),
// not the replay oracle. Every other request — including the boundary
// samples of other clauses — is delegated faithfully.
type dExclusiveBoundary struct{ inner server.DurableNonceStore }

func (w dExclusiveBoundary) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.Now != nil && req.KID == laneKID(3000) && req.Now() == req.Timestamp+req.Window {
		// mutant: live replay at the exact boundary accepted (exclusive compare)
		return server.NonceReceipt{}, nil, nil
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
	if ok && sample <= deadline && req.KID == laneKID(4000) { // mutant: NA-4 lane only
		return server.NonceReceipt{}, nil, replayErr()
	}
	receipt, lease, err := w.inner.Reserve(req)
	if isReplayErr(err) && req.Now != nil && req.KID == laneKID(4000) {
		w.mu.Lock()
		w.wanted[key] = sample + req.Window
		w.mu.Unlock()
	}
	return receipt, lease, err
}
func (w *dRetentionRefresh) Fence() { w.inner.Fence() }

// dKidScopeOff: NA-5 — ONLY the second NA-5 fixture request (KID 5100) is
// remapped onto the first fixture's pair identity (KID 5000 + its nonce),
// making the same admission an actual (kid, nonce) pair replay; reserveOK
// then fails NA-5 with "Reserve refused (401 replayed_nonce)". The first
// fixture request (KID 5000) and every other clause identity are untouched.
type dKidScopeOff struct{ inner server.DurableNonceStore }

func (w dKidScopeOff) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.KID == laneKID(5100) { // mutant: NA-5 second fixture only
		req.KID = laneKID(5000)
		req.Nonce = laneNonce(5001) // first fixture's nonce (kit seed 5000 → nonce seed 5001): a true pair replay
	}
	return w.inner.Reserve(req)
}
func (w dKidScopeOff) Fence() { w.inner.Fence() }

// dConcurrentBothWin: NA-6 — the second attempt of a pair is fabricated as
// accepted without a commit.
// dConcurrentBothWin: NA-6 — the second concurrent attempt of the NA-6
// fixture pair is fabricated as accepted without a commit. Every other
// KID (including other clauses' repeated pairs) delegates untouched, so
// the mutant is rejected only at NA-6 with "concurrent same-pair reserve:
// accepted=2 replayed=0 other=0; want 1/1/0".
type dConcurrentBothWin struct {
	inner server.DurableNonceStore
	mu    sync.Mutex
	count map[string]int
}

func (w *dConcurrentBothWin) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.KID != laneKID(6000) { // mutant: NA-6 lane fixture only
		return w.inner.Reserve(req)
	}
	key := requestKey(req)
	w.mu.Lock()
	w.count[key]++
	second := w.count[key] == 2
	w.mu.Unlock()
	if second { // mutant: the second attempt of the NA-6 pair also wins
		return server.NonceReceipt{}, nil, nil
	}
	return w.inner.Reserve(req)
}
func (w *dConcurrentBothWin) Fence() { w.inner.Fence() }

// dCollisionAllowed: NA-7 — a colliding request identity is accepted.
type dCollisionAllowed struct{ inner server.DurableNonceStore }

func (w dCollisionAllowed) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if err != nil && err.HTTPStatus == 401 && req.KID == laneKID(7000) { // mutant: NA-7 lane only
		return server.NonceReceipt{}, nil, nil
	}
	return receipt, lease, err
}
func (w dCollisionAllowed) Fence() { w.inner.Fence() }

// dEvictLive: NA-10 — the NA-10 fixture's live reservation stops being
// refused (evicted). All tracking and fake acceptance are gated to the
// NA-10 fixture KID; every other KID reaches inner unchanged, so the
// mutant is rejected only at NA-10 with "Reserve accepted a replayed pair".
type dEvictLive struct {
	inner  server.DurableNonceStore
	mu     sync.Mutex
	evict  string
	hasKey bool
}

func (w *dEvictLive) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.KID != laneKID(9000) { // mutant: NA-10 lane fixture only
		return w.inner.Reserve(req)
	}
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

// resetHighWaterProxy: NA-9 — a test-only public-interface proxy modeling a
// REOPENED store that preserved its committed replay records but LOST its
// persisted clock high-water (per-handle clock state reset to 0 at reopen).
// It delegates every fresh Reserve to the real backing store (receipts,
// leases, validation and persistence stay the reference behavior) and
// answers replay lookups itself from the (kid, nonce) -> RetainUntil pairs
// observed being committed through the shared handle chain. Its high-water
// starts at 0 per handle and advances ONLY on committed fresh reserves —
// never on replays, matching the durable contract that a replay does not
// advance the clock. The proxy's own 503 clock_unsafe branch enforces the
// post-reopen fence for backward samples the model has not accepted yet
// (not exercised by the lane; included for model completeness).
//
// What the NA-9 oracle can and cannot prove through this proxy: it proves
// the kit rejects a reopened store whose high-water fencing is gone — the
// backward Timestamp=Now=base-1 sample is accepted and answered
// 401 replayed_nonce from the preserved records instead of failing closed
// with 503 clock_unsafe. It cannot prove anything about bolt-level
// persistence internals: the record-preservation side is emulated from
// observed commits at the public seam, not read from the backing file (no
// SDK internals are touched).
type resetHighWaterProxy struct {
	inner  server.DurableNonceStore
	shared *resetShared
	mu     sync.Mutex
	high   int64 // per-handle: 0 at reopen — the modeled lost high-water
}

type resetShared struct {
	mu    sync.Mutex
	pairs map[string]int64
}

func (w *resetHighWaterProxy) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	sample := int64(0)
	if req.Now != nil {
		sample = req.Now()
	}
	w.mu.Lock()
	high := w.high
	w.mu.Unlock()
	if sample < high {
		return server.NonceReceipt{}, nil, &jack.Error{HTTPStatus: 503, Code: "clock_unsafe", Message: "clock sample behind the post-reopen high-water"}
	}
	key := requestKey(req)
	w.shared.mu.Lock()
	until, known := w.shared.pairs[key]
	w.shared.mu.Unlock()
	if known && sample <= until {
		// Mutant: reset high-water — the backward sample is not fenced; the
		// preserved replay records answer instead. No high-water advance.
		return server.NonceReceipt{}, nil, replayErr()
	}
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil {
		w.shared.mu.Lock()
		w.shared.pairs[key] = receipt.RetainUntil
		w.shared.mu.Unlock()
		w.mu.Lock()
		if sample > w.high {
			w.high = sample
		}
		w.mu.Unlock()
	}
	return receipt, lease, err
}
func (w *resetHighWaterProxy) Fence() { w.inner.Fence() }

func durableMutant(t *testing.T, clauseID, wantReason string, f *durableNonceFactory) {
	t.Helper()
	requireRejected(t, runKit(t, "mutant-"+clauseID, f, kit.RunNonceDurable), clauseID, wantReason)
}

func TestMutantNA1Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dFirstReplay{next} }
	durableMutant(t, "NA-1", "Reserve refused (401 replayed_nonce)", f)
}

func TestMutantNA2Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dReplayFresh{next} }
	durableMutant(t, "NA-2", "Reserve accepted a replayed pair", f)
}

func TestMutantNA3Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dExclusiveBoundary{next} }
	durableMutant(t, "NA-3", "Reserve accepted a replayed pair", f)
}

func TestMutantNA4Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dRetentionRefresh{inner: next, wanted: map[string]int64{}}
	}
	durableMutant(t, "NA-4", "retention was extended", f)
}

func TestMutantNA5Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dKidScopeOff{next} }
	durableMutant(t, "NA-5", "Reserve refused (401 replayed_nonce)", f)
}

func TestMutantNA6Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dConcurrentBothWin{inner: next, count: map[string]int{}}
	}
	durableMutant(t, "NA-6", "want 1/1/0", f)
}

func TestMutantNA7Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dCollisionAllowed{next} }
	durableMutant(t, "NA-7", "a colliding request identity also reserved", f)
}

func TestMutantNA8Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.freshReopen = true // reopen forgets the committed pair (new path)
	durableMutant(t, "NA-8", "Reserve accepted a replayed pair", f)
}

func TestMutantNA9Durable(t *testing.T) {
	f := newDurableNonceFactory()
	shared := &resetShared{pairs: map[string]int64{}}
	f.reopenMangle = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &resetHighWaterProxy{inner: next, shared: shared}
	}
	durableMutant(t, "NA-9", "want 503 clock_unsafe", f)
}

// commitCountProxy: NA-9 write observer for the reopen fixture — counts only
// SUCCESSFUL durable Reserve commits (err == nil) at the public
// DurableNonceStore seam.
//
// Counting limitation: refused Reserve calls may still perform backend write
// transactions internally (the reference durable.Store opens a bolt tx even
// to answer a replay lookup). Those transactions are not observable through
// the public DurableNonceStore interface, so this observer proves "no new
// committed write", not "no backend transaction at all"; the kit's NA-9
// no-new-write oracle is asserted at exactly this public-boundary level.
type commitCountProxy struct {
	inner server.DurableNonceStore
	c     *writeCounter
}

func (w commitCountProxy) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil { // committed fresh reserve: a real write at the public boundary
		w.c.add()
	}
	return receipt, lease, err
}
func (w commitCountProxy) Fence() { w.inner.Fence() }

// TestReferenceDurableNonceWriteObserver: the reference durable lane with the
// NA-9 no-new-write half ENABLED — the observer counts committed reserves and
// the same-base replay writes none, so NA-9 fully executes and the expected
// skip set drops NA-9 (NA-12 stays skipped: no fault-injection seam).
func TestReferenceDurableNonceWriteObserver(t *testing.T) {
	f := newDurableNonceFactory()
	f.writeCount = &writeCounter{}
	requireClean(t, runKit(t, "reference-durable-observer", f, kit.RunNonceDurable),
		"kit.RunNonceDurable (durable reference with NA-9 write observer; NA-9 no-new-write half executes, not skipped)",
		"nonce-durable", execDurableNonce, []string{"NA-12"})
}

// replayWritesProxy: NA-9 no-write mutant — the same-base replay of the
// original NA-8 fixture pair still returns the backend's genuine
// 401 replayed_nonce (it delegates untouched), but the shared observer counts
// one write for that call, modeling a replay check that performs a new
// write. The backend refuses normally, so NA-8 still passes and the kit's
// NA-9 write half is the detecting clause ("replay check performed 1 new
// write(s)"). Gated to the NA-8/NA-9 fixture KID so every other lane is
// unaffected.
type replayWritesProxy struct {
	inner server.DurableNonceStore
	c     *writeCounter
}

func (w *replayWritesProxy) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.KID == laneKID(8000) { // NA-8/NA-9 fixture pair only
		w.c.add()
	}
	return w.inner.Reserve(req)
}
func (w *replayWritesProxy) Fence() { w.inner.Fence() }

// TestMutantNA9NoWriteDurable: the NA-9 no-new-write mutant is rejected
// specifically by the no-new-write half's stable reason; the replayRefused
// anchor still passes, so the counted delta is exactly the mutant's one
// fabricated write.
func TestMutantNA9NoWriteDurable(t *testing.T) {
	f := newDurableNonceFactory()
	c := &writeCounter{}
	f.writeCount = c
	f.reopenMangle = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &replayWritesProxy{inner: next, c: c}
	}
	durableMutant(t, "NA-9", "replay check performed 1 new write(s)", f)
}

func TestMutantNA10Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dEvictLive{inner: next}
	}
	durableMutant(t, "NA-10", "Reserve accepted a replayed pair", f)
}

func TestMutantNA11Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return &dWallClock{inner: next} }
	durableMutant(t, "NA-11", "want 503 clock_unsafe", f)
}

// ---------- CTS mutants ----------

func ctsMutant(t *testing.T, clauseID, wantReason string, f *trustFactory) {
	t.Helper()
	requireRejected(t, runKit(t, "mutant-"+clauseID, f, kit.RunClientTrustState), clauseID, wantReason)
}

// nonPrefixShape reports a desired snapshot whose records are LONGER than
// expected's but diverge inside the shared prefix — the add/delete/reorder
// branch of the prefix comparison (the kit's CTS-1 non-prefix oracle shape:
// a valid, longer alternate chain).
func nonPrefixShape(e, d rotation.TrustSnapshot) bool {
	if len(e.Records) == 0 || len(d.Records) <= len(e.Records) {
		return false // empty-expected and shorter/equal desired are other branches
	}
	for i := range e.Records {
		if d.Records[i] != e.Records[i] {
			return true
		}
	}
	return false
}

// casAcceptNonPrefix: CTS-1 — the exact-prefix check is broken ONLY on the
// non-prefix branch: a CAS the store refused whose desired records diverge
// from expected's inside a longer shared-prefix shape is fabricated as
// accepted. Every other CAS — valid strict extensions, the stale-expected
// re-CAS (empty expected), equal-length mismatches — is delegated faithfully.
type casAcceptNonPrefix struct {
	inner rotationclient.ClientTrustState
}

func (w casAcceptNonPrefix) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w casAcceptNonPrefix) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w casAcceptNonPrefix) RawClock() (int64, error) { return w.inner.RawClock() }
func (w casAcceptNonPrefix) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	err := w.inner.CompareAndSwap(e, d, c)
	if err != nil && nonPrefixShape(e, d) { // mutant: non-prefix desired accepted
		return nil
	}
	return err
}

func TestMutantCTS1(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return casAcceptNonPrefix{next}
	}}
	ctsMutant(t, "CTS-1", "want *rotation.Error coded rotation_state_changed", f)
}

// preconditionShape reports the CAS precondition violations observable
// through the public seam: next-revision (exactly +1), desired clock must
// equal the supplied clock, no fenced desired, and
// TrustClockCompatible(expected, supplied clock).
func preconditionShape(e, d rotation.TrustSnapshot, c rotation.ClockTuple) bool {
	return d.Revision != e.Revision+1 ||
		d.Fenced ||
		d.Clock != c ||
		c.HighWater < e.Clock.HighWater
}

// casSkipPreconditions: CTS-2 — ONLY the observable CAS preconditions are
// bypassed: a refusal (rotation_state_changed) whose arguments match a
// precondition shape is fabricated as accepted; every other check
// (prefix/byte/stored-snapshot) is preserved by delegating the CAS. In the
// kit's CTS-2 scenarios the desired snapshot is a valid strict extension,
// so the flipped refusals are exactly the precondition ones.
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
	err := w.inner.CompareAndSwap(e, d, c)
	var re *rotation.Error
	if err != nil && errors.As(err, &re) && re.Code == "rotation_state_changed" && preconditionShape(e, d, c) {
		return nil // mutant: precondition refusal flipped to accept
	}
	return err
}

func TestMutantCTS2(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return casSkipPreconditions{next}
	}}
	ctsMutant(t, "CTS-2", "want *rotation.Error coded rotation_state_changed", f)
}

// casDoubleCommit: CTS-3 — a RETRIED byte-identical CAS (same expected,
// desired and clock tuple, previously refused rotation_state_changed) is
// fabricated as accepted from the second retry on, modeling a lost
// exactly-once commit. Unique CAS calls — every other clause's — are
// delegated faithfully.
type casDoubleCommit struct {
	inner   rotationclient.ClientTrustState
	mu      sync.Mutex
	refused map[string]int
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
		key := fmt.Sprintf("%v|%v|%v", e, d, c)
		w.mu.Lock()
		w.refused[key]++
		n := w.refused[key]
		w.mu.Unlock()
		if n >= 2 { // mutant: a retried identical CAS is accepted
			return nil
		}
	}
	return err
}

func TestMutantCTS3(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return &casDoubleCommit{inner: next, refused: map[string]int{}}
	}}
	ctsMutant(t, "CTS-3", "concurrent CAS", f)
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
	ctsMutant(t, "CTS-4", "Snapshot does not show the committed CAS", f)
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
	ctsMutant(t, "CTS-6", "want rotation_state_changed", f)
}

// casEqualSampleRevisionBump: CTS-7 — the equal-high-water no-revision half:
// CheckSnapshotClock at an unchanged sample bumps the returned guard
// revision instead of returning the pre-call tuple exactly. To keep every
// other clause's store faithful, the bump fires only on an instance that
// served TWO OR MORE Snapshot calls before its CheckSnapshotClock: the
// CTS-7 clause is the only one with that shape (CTS-6's instance serves
// exactly one Snapshot before its first CheckSnapshotClock; CTS-1/CTS-4
// call Snapshot twice but never CheckSnapshotClock; CTS-10's initial handle
// never CheckSnapshotClocks). CTS-5/8/9 remain kit-reported skips.
type casEqualSampleRevisionBump struct {
	inner rotationclient.ClientTrustState
	mu    sync.Mutex
	snaps int
}

func (w *casEqualSampleRevisionBump) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	w.mu.Lock()
	w.snaps++
	w.mu.Unlock()
	return w.inner.Snapshot()
}
func (w *casEqualSampleRevisionBump) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	tuple, err := w.inner.CheckSnapshotClock(e)
	w.mu.Lock()
	bump := w.snaps >= 2
	w.mu.Unlock()
	if err == nil && bump { // mutant: equal-sample guard revision bumped
		tuple.Revision++
	}
	return tuple, err
}
func (w *casEqualSampleRevisionBump) RawClock() (int64, error) { return w.inner.RawClock() }
func (w *casEqualSampleRevisionBump) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	return w.inner.CompareAndSwap(e, d, c)
}

func TestMutantCTS7(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return &casEqualSampleRevisionBump{inner: next}
	}}
	ctsMutant(t, "CTS-7", "want the pre-call guard tuple exactly", f)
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
	// Mutant target: the REOPENED snapshot persistence oracle — not a
	// cleanup failure or panic (Reopenable.Close reaches the raw store via
	// closeStore, so reopen succeeds and only Snapshot fails).
	ctsMutant(t, "CTS-10", "Snapshot after reopen failed", f)
}
