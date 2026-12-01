package mutants

// Durable nonce (NA-*) mutants (test-only; see mutants_test.go for the
// shared harness and the reference factories).

import (
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	kit "github.com/PHPCraftdream/mcp-jack/conformance"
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

// dReceiptCorrupt: NA-1 — the receipt's StoreGeneration is zeroed after a
// successful inner Reserve, modeling a receipt whose envelope fields are
// not bound to the store generation. Gated to the NA-1 lane KID; every
// other request is delegated faithfully. The previous probe validated only
// identity, retention, intent binding and the high-water range, so a
// receipt with corrupted generation fields still passed NA-1 — that gap is
// what the kit's added envelope checks close.
type dReceiptCorrupt struct{ inner server.DurableNonceStore }

func (w dReceiptCorrupt) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil && req.KID == laneKID(1000) { // mutant: NA-1 lane only
		receipt.StoreGeneration = 0
	}
	return receipt, lease, err
}
func (w dReceiptCorrupt) Fence() { w.inner.Fence() }

// dHighWaterOffWindow: NA-1 — the receipt's HighWater is replaced with
// Timestamp+Window+1: inside [0, MaxTimestamp] but just OUTSIDE the request
// window. The old probe only checked the high-water range [0, max], so this
// out-of-window receipt passed NA-1.
type dHighWaterOffWindow struct{ inner server.DurableNonceStore }

func (w dHighWaterOffWindow) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil && req.KID == laneKID(1000) { // mutant: NA-1 lane only
		receipt.HighWater = req.Timestamp + req.Window + 1
	}
	return receipt, lease, err
}
func (w dHighWaterOffWindow) Fence() { w.inner.Fence() }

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

// dKidRecordLost: NA-5 — BOTH kid reservations pass through faithfully, but
// the subsequent replay of kid A's original pair (the second call for that
// fixture KID) is fabricated as a fresh accept: kid A's committed record
// was lost when kid B committed. The old probe checked only kid B's
// reservation after kid A's and never revisited kid A's pair, so the loss
// passed unnoticed; the kit now rechecks kid A's original (kid, nonce)
// after the kid B reservation.
type dKidRecordLost struct {
	inner server.DurableNonceStore
	mu    sync.Mutex
	calls int
}

func (w *dKidRecordLost) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.KID == laneKID(5000) { // mutant: NA-5 first fixture only
		w.mu.Lock()
		w.calls++
		n := w.calls
		w.mu.Unlock()
		if n == 2 { // mutant: the post-B replay of kid A's original pair accepted
			return server.NonceReceipt{}, nil, nil
		}
	}
	return w.inner.Reserve(req)
}
func (w *dKidRecordLost) Fence() { w.inner.Fence() }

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

// dEvictNewer: NA-10 — the replay of an interleaved NEWER live reservation
// (the NA-10 fixture's third KID) is fabricated as accepted: the newer
// reservation was evicted by later writes. The old probe revisited only the
// FIRST reservation after the interleaved writes, so evicting a newer one
// passed unnoticed; the kit now rechecks EVERY interleaved reservation.
type dEvictNewer struct{ inner server.DurableNonceStore }

func (w dEvictNewer) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	receipt, lease, err := w.inner.Reserve(req)
	if isReplayErr(err) && req.KID == laneKID(9002) { // mutant: NA-10 third fixture only
		return server.NonceReceipt{}, nil, nil
	}
	return receipt, lease, err
}
func (w dEvictNewer) Fence() { w.inner.Fence() }

// dWallClock: NA-11 — models the exact finding on the kit's DEDICATED NA-11
// backward-store identity (seed 10100, seeded at Timestamp=Now=base): when
// the caller's Now DECREASES for a pair whose Timestamp has NOT decreased,
// the store consults no clock and answers replay/fresh from its pair state
// instead of failing closed with 503 clock_unsafe — the fabricated accept is
// produced by the wrapper WITHOUT delegating (the wrapped reference store is
// never poisoned on this synthetic branch). When BOTH Now and Timestamp
// decrease, the request is delegated faithfully (the reference answers 503
// clock_unsafe). The OLD probe lowered both fields together on a store whose
// high-water had already advanced past the pair, so this Now-only-rollback
// defect was accepted; the new Now-only probe rejects it.
type dWallClock struct {
	inner   server.DurableNonceStore
	mu      sync.Mutex
	prevNow int64
	prevTS  int64
	has     bool
}

func (w *dWallClock) Reserve(req server.NonceAdmission) (server.NonceReceipt, server.NonceLease, *jack.Error) {
	if req.KID != laneKID(10100) || req.Now == nil { // mutant: NA-11 backward-store identity only
		return w.inner.Reserve(req)
	}
	sample := req.Now()
	w.mu.Lock()
	backward := w.has && sample < w.prevNow && req.Timestamp >= w.prevTS
	w.prevNow, w.prevTS, w.has = sample, req.Timestamp, true
	w.mu.Unlock()
	if backward { // mutant: Now-only rollback answered fresh; no clock consulted
		return server.NonceReceipt{}, nil, nil
	}
	return w.inner.Reserve(req)
}
func (w *dWallClock) Fence() { w.inner.Fence() }

// resetHighWaterProxy: NA-9 — a test-only public-interface proxy modeling a
// store that PRESERVED its persisted STARTUP high-water but LOST the
// subsequent advance committed by a fresh reserve: its clock state is pinned
// at the startup sample (supplied via the high field) and committed reserves
// never raise it. It delegates every fresh Reserve on a live handle to the
// real backing store (receipts, leases, validation and persistence stay the
// reference behavior), records observed (kid, nonce) -> RetainUntil pairs in
// the shared map, and answers replay lookups itself from those pairs on
// handles whose backing seam is already closed. The PREVIOUS NA-9 probe
// reopened BELOW the startup high-water (base-1 < base), so this
// startup-preserving, advance-losing defect class failed the open anyway
// and was missed.
//
// What the NA-9 oracle can and cannot prove through this proxy: the kit now
// reserves at base+10 (high-water base+10) and reopens with startup sample
// base+5 — strictly between the startup high-water (base) and the
// post-reserve high-water. The real open at base+5 still fails with the
// public recovery-required sentinel (the persisted file kept base+10), so
// the factory's ReopenAt mutant fabricates a successful open whose proxy
// accepts base+5 (base+5 >= the preserved startup high-water) and answers
// the kit's backward Reserve probe (Now reduced alone) with 401
// replayed_nonce instead of failing closed with 503 clock_unsafe, and the
// kit rejects the mutant at NA-9. It cannot prove anything about bolt-level
// persistence internals: the record-preservation side is emulated from
// observed commits at the public seam, not read from the backing file (no
// SDK internals are touched).
type resetHighWaterProxy struct {
	inner  server.DurableNonceStore
	shared *resetShared
	mu     sync.Mutex
	high   int64 // pinned at the startup sample: committed advances are lost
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
		return server.NonceReceipt{}, nil, &jack.Error{HTTPStatus: 503, Code: "clock_unsafe", Message: "clock sample behind the startup high-water"}
	}
	key := requestKey(req)
	w.shared.mu.Lock()
	until, known := w.shared.pairs[key]
	w.shared.mu.Unlock()
	if known && sample <= until {
		// Mutant: the committed advance past the startup high-water is lost —
		// the backward sample is not fenced; the preserved replay records
		// answer instead. No high-water advance ever happens.
		return server.NonceReceipt{}, nil, replayErr()
	}
	receipt, lease, err := w.inner.Reserve(req)
	if err == nil {
		w.shared.mu.Lock()
		w.shared.pairs[key] = receipt.RetainUntil
		w.shared.mu.Unlock()
		// high intentionally NOT advanced: the modeled advance is lost.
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

func TestMutantNA1DurableReceipt(t *testing.T) {
	// Mutant: the receipt envelope is corrupted (StoreGeneration zeroed)
	// after a successful inner Reserve. The old probe validated only
	// identity, retention, intent binding and the high-water range, so a
	// receipt with corrupted envelope fields still passed NA-1; the kit's
	// added envelope checks (Version, DeploymentID, generations, Signature,
	// RequestHash) close that gap, and this mutant pins the precise new
	// failure reason.
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dReceiptCorrupt{next} }
	durableMutant(t, "NA-1", "receipt StoreGeneration=0", f)
}

func TestMutantNA1DurableHighWaterOffWindow(t *testing.T) {
	// Mutant: the successful inner receipt's HighWater is replaced with
	// Timestamp+Window+1 — valid [0,max] range but outside the request
	// window. The old probe only checked the high-water range [0,max], so
	// this out-of-window receipt still passed NA-1; the kit's added
	// HighWater-vs-Timestamp window check closes that gap.
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return dHighWaterOffWindow{next} }
	durableMutant(t, "NA-1", "receipt HighWater outside request window", f)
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

func TestMutantNA5DurableRecordLost(t *testing.T) {
	// Mutant: kid B's reservation succeeds AND kid A's original record is
	// lost — the replay of kid A's pair after kid B committed is accepted.
	// The old probe checked only kid B's reservation after kid A's and
	// never revisited kid A's pair, so the loss passed unnoticed; the kit
	// now rechecks kid A's original (kid, nonce) after kid B commits.
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dKidRecordLost{inner: next}
	}
	durableMutant(t, "NA-5", "Reserve accepted a replayed pair", f)
}

func TestMutantNA6Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dConcurrentBothWin{inner: next, count: map[string]int{}}
	}
	durableMutant(t, "NA-6", "accepted=2 replayed=0 other=0; want 1/1/0", f)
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
		// high pinned at the startup sample (refNow == the lane's base): the
		// startup high-water is preserved; committed advances are lost.
		return &resetHighWaterProxy{inner: next, shared: shared, high: refNow}
	}
	durableMutant(t, "NA-9", "want 503 clock_unsafe", f)
}

// NA-9 has NO write-observation mutant and the reference lane has NO write
// observer: the public server.DurableNonceStore interface exposes no write
// seam, and counting successful Reserve results is not a write observer
// (refused calls can still write internally). NA-9's no-write half is
// therefore always kit-reported skipped under the stable ID NA-9; only the
// lost-high-water half above is mutant-tested.

func TestMutantNA10Durable(t *testing.T) {
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return &dEvictLive{inner: next}
	}
	durableMutant(t, "NA-10", "Reserve accepted a replayed pair", f)
}

func TestMutantNA10DurableNewer(t *testing.T) {
	// Mutant: a NEWER interleaved live reservation is evicted (its replay
	// accepted). The old probe revisited only the FIRST reservation after
	// the interleaved writes, so evicting a newer one passed unnoticed; the
	// kit now rechecks EVERY interleaved live reservation.
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore {
		return dEvictNewer{next}
	}
	durableMutant(t, "NA-10", "Reserve accepted a replayed pair", f)
}

func TestMutantNA11Durable(t *testing.T) {
	// The kit's backward probe now runs on a DEDICATED fresh identity (seed
	// 10100) seeded at (Timestamp=base, Now=base) and reduces Now ALONE, so
	// the mutant's Now-only-rollback fresh accept is rejected at NA-11 with
	// the pinned clock_unsafe reason (a timestamp-only rollback can no
	// longer masquerade as the verdict).
	f := newDurableNonceFactory()
	f.mutate = func(next server.DurableNonceStore) server.DurableNonceStore { return &dWallClock{inner: next} }
	durableMutant(t, "NA-11", "want 503 clock_unsafe", f)
}
