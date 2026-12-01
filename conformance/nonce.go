package conformance

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/rotation"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// RunNonceVolatileReference runs the volatile nonce REFERENCE lane:
// NA-1..7, NA-10, NA-11 (reference behavior only, G-1 — not third-party
// plug-in conformance). Requires VolatileNonceCap; absent, every lane ID is
// reported skipped and none is passed. All times derive from one
// Factory.Now() sample as base+offset (base normalized to >= 1), so no
// scenario overflows and no wall clock is read.
func RunNonceVolatileReference(t testing.TB, f Factory, onSkip SkipReport) {
	t.Helper()
	r := newReporter(t, "nonce-volatile-reference", onSkip)
	defer r.summary()

	cap, ok := f.(VolatileNonceCap)
	if !ok {
		for _, id := range []string{"NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-6", "NA-7", "NA-10", "NA-11"} {
			r.skip(id, "volatile nonce capability not supplied")
		}
		return
	}
	// All volatile times are base+offset with small positive offsets, so no
	// scenario can overflow or underflow regardless of the Factory.Now()
	// sample. The store must use supplied times only (NA-11).
	base := f.Now()()
	if base < 1 {
		base = 1 // normalized: offsets never cross zero
	}

	// NA-1: first use of a pair is fresh.
	func() {
		n := cap.NewVolatileNonceReference(t)
		if replay := checkAndRecord(t, n, "NA-1", base); replay {
			r.fail("NA-1", "first use of a pair reported replay")
			return
		}
		r.pass("NA-1")
	}()

	// NA-2: the same live pair is a replay.
	func() {
		n := cap.NewVolatileNonceReference(t)
		if checkAndRecord(t, n, "NA-2", base) {
			r.fail("NA-2", "seed admission reported replay")
			return
		}
		if !checkAndRecord(t, n, "NA-2", base) {
			r.fail("NA-2", "same live pair reported fresh")
			return
		}
		r.pass("NA-2")
	}()

	// NA-3: boundary inclusivity — replay at now == retainUntil, fresh at
	// now > retainUntil.
	func() {
		n := cap.NewVolatileNonceReference(t)
		const now, retain = int64(100), int64(130)
		if replay, err := n.CheckAndRecord("NA-3", "n", now, retain); err != nil || replay {
			r.fail("NA-3", "seed admission: replay=%v err=%v", replay, err)
			return
		}
		if replay, err := n.CheckAndRecord("NA-3", "n", retain, retain); err != nil || !replay {
			r.fail("NA-3", "at now == retainUntil: replay=%v err=%v; want replay", replay, err)
			return
		}
		if replay, err := n.CheckAndRecord("NA-3", "n", retain+1, retain+31); err != nil || replay {
			r.fail("NA-3", "at now > retainUntil: replay=%v err=%v; want fresh", replay, err)
			return
		}
		r.pass("NA-3")
	}()

	// NA-4: a replay does not extend retention.
	func() {
		n := cap.NewVolatileNonceReference(t)
		const now, retain = int64(100), int64(110)
		if replay, _ := n.CheckAndRecord("NA-4", "n", now, retain); replay {
			r.fail("NA-4", "seed admission reported replay")
			return
		}
		if replay, _ := n.CheckAndRecord("NA-4", "n", 105, 115); !replay {
			r.fail("NA-4", "live pair not detected as replay")
			return
		}
		// The expired pair is re-presented INSIDE the request-window constraints
		// (|now - ts| <= W) so a conforming store answers with a fresh admission;
		// an error is only evidence of a retention extension if it is precisely
		// the replay refusal — any other error is an unexpected NA-4 failure.
		if replay, err := n.CheckAndRecord("NA-4", "n", retain+1, retain+11); err != nil || replay {
			if replay {
				r.fail("NA-4", "entry expired at original retainUntil: still reported replay (retention was extended)")
			} else {
				r.fail("NA-4", "unexpected error on the expired pair at now=%d: %v; want a fresh admission (an error alone is not evidence of a retention extension)", retain+1, err)
			}
			return
		}
		r.pass("NA-4")
	}()

	// NA-5: kid scoping — the same nonce under two kids records
	// independently.
	func() {
		n := cap.NewVolatileNonceReference(t)
		if replayA, err := n.CheckAndRecord("kid-a", "shared", base, base+100); err != nil || replayA {
			r.fail("NA-5", "first kid admission: replay=%v err=%v", replayA, err)
			return
		}
		if replayB, err := n.CheckAndRecord("kid-b", "shared", base, base+100); err != nil || replayB {
			r.fail("NA-5", "same nonce under a second kid collided: replay=%v err=%v", replayB, err)
			return
		}
		if replay, _ := n.CheckAndRecord("kid-a", "shared", base, base+100); !replay {
			r.fail("NA-5", "first kid's pair lost after the second kid recorded")
			return
		}
		r.pass("NA-5")
	}()

	// NA-6: two concurrent admissions of the same pair — exactly one fresh,
	// one replay.
	func() {
		n := cap.NewVolatileNonceReference(t)
		const workers = 2
		var wg sync.WaitGroup
		results := make([]bool, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				replay, err := n.CheckAndRecord("NA-6", "n", base, base+100)
				if err != nil {
					t.Errorf("NA-6: concurrent admission %d errored: %v", i, err)
				}
				results[i] = replay
			}(i)
		}
		close(start)
		wg.Wait()
		sort.Slice(results, func(i, j int) bool { return !results[i] && results[j] })
		if !(results[0] == false && results[1] == true) {
			r.fail("NA-6", "concurrent same-pair admissions produced %v; want exactly one fresh and one replay", results)
			return
		}
		r.pass("NA-6")
	}()

	// NA-7: different request identities colliding on the same (kid, nonce)
	// cannot both reserve — at most one wins.
	func() {
		n := cap.NewVolatileNonceReference(t)
		if replay, _ := n.CheckAndRecord("NA-7", "n", base, base+100); replay {
			r.fail("NA-7", "first identity refused")
			return
		}
		if replay, _ := n.CheckAndRecord("NA-7", "n", base, base+100); !replay {
			r.fail("NA-7", "second identity on the same pair also won")
			return
		}
		r.pass("NA-7")
	}()

	// NA-10: Purge deletes exactly the entries with retainUntil < now
	// (count AND deletion), returns the deleted count, preserves the
	// boundary entry with retainUntil == purgeNow, and never evicts live
	// entries.
	func() {
		n := cap.NewVolatileNonceReference(t)
		mustFresh(t, n, "NA-10", "a", base+1, base+10)
		mustFresh(t, n, "NA-10", "b", base+2, base+12)
		mustFresh(t, n, "NA-10", "edge", base+4, base+20) // retainUntil == purgeNow
		mustFresh(t, n, "NA-10", "live", base+3, base+30)
		deleted, err := n.Purge(base + 20)
		if err != nil {
			r.fail("NA-10", "purge errored: %v", err)
			return
		}
		// Deletion proof at a PRE-EXPIRY supplied time: the old entry "a"
		// (retainUntil base+10) is still inside its own retention at
		// base+10, so a purge that counted but kept it answers replay here.
		// The previous probe re-admitted only after expiry, where a kept
		// expired entry is indistinguishable from a deleted one, so a
		// count-only defect was missed; this probe pins it specifically.
		if replay, err := n.CheckAndRecord("a", "nonce", base+10, base+20); err != nil || replay {
			r.fail("NA-10", "purged entry still live at a pre-expiry supplied time: replay=%v err=%v", replay, err)
			return
		}
		// The boundary entry (retainUntil == purgeNow) must be preserved
		// with its retention intact (inclusive-boundary deletion rejected).
		// Checked BEFORE the live replay at a later now, whose opportunistic
		// expiry sweep may legitimately drop it. An inclusive-boundary purge
		// misses this proof specifically; the count assertion below would
		// not distinguish it from a conforming purge.
		if replay, err := n.CheckAndRecord("edge", "nonce", base+20, base+30); err != nil || !replay {
			r.fail("NA-10", "boundary entry (retainUntil == purgeNow) not preserved: replay=%v err=%v; want live", replay, err)
			return
		}
		if deleted != 2 {
			r.fail("NA-10", "purge deleted %d entries; want the 2 expired ones", deleted)
			return
		}
		// Live-entry probe at a LATER supplied now: the earlier "edge" proof
		// (replay at now == retainUntil) runs BEFORE this sample, whose
		// opportunistic sweep (until < now at base+25) may legitimately drop
		// the boundary entry.
		if replay, _ := n.CheckAndRecord("live", "nonce", base+25, base+30); !replay {
			r.fail("NA-10", "live entry was evicted by purge")
			return
		}
		r.pass("NA-10")
	}()

	// NA-11: the store never reads a clock — decisions use caller-supplied
	// now only (observed with a backwards now, separated from retention
	// deadlines by a second pair).
	func() {
		n := cap.NewVolatileNonceReference(t)
		// The first pair deliberately advances the observed clock (base+10),
		// so the backwards sample below (base+5) is a real backward step: a
		// store reading any out-of-band (monotone or wall) clock cannot see
		// base+10 then base+5 and still report the entry live.
		mustFresh(t, n, "NA-11", "NA-11", base+10, base+40)
		if replay, _ := n.CheckAndRecord("NA-11", "nonce", base+5, base+15); !replay {
			r.fail("NA-11", "backwards now did not follow the supplied times (live entry reported fresh)")
			return
		}
		// Second pair: its deadline (base+7) sits STRICTLY BETWEEN the
		// supplied backward sample (base+5) and the prior observed sample
		// (base+10), so a store that clamps a backwards now up to the prior
		// observed caller sample answers fresh where the supplied time says
		// live. The previous probe replayed at the inclusive deadline
		// itself, where clamped and supplied samples give the same verdict,
		// and missed the clamp.
		mustFresh(t, n, "NA-11", "NA-11-b", base+5, base+7)
		if replay, err := n.CheckAndRecord("NA-11-b", "nonce", base+5, base+17); err != nil || !replay {
			r.fail("NA-11", "backwards now did not follow the supplied times (entry live at the supplied sample reported fresh: replay=%v err=%v)", replay, err)
			return
		}
		if deleted, err := n.Purge(base + 5); err != nil || deleted != 0 {
			r.fail("NA-11", "purge at a backwards now evicted live entries: deleted=%d err=%v", deleted, err)
			return
		}
		if replay, err := n.CheckAndRecord("NA-11-b", "nonce", base+11, base+21); err != nil || replay {
			r.fail("NA-11", "expired entry not refreshed at a later supplied now: replay=%v err=%v", replay, err)
			return
		}
		r.pass("NA-11")
	}()
}

func checkAndRecord(t testing.TB, n VolatileNonceRef, kid string, base int64) bool {
	t.Helper()
	replay, err := n.CheckAndRecord(kid, "nonce", base, base+100)
	if err != nil {
		t.Errorf("%s: CheckAndRecord errored: %v", kid, err)
	}
	return replay
}

func mustFresh(t testing.TB, n VolatileNonceRef, clause, kid string, now, retain int64) bool {
	t.Helper()
	replay, err := n.CheckAndRecord(kid, "nonce", now, retain)
	if err != nil || replay {
		t.Errorf("%s: admission of %q: replay=%v err=%v; want fresh", clause, kid, replay, err)
		return false
	}
	return true
}

// ---------- durable lane ----------

// DurableNonceProfile is the runner's configured profile, normative for
// Reserve fixtures and receipt intent binding: request window
// DurableNonceWindow and deployment identity DurableNonceDeploymentID. A
// caller-configured backend MUST agree with this profile: an implementation
// with a different hard-coded deployment identity cannot satisfy this runner
// without configuring its backend profile accordingly. DurableNonceCap and
// DurableNonceStoreCloser document the same requirement.
const (
	DurableNonceWindow       int64 = 30
	DurableNonceDeploymentID       = "conformance-kit"
)

// kitBytes returns deterministic pseudo-random bytes of length n.
func kitBytes(seed uint64, n int) []byte {
	out := make([]byte, n)
	var x = seed
	for i := range out {
		x = x*6364136223846793005 + 1442695040888963407
		out[i] = byte(x >> 33)
	}
	return out
}

func kitB64(seed uint64, n int) string { return jack.EncodeBase64URL(kitBytes(seed, n)) }

// durableRequest builds a NonceAdmission for the durable lane. nowSample is
// the store-facing clock sample for THIS request.
func durableRequest(seed uint64, ts int64, nowSample int64) server.NonceAdmission {
	return server.NonceAdmission{
		KID:          kitB64(seed, 32),
		Nonce:        kitB64(seed+1, 16),
		Signature:    kitB64(seed+2, 64),
		SigningBytes: fmt.Sprintf("conformance signing bytes %d", seed),
		Timestamp:    ts,
		Window:       DurableNonceWindow,
		Now:          func() int64 { return nowSample },
		Validate:     func(int64) bool { return true },
	}
}

func sameRequest(req server.NonceAdmission, nowSample int64) server.NonceAdmission {
	out := req
	out.Now = func() int64 { return nowSample }
	return out
}

// reserveOK asserts Reserve accepts and the receipt matches the request.
func reserveOK(r *reporter, id string, store server.DurableNonceStore, req server.NonceAdmission) (server.NonceReceipt, bool) {
	receipt, lease, err := store.Reserve(req)
	if err != nil {
		r.fail(id, "Reserve refused (%d %s): %v", httpStatus(err), err.Code, err)
		return server.NonceReceipt{}, false
	}
	if lease == nil {
		r.fail(id, "Reserve returned no lease")
		return server.NonceReceipt{}, false
	}
	defer lease.Release()
	if !lease.Valid() {
		r.fail(id, "fresh lease not valid")
		return server.NonceReceipt{}, false
	}
	if receipt.KID != req.KID || receipt.Nonce != req.Nonce || receipt.Timestamp != req.Timestamp {
		r.fail(id, "receipt identity mismatch: kid=%v nonce=%v ts=%d", receipt.KID == req.KID, receipt.Nonce == req.Nonce, receipt.Timestamp)
		return server.NonceReceipt{}, false
	}
	if receipt.RetainUntil != req.Timestamp+req.Window {
		r.fail(id, "receipt RetainUntil=%d; want %d", receipt.RetainUntil, req.Timestamp+req.Window)
		return server.NonceReceipt{}, false
	}
	// Receipt envelope binding: version, deployment identity, generations,
	// signature echo and request-hash echo. The previous probe checked only
	// identity, retention, intent binding and the high-water range, so a
	// receipt with corrupted envelope fields still passed NA-1.
	if receipt.Version != 1 {
		r.fail(id, "receipt Version=%d; want 1", receipt.Version)
		return server.NonceReceipt{}, false
	}
	if receipt.DeploymentID != DurableNonceDeploymentID {
		r.fail(id, "receipt DeploymentID=%q; want %q", receipt.DeploymentID, DurableNonceDeploymentID)
		return server.NonceReceipt{}, false
	}
	if receipt.StoreGeneration == 0 {
		r.fail(id, "receipt StoreGeneration=0; want positive")
		return server.NonceReceipt{}, false
	}
	if receipt.OwnerGeneration == 0 {
		r.fail(id, "receipt OwnerGeneration=0; want positive")
		return server.NonceReceipt{}, false
	}
	if receipt.Signature != req.Signature {
		r.fail(id, "receipt Signature not bound to the request")
		return server.NonceReceipt{}, false
	}
	if wantHash := jack.BodyHash([]byte(req.SigningBytes)); receipt.RequestHash != wantHash {
		r.fail(id, "receipt RequestHash not bound to the request signing bytes")
		return server.NonceReceipt{}, false
	}
	intent, intentErr := server.NonceIntentID(DurableNonceDeploymentID, req, receipt.OperationID)
	if intentErr != nil || receipt.IntentID != intent {
		r.fail(id, "receipt IntentID not bound to the request (err=%v)", err)
		return server.NonceReceipt{}, false
	}
	if receipt.HighWater < 0 || receipt.HighWater > rotation.MaxTimestamp {
		r.fail(id, "receipt HighWater=%d outside the valid range", receipt.HighWater)
		return server.NonceReceipt{}, false
	}
	// HighWater window relation: the receipt high-water must satisfy the
	// verifier's admission check — both directional differences
	// (HighWater - Timestamp and Timestamp - HighWater) are within the
	// request window, i.e. -(req.Window) <= HighWater-Timestamp <= req.Window,
	// expressed without abs.
	d := receipt.HighWater - req.Timestamp
	if d < -req.Window || d > req.Window {
		r.fail(id, "receipt HighWater outside request window (HighWater=%d Timestamp=%d Window=%d)", receipt.HighWater, req.Timestamp, req.Window)
		return server.NonceReceipt{}, false
	}
	return receipt, true
}

func httpStatus(err *jack.Error) int {
	if err == nil {
		return 0
	}
	return err.HTTPStatus
}

func refusalText(err *jack.Error) string {
	if err == nil {
		return "acceptance"
	}
	return fmt.Sprintf("%d %s", err.HTTPStatus, err.Code)
}

func replayRefused(r *reporter, id string, store server.DurableNonceStore, req server.NonceAdmission) bool {
	_, lease, err := store.Reserve(req)
	if lease != nil {
		lease.Release()
	}
	if err == nil {
		r.fail(id, "Reserve accepted a replayed pair")
		return false
	}
	if err.HTTPStatus != 401 || err.Code != jack.CodeReplayedNonce {
		r.fail(id, "replay refusal = %d %s; want 401 replayed_nonce", err.HTTPStatus, err.Code)
		return false
	}
	return true
}

// RunNonceDurable runs the durable nonce lane. Requires DurableNonceCap;
// absent, EVERY durable-lane ID (NA-1..7, NA-10..12 and NA-8/9) is reported
// skipped and none is passed. With the capability, NA-1..7, NA-10 (never
// evict a live reservation), NA-11 execute; NA-12 is always skipped (no
// fault-injection seam). NA-8 and NA-9 each take their OWN reopenable
// identity (the factory is called once per clause); each stable ID is reported exactly once per lane execution:
// NA-8 runs only with a non-nil reopen hook; NA-9 runs as a partial clause:
// its no-write half is ALWAYS reported skipped exactly once (the public
// interface exposes no write-observation seam; the kit never treats a
// successful-Reserve count as a write observer) and its lost-high-water half
// additionally needs Reopenable.ReopenAt (an explicit startup-sample reopen)
// — with no reopen hook, a failed NA-8 setup, or no ReopenAt, NA-9 is
// skipped exactly once with a combined reason instead of running, and a
// NEGATIVE Factory.Now() sample cannot construct the in-between reopen
// sample (base+5 below zero) so NA-9 is skipped then instead.
//
// All lane times derive from Factory.Now(): one deterministic base sample,
// with request timestamps and caller-supplied Now samples advancing in a
// monotone sequence inside each store's window. A factory whose store reads
// an out-of-band clock (e.g. the SDK reference durable.Store samples its own
// Options.Now) must wrap it in DurableClockSync so the request's Now drives
// the backend; see DurableClockSync.
func RunNonceDurable(t testing.TB, f Factory, onSkip SkipReport) {
	t.Helper()
	r := newReporter(t, "nonce-durable", onSkip)
	defer r.summary()

	durableIDs := []string{"NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-6", "NA-7", "NA-8", "NA-9", "NA-10", "NA-11", "NA-12"}
	capable, ok := f.(DurableNonceCap)
	if !ok {
		for _, id := range durableIDs {
			r.skip(id, "durable nonce capability not supplied")
		}
		return
	}
	clock := f.Now()
	base := clock() // one deterministic base sample for the whole run
	newStore := func(t testing.TB) server.DurableNonceStore {
		dc := capable.NewDurableNonceStore(t)
		t.Cleanup(func() { _ = closeHandle(dc.Close) })
		return dc.Store
	}

	// NA-1: first use is fresh; the receipt is bound to the request and
	// carries the caller-supplied now as the high-water.
	func() {
		store := newStore(t)
		receipt, ok := reserveOK(r, "NA-1", store, durableRequest(1000, base, base))
		if !ok {
			return
		}
		if receipt.HighWater != base {
			r.fail("NA-1", "receipt HighWater=%d; want the caller-supplied now %d", receipt.HighWater, base)
			return
		}
		r.pass("NA-1")
	}()

	// NA-2: the same live pair is refused 401 replayed_nonce.
	func() {
		store := newStore(t)
		req := durableRequest(2000, base, base)
		if _, ok := reserveOK(r, "NA-2", store, req); !ok {
			return
		}
		if replayRefused(r, "NA-2", store, sameRequest(req, base)) {
			r.pass("NA-2")
		}
	}()

	// NA-3: boundary inclusivity — replay at now == retainUntil, fresh at
	// now > retainUntil (same identity, new timestamp inside the window).
	func() {
		store := newStore(t)
		req := durableRequest(3000, base, base)
		if _, ok := reserveOK(r, "NA-3", store, req); !ok {
			return
		}
		if !replayRefused(r, "NA-3", store, sameRequest(req, base+DurableNonceWindow)) {
			return
		}
		late := sameRequest(req, base+DurableNonceWindow+1)
		late.Timestamp = base + DurableNonceWindow + 1
		receipt, ok := reserveOK(r, "NA-3", store, late)
		if !ok {
			return
		}
		if receipt.Timestamp != late.Timestamp {
			r.fail("NA-3", "re-reserved receipt timestamp changed")
			return
		}
		r.pass("NA-3")
	}()

	// NA-4: a replay does not extend retention — expiry happens at the
	// original retainUntil, not now2 + W.
	func() {
		store := newStore(t)
		req := durableRequest(4000, base, base)
		if _, ok := reserveOK(r, "NA-4", store, req); !ok {
			return
		}
		// Replays within retention; a retention refresh would keep the pair
		// live until base+20+W, past the check below.
		if !replayRefused(r, "NA-4", store, sameRequest(req, base+10)) {
			return
		}
		if !replayRefused(r, "NA-4", store, sameRequest(req, base+20)) {
			return
		}
		late := sameRequest(req, base+DurableNonceWindow+1)
		late.Timestamp = base + DurableNonceWindow + 1
		_, lease, err := store.Reserve(late)
		if lease != nil {
			lease.Release()
		}
		if err != nil {
			if err.HTTPStatus == 401 && err.Code == jack.CodeReplayedNonce {
				r.fail("NA-4", "pair still live past the original retainUntil (%d %s): retention was extended", httpStatus(err), err.Code)
			} else {
				r.fail("NA-4", "unexpected refusal on the expired pair at now=%d (%d %s); want a fresh admission (an error alone is not evidence of a retention extension)", base+DurableNonceWindow+1, httpStatus(err), err.Code)
			}
			return
		}
		r.pass("NA-4")
	}()

	// NA-5: kid scoping — the same nonce under a different kid records
	// independently.
	func() {
		store := newStore(t)
		first := durableRequest(5000, base, base)
		if _, ok := reserveOK(r, "NA-5", store, first); !ok {
			return
		}
		second := durableRequest(5100, base, base)
		second.Nonce = first.Nonce // same nonce, different kid/signature
		if _, ok := reserveOK(r, "NA-5", store, second); !ok {
			return
		}
		// Recheck kid A's ORIGINAL pair after kid B committed: a backend that
		// dropped kid A's record while committing kid B passes the old
		// two-reserve probe, which never revisited kid A.
		if !replayRefused(r, "NA-5", store, sameRequest(first, base)) {
			return
		}
		r.pass("NA-5")
	}()

	// NA-6: two concurrent reservations of the same pair — exactly one
	// committed, the other refused 401 replayed_nonce.
	func() {
		store := newStore(t)
		req := durableRequest(6000, base, base)
		const workers = 2
		var wg sync.WaitGroup
		var mu sync.Mutex
		accepted, replayed, other := 0, 0, 0
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, lease, err := store.Reserve(req)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					accepted++
					if lease != nil {
						lease.Release()
					}
				case err.HTTPStatus == 401 && err.Code == jack.CodeReplayedNonce:
					replayed++
				default:
					other++
				}
			}()
		}
		close(start)
		wg.Wait()
		if accepted != 1 || replayed != 1 || other != 0 {
			r.fail("NA-6", "concurrent same-pair reserve: accepted=%d replayed=%d other=%d; want 1/1/0", accepted, replayed, other)
			return
		}
		r.pass("NA-6")
	}()

	// NA-7: different request identities colliding on the same (kid, nonce)
	// cannot both reserve.
	func() {
		store := newStore(t)
		first := durableRequest(7000, base, base)
		if _, ok := reserveOK(r, "NA-7", store, first); !ok {
			return
		}
		second := first
		second.Signature = kitB64(7001, 64)
		second.SigningBytes = "conformance signing bytes 7001"
		_, lease, err := store.Reserve(second)
		if lease != nil {
			lease.Release()
		}
		if err == nil {
			r.fail("NA-7", "a colliding request identity also reserved")
			return
		}
		if err.HTTPStatus != 401 || err.Code != jack.CodeReplayedNonce {
			r.fail("NA-7", "collision refusal = %d %s; want 401 replayed_nonce", err.HTTPStatus, err.Code)
			return
		}
		r.pass("NA-7")
	}()

	// NA-8: ordinary reopen persistence, on its OWN reopenable identity —
	// one close/reopen at the same startup sample, then the same-base replay.
	// NA-8 deliberately does NOT touch NA-9's fixture: an ordinary same-base
	// reopen re-derives (and persists) the high-water from the startup sample
	// (durable/store.go:190-197), which would mask a backend that loses its
	// high-water on restart but re-derives it from the startup Now.
	func() {
		rop := capable.NewReopenableDurableNonceStore(t)
		if hookless(t, rop) {
			r.skip("NA-8", "no reopen hook")
			return
		}
		sess := newReopenSession(t, rop)
		store := sess.current().Store
		req := durableRequest(8000, base, base)
		if _, ok := reserveOK(r, "NA-8", store, req); !ok {
			return
		}
		reopened, err := sess.reopen()
		if err != nil {
			r.fail("NA-8", "%v", err)
			return
		}
		if replayRefused(r, "NA-8", reopened.Store, sameRequest(req, base)) {
			r.pass("NA-8")
		}
	}()

	// NA-9: lost-high-water oracle, on a SEPARATE fresh reopenable identity
	// (each NewReopenableDurableNonceStore call supplies a fresh backing
	// path/identity — never shared with NA-8's). The original pair is
	// reserved at a caller Now STRICTLY ABOVE the startup sample (Timestamp
	// = Now = base+10, so the committed high-water is base+10), then the
	// SAME path is closed/reopened DIRECTLY with startup Now = base+5 —
	// strictly between the startup high-water (the factory's initial
	// sample, <= base) and the post-reserve high-water (base+10). base == 0
	// is valid: base+5 is nonnegative and strictly between the startup (0)
	// and post-reserve (10) high-waters, inside the [0, maxTimestamp] bounds
	// both durable.Open (durable/store.go:191) and the Reserve clock check
	// (durable/store.go:467) enforce; only base < 0 cannot construct the
	// in-between sample. An INTACT
	// high-water must reject the open itself; the hook translates that
	// public recovery-required failure to 503 clock_unsafe. If the open
	// instead succeeds, the store claimed a high-water <= base+5 — the
	// backward Reserve probe below must then fail closed. A backend that
	// preserved its STARTUP high-water but lost the subsequent advance
	// accepts base+5 and answers replay — exactly the defect the previous
	// probe (reopen at base-1, BELOW the startup high-water) missed. The
	// no-write half is never executable and is reported skipped
	// exactly once under the stable ID NA-9 (every opt-out path reports NA-9
	// at most once; this block owns all NA-9 reporting).
	const noWriteSkip = "no-write half not observable: the public interface exposes no write-observation seam (an observer extension must count actual backend writes, never successful Reserve results)"
	func() {
		rop := capable.NewReopenableDurableNonceStore(t)
		if rop == nil {
			r.skip("NA-9", "no reopen hook; "+noWriteSkip)
			return
		}
		// Own the handle (and its final close) before any opt-out return.
		sess := newReopenSession(t, rop)
		if base < 0 {
			r.skip("NA-9", "negative Factory.Now() sample cannot construct the in-between reopen sample; "+noWriteSkip)
			return
		}
		if rop.ReopenAt == nil {
			r.skip("NA-9", "no ReopenAt hook: a lost high-water is not assertable without a startup-sample-controlled reopen (same-base reopen re-derives it); "+noWriteSkip)
			return
		}
		// The no-write half is ALWAYS skipped, exactly once, under the
		// stable ID NA-9; the high-water half runs below.
		r.skip("NA-9", noWriteSkip)
		req := durableRequest(8500, base+10, base+10)
		if _, ok := reserveOK(r, "NA-9", sess.current().Store, req); !ok {
			return
		}
		handle, err := sess.reopenAt(base + 5)
		if err != nil {
			var cerr *closeError
			if errors.As(err, &cerr) {
				r.fail("NA-9", "closing the first handle failed before the reopen: %v", err)
				return
			}
			var jerr *jack.Error
			if errors.As(err, &jerr) && jerr.HTTPStatus == 503 && jerr.Code == "clock_unsafe" {
				r.pass("NA-9") // fail-closed recovery-required at open
				return
			}
			r.fail("NA-9", "reopen with startup sample %d failed (%v); want the hook-translated recovery-required refusal or a successful open", base+5, err)
			return
		}
		back := base + 5
		backward := sameRequest(req, back) // Now reduced ALONE; Timestamp stays base+10
		_, lease, rerr := handle.Store.Reserve(backward)
		if lease != nil {
			lease.Release()
		}
		if rerr == nil || rerr.HTTPStatus != 503 || rerr.Code != "clock_unsafe" {
			r.fail("NA-9", "backward caller sample (Now=%d alone, Timestamp unchanged) after reopen: got %s; want 503 clock_unsafe (high-water not preserved or not enforced)", back, refusalText(rerr))
			return
		}
		r.pass("NA-9")
	}()

	// NA-10 (durable half): a live reservation is never evicted. The
	// purge-count half is volatile-reference-only (no Purge method on the
	// durable interface).
	func() {
		store := newStore(t)
		live := durableRequest(9000, base, base)
		if _, ok := reserveOK(r, "NA-10", store, live); !ok {
			return
		}
		// Interleave other reservations while the first is live.
		for i := int64(1); i <= 3; i++ {
			other := durableRequest(uint64(9000+i), base+5*i, base+5*i)
			if _, ok := reserveOK(r, "NA-10", store, other); !ok {
				return
			}
		}
		// replayRefused reports the single diagnostic when a live pair was
		// evicted. EVERY live reservation is rechecked, not only the first:
		// an eviction of a LATER reservation is invisible to a probe that
		// only revisits the first pair.
		// Each recheck runs at ONE COMMON monotone Now=base+20: the interleaved
		// reservations have already advanced the store's high-water, so a
		// recheck at the pair's own original timestamp base+5*i is rejected as
		// 503 clock_unsafe by the reference durable.Store before any replay
		// verdict. Each ORIGINAL Timestamp stays untouched; only the Now sample
		// moves to the common monotone point, inside every pair's window.
		if !replayRefused(r, "NA-10", store, sameRequest(live, base+20)) {
			return
		}
		for i := int64(1); i <= 3; i++ {
			other := durableRequest(uint64(9000+i), base+5*i, base+5*i)
			if !replayRefused(r, "NA-10", store, sameRequest(other, base+20)) {
				return
			}
		}
		r.pass("NA-10")
	}()

	// NA-11: all decisions use caller-supplied times only — the receipt
	// fields derive from the supplied Timestamp/Window and the verdicts
	// follow the supplied Now (replay at retainUntil, fresh past it).
	func() {
		store := newStore(t)
		req := durableRequest(10000, base, base)
		if _, ok := reserveOK(r, "NA-11", store, req); !ok {
			return
		}
		if !replayRefused(r, "NA-11", store, sameRequest(req, base+DurableNonceWindow)) {
			return
		}
		late := sameRequest(req, base+DurableNonceWindow+1)
		late.Timestamp = base + DurableNonceWindow + 1
		if _, lease, err := store.Reserve(late); err != nil {
			if lease != nil {
				lease.Release()
			}
			r.fail("NA-11", "verdict at now=%d was %d %s; the supplied now alone decides", base+DurableNonceWindow+1, httpStatus(err), err.Code)
			return
		} else if lease != nil {
			lease.Release()
		}
		// Forward half passed.
		r.pass("NA-11")
		// Caller-clock half: a DEDICATED fresh identity (seed 10100) is
		// seeded at (Timestamp=base, Now=base) — the backward probe never
		// runs on the forward store, whose late re-reserve already moved the
		// pair to Timestamp=base+31 (a timestamp-only rollback there could
		// masquerade as a clock verdict). The pair is then re-presented with
		// a BACKWARD sample that reduces Now ALONE (Timestamp unchanged). A
		// store that consults the caller clock must fail closed with 503
		// clock_unsafe; a wall-clock store sees the backward supplied sample
		// only as metadata and answers replay/fresh instead. Needs base >= 1
		// (a smaller base cannot construct a strictly smaller backward
		// sample): with base < 1 the forward half still passes and NA-11 is
		// reported skipped for the unconstructable backward half alone.
		if base < 1 {
			r.skip("NA-11", "backward-sample oracle not constructable: Now cannot be reduced below a Factory.Now() sample < 1")
			return
		}
		backStore := newStore(t)
		backReq := durableRequest(10100, base, base)
		if _, ok := reserveOK(r, "NA-11", backStore, backReq); !ok {
			return
		}
		back := base - 1
		backward := sameRequest(backReq, back) // Now reduced ALONE; Timestamp stays base
		_, lease, err := backStore.Reserve(backward)
		if lease != nil {
			lease.Release()
		}
		if err == nil || err.HTTPStatus != 503 || err.Code != "clock_unsafe" {
			r.fail("NA-11", "backward caller sample (Now=%d alone, Timestamp unchanged) after a base reserve: got %s; want 503 clock_unsafe (caller clock not consulted)", back, refusalText(err))
			return
		}
	}()

	// NA-12: unknown outcome distinct from refusal — not black-box
	// observable (no fault-injection seam into Reserve through the public
	// interface).
	r.skip("NA-12", "no fault injection seam")
}
