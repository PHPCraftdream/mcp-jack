package conformance

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	"github.com/PHPCraftdream/mcp-jack/rotation"
)

// TrustProfile is the canonical, fully deterministic CTS fixture profile:
// a fixed binding/window and an EMPTY-anchor checkpoint (ordinal 0, hash
// "-", published-at 0) whose anchor key derives from a fixed public seed.
// A consumer provisions its store at this exact baseline through public API
// only, e.g. with the reference backend:
//
//	profile := conformance.NewTrustProfile()
//	durable.InitializeTrustUnused(path, durable.TrustOptions{
//	    Binding: profile.Binding, Window: profile.Window,
//	    Checkpoint: profile.Checkpoint, Now: <derived from Factory.Now()>})
//	store, err := durable.OpenTrust(path, options)
//
// The baseline snapshot is the empty anchor with Clock{Revision: 1,
// HighWater: baselineNow}; Baseline returns it validated. The kit asserts
// every ClientTrustState it opens is at this baseline, with the baseline
// clock taken from Factory.Now() — an implementation must derive its guard
// clock exclusively from the injected clock (no wall-clock reads).
type TrustProfile struct {
	Binding    rotation.Binding
	Window     int64
	Checkpoint rotation.Checkpoint
}

// kitAnchorSeed is the single deterministic seed behind both the public
// profile checkpoint key and the kit's anchor signer: the record chain is
// anchored exactly at TrustProfile.Checkpoint.
func kitAnchorSeed() []byte {
	return []byte{
		0x63, 0x6f, 0x6e, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x6e, 0x63, 0x65, 0x20, 0x6b, 0x69, 0x74, 0x20,
		0x61, 0x6e, 0x63, 0x68, 0x6f, 0x72, 0x20, 0x73, 0x65, 0x65, 0x64, 0x20, 0x30, 0x30, 0x30, 0x31,
	}
}

// NewTrustProfile returns the canonical profile (deterministic in all
// fields).
func NewTrustProfile() TrustProfile {
	priv := ed25519.NewKeyFromSeed(kitAnchorSeed())
	public := append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	var key [32]byte
	copy(key[:], public)
	return TrustProfile{
		Binding:    rotation.Binding{Endpoint: "https://conformance.example", Audience: "kit"},
		Window:     30,
		Checkpoint: rotation.Checkpoint{Ordinal: 0, Hash: "-", KID: jack.KeyID(public), PublicKey: key, PublishedAt: 0},
	}
}

// Baseline returns the validated empty-anchor snapshot with the given
// baseline clock sample (HighWater = baselineNow, Revision = 1).
func (p TrustProfile) Baseline(baselineNow int64) (rotation.TrustSnapshot, error) {
	snapshot := rotation.TrustSnapshot{
		FormatVersion: 1, Binding: p.Binding, Window: p.Window, Checkpoint: p.Checkpoint,
		Head:     rotation.ResultCursor{Ordinal: p.Checkpoint.Ordinal, Hash: p.Checkpoint.Hash},
		Keys:     []rotation.TrustKey{{Ordinal: p.Checkpoint.Ordinal, KID: p.Checkpoint.KID, PublicKey: p.Checkpoint.PublicKey}},
		Revision: 1,
		Clock:    rotation.ClockTuple{Binding: p.Binding, Window: p.Window, HighWater: baselineNow, Revision: 1},
	}
	return rotation.ValidateTrustSnapshot(snapshot, p.Binding, p.Window, p.Checkpoint)
}

// kitAnchors holds the private keys matching the public profile: s1 IS the
// profile anchor signer (same deterministic seed as TrustProfile.Checkpoint),
// s2/s3 are derived deterministically. Consumers never need these; only the
// kit signs fixture records.
type kitAnchors struct {
	s1, s2, s3 kitSigner
}

func newKitAnchors() kitAnchors {
	seed := func(tag byte) []byte {
		out := append([]byte(nil), kitAnchorSeed()...)
		out[0] = tag
		return out
	}
	mk := func(tag byte) kitSigner {
		return kitSigner{priv: ed25519.NewKeyFromSeed(seed(tag))}
	}
	return kitAnchors{s1: mk(0x63), s2: mk(0x80), s3: mk(0xC0)}
}

// RunClientTrustState runs the Go-only ClientTrustState lane. Requires
// ClientTrustStateCap; absent, every CTS ID is reported skipped and none is
// passed. Executed: CTS-1..4 (CTS-2 partially: the MaxOrdinal-expected,
// fenced-expected, stored-guard equality/unsafe, and TrustClockCompatible
// halves are reported skipped with the stable ID CTS-2 — a below-guard
// clock trips stored-guard equality identically, so compatibility is not
// isolable), CTS-6 (snapshot-mismatch half; the
// guard-unavailable/unsafe halves are reported skipped with the stable ID
// CTS-6), CTS-7 (equal-high-water no-revision half; the lower/out-of-range
// and Unsafe-latch halves are reported skipped with the stable ID CTS-7),
// CTS-10 (reopen hook required; its guard-advance half additionally needs
// the optional TrustClockControl capability, else that half is skipped).
// Skipped as not black-box
// observable: CTS-5, CTS-8, CTS-9 (see the package documentation).
//
// Every clause opens a fresh store from the factory and first asserts it is
// at the TrustProfile baseline with the baseline clock from Factory.Now().
func RunClientTrustState(t testing.TB, f Factory, onSkip SkipReport) {
	t.Helper()
	r := newReporter(t, "client-trust-state", onSkip)
	defer r.summary()

	capable, ok := f.(ClientTrustStateCap)
	if !ok {
		for _, id := range []string{"CTS-1", "CTS-2", "CTS-3", "CTS-4", "CTS-5", "CTS-6", "CTS-7", "CTS-8", "CTS-9", "CTS-10"} {
			r.skip(id, "ClientTrustState capability not supplied")
		}
		return
	}

	for _, id := range []string{"CTS-5", "CTS-8", "CTS-9"} {
		r.skip(id, "not black-box observable (no injection seam; see package documentation)")
	}

	profile := NewTrustProfile()
	anchors := newKitAnchors()
	clock := f.Now()
	baselineNow := clock() // one deterministic baseline sample for the run

	// record1/record2 strictly extend the empty anchor chain.
	// record1Alt/record2Alt form a second VALID chain anchored at the same
	// checkpoint but with a different first wire: the CTS-1 non-prefix
	// oracle needs a desired snapshot that is valid on its own, longer than
	// expected, and whose first wire differs from the stored chain.
	record1, err := rotation.CreateRecord(profile.Binding, profile.Checkpoint, anchors.s1, anchors.s2, 1000)
	if err != nil {
		t.Fatalf("conformance: rotation record 1: %v", err)
	}
	cp1 := rotation.Checkpoint{Ordinal: record1.Ordinal, Hash: record1.Hash, KID: record1.NewKID, PublicKey: record1.PublicKey, PublishedAt: record1.PublishedAt}
	record2, err := rotation.CreateRecord(profile.Binding, cp1, anchors.s2, anchors.s3, 1100)
	if err != nil {
		t.Fatalf("conformance: rotation record 2: %v", err)
	}
	record1Alt, err := rotation.CreateRecord(profile.Binding, profile.Checkpoint, anchors.s1, anchors.s3, 1000)
	if err != nil {
		t.Fatalf("conformance: rotation record 1 alt: %v", err)
	}
	cp1Alt := rotation.Checkpoint{Ordinal: record1Alt.Ordinal, Hash: record1Alt.Hash, KID: record1Alt.NewKID, PublicKey: record1Alt.PublicKey, PublishedAt: record1Alt.PublishedAt}
	record2Alt, err := rotation.CreateRecord(profile.Binding, cp1Alt, anchors.s3, anchors.s2, 1100)
	if err != nil {
		t.Fatalf("conformance: rotation record 2 alt: %v", err)
	}

	// open asserts the factory store sits at the baseline and returns it
	// with the store-reported guard clock.
	open := func(id string) (rotationclient.ClientTrustState, rotation.TrustSnapshot, rotation.ClockTuple, bool) {
		state := capable.NewClientTrustState(t)
		snapshot, guard, err := state.Snapshot()
		if err != nil {
			r.fail(id, "initial Snapshot failed: %v", err)
			return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
		}
		want, err := profile.Baseline(baselineNow)
		if err != nil {
			r.fail(id, "baseline fixture invalid: %v", err)
			return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
		}
		if len(snapshot.Records) != 0 || snapshot.Revision != 1 || snapshot.Head != want.Head ||
			len(snapshot.Keys) != 1 || snapshot.Keys[0].KID != profile.Checkpoint.KID ||
			snapshot.Binding != profile.Binding || snapshot.Window != profile.Window || snapshot.Checkpoint != profile.Checkpoint {
			r.fail(id, "store is not at the TrustProfile baseline (records=%d revision=%d)", len(snapshot.Records), snapshot.Revision)
			return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
		}
		if snapshot.Clock.Unsafe || snapshot.Clock.Revision != 1 || snapshot.Clock.HighWater != baselineNow {
			r.fail(id, "baseline clock mismatch: high-water=%d revision=%d unsafe=%v; want %d/1/false (implementations must derive the guard clock from Factory.Now())",
				snapshot.Clock.HighWater, snapshot.Clock.Revision, snapshot.Clock.Unsafe, baselineNow)
			return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
		}
		expected, err := profile.Baseline(guard.HighWater)
		if err != nil {
			r.fail(id, "baseline fixture invalid: %v", err)
			return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
		}
		return state, expected, guard, true
	}

	// extend returns base strictly extended by rec, clock unchanged. Keys are
	// derived exactly like rotation's own model (rotation/trust.go
	// ValidateTrustSnapshot): every base key is cloned INCLUDING its
	// KnownCutoff (deep-copied), the prior head key's KnownCutoff is set to
	// rec.ActivatesAt (it retires exactly when the new key activates), and the
	// new key is appended from the record's ordinal/KID/public key with
	// NotBefore = rec.ActivatesAt.
	extend := func(base rotation.TrustSnapshot, rec rotation.Record) (rotation.TrustSnapshot, error) {
		next := base
		next.Records = append(append([]string{}, base.Records...), rec.Wire)
		next.Head = rotation.ResultCursor{Ordinal: rec.Ordinal, Hash: rec.Hash}
		next.Revision = base.Revision + 1
		keys := make([]rotation.TrustKey, len(base.Keys), len(base.Keys)+1)
		for i, k := range base.Keys {
			keys[i] = k
			if k.KnownCutoff != nil {
				cutoff := *k.KnownCutoff
				keys[i].KnownCutoff = &cutoff
			}
		}
		cutoff := rec.ActivatesAt
		keys[len(keys)-1].KnownCutoff = &cutoff
		keys = append(keys, rotation.TrustKey{Ordinal: rec.Ordinal, KID: rec.NewKID, PublicKey: rec.PublicKey, NotBefore: rec.ActivatesAt})
		next.Keys = keys
		return rotation.ValidateTrustSnapshot(next, profile.Binding, profile.Window, profile.Checkpoint)
	}

	// CTS-1: CAS refuses rotation_state_changed when desired does not
	// strictly prefix-extend expected.Records, and when the stored bytes
	// differ from expected's encoding.
	func() {
		state, expected, guard, ok := open("CTS-1")
		if !ok {
			return
		}
		desired, err := extend(expected, record1)
		if err != nil {
			r.fail("CTS-1", "fixture extension invalid: %v", err)
			return
		}
		if !fxCASCommit(r, "CTS-1", state, expected, desired, guard) {
			return
		}
		// Non-prefix half: the stored snapshot now HAS a record; desired is
		// a valid, LONGER chain whose first wire differs from the stored
		// chain, so only the exact-prefix element check can refuse it (the
		// length check alone passes). Stored bytes equal expected's encoding.
		stored, guard1, err := state.Snapshot()
		if err != nil {
			r.fail("CTS-1", "Snapshot after commit failed: %v", err)
			return
		}
		alt1, err := extend(expected, record1Alt)
		if err != nil {
			r.fail("CTS-1", "fixture alt chain invalid: %v", err)
			return
		}
		alt2, err := extend(alt1, record2Alt)
		if err != nil {
			r.fail("CTS-1", "fixture alt chain invalid: %v", err)
			return
		}
		// Exact-record same-length half: desiredNoExtend is a copy of the
		// STORED snapshot with the SAME Records (exact prefix match) and
		// Revision = stored.Revision+1, so the desired-revision precondition
		// passes and a revision-equality refusal cannot fire. It is a VALID
		// snapshot (ValidateTrustSnapshot only re-derives keys/head from the
		// stored records) that does NOT strictly prefix-extend the stored
		// records — the record-count/extension predicate is the ONLY element
		// that can refuse it. The old probe's equal-length desired was an
		// ALTERNATE chain whose prefix bytes differed, so it was still
		// rejected by the prefix comparison and a missing length check
		// slipped through.
		desiredNoExtend := stored
		desiredNoExtend.Records = append([]string{}, stored.Records...)
		desiredNoExtend.Revision = stored.Revision + 1
		desiredNoExtend, err = rotation.ValidateTrustSnapshot(desiredNoExtend, profile.Binding, profile.Window, profile.Checkpoint)
		if err != nil {
			r.fail("CTS-1", "fixture same-length stored-chain invalid: %v", err)
			return
		}
		if !fxCASRefused(r, "CTS-1", state, stored, desiredNoExtend, guard1, "rotation_state_changed") {
			return
		}
		if !fxCASRefused(r, "CTS-1", state, stored, alt2, guard1, "rotation_state_changed") {
			return
		}
		// Revision-only expected-vs-stored half: alt1 is a VALID chain at the
		// SAME revision as the stored snapshot (revision = records+1) but with
		// different canonical bytes; alt2 strictly extends alt1, so
		// expected.Revision matches the CURRENT stored revision and only a
		// stored-bytes-vs-expected-encoding comparison can refuse. The previous
		// probe never submitted a same-revision, different-byte expected, so a
		// revision-only comparator passed it.
		if !fxCASRefused(r, "CTS-1", state, alt1, alt2, guard1, "rotation_state_changed") {
			return
		}
		// Stale-byte half: re-CAS with the pre-commit expected.
		if !fxCASRefused(r, "CTS-1", state, expected, desired, guard, "rotation_state_changed") {
			return
		}
		r.pass("CTS-1")
	}()

	// CTS-2: CAS precondition checks. The isolable preconditions
	// (next-revision, desired-clock equality, fenced-desired) execute. The
	// remaining halves — expected.Revision at the MaxOrdinal, a fenced
	// expected, and stored-guard equality/unsafe — cannot be built without
	// tripping ValidateTrustSnapshot bytes/compatibility checks first. The
	// TrustClockCompatible half is additionally NOT isolable from the
	// stored-guard check: supplying a below-guard clock also fails the
	// stored-guard-equality precondition, and both refusals are the same
	// rotation_state_changed, so the compatibility element cannot be
	// distinguished and is conservatively reported skipped (never claimed as
	// tested) under the same stable ID.
	r.skip("CTS-2", "expected.Revision==MaxOrdinal, fenced-expected, and stored-guard equality/unsafe halves are masked by snapshot validation; the TrustClockCompatible half is not isolable (a below-guard clock fails stored-guard equality identically); only the next-revision, desired-clock-equality, and fenced-desired halves execute")
	func() {
		state, expected, guard, ok := open("CTS-2")
		if !ok {
			return
		}
		desired, err := extend(expected, record1)
		if err != nil {
			r.fail("CTS-2", "fixture extension invalid: %v", err)
			return
		}
		// Revision must advance by exactly one.
		skipRev := desired
		skipRev.Revision = expected.Revision + 2
		skipRev, err = rotation.ValidateTrustSnapshot(skipRev, profile.Binding, profile.Window, profile.Checkpoint)
		if err != nil {
			r.fail("CTS-2", "fixture build failed: %v", err)
			return
		}
		if !fxCASRefused(r, "CTS-2", state, expected, skipRev, guard, "rotation_state_changed") {
			return
		}
		// desired.Clock must equal the supplied clock.
		wrongClock := desired
		wrongClock.Clock = rotation.ClockTuple{Binding: profile.Binding, Window: profile.Window, HighWater: guard.HighWater, Revision: guard.Revision + 1}
		if !fxCASRefused(r, "CTS-2", state, expected, wrongClock, guard, "rotation_state_changed") {
			return
		}
		// Neither snapshot may be fenced.
		fenced := desired
		fenced.Fenced = true
		if !fxCASRefused(r, "CTS-2", state, expected, fenced, guard, "rotation_state_changed") {
			return
		}
		// NOTE: the TrustClockCompatible half is NOT exercised — see the skip
		// reason above: a below-guard supplied clock also fails the stored-guard
		// precondition and the two refusals are indistinguishable.
		r.pass("CTS-2")
	}()

	// CTS-3: whole-snapshot atomic CAS — concurrent attempts on the same
	// expected: exactly one succeeds, the others get rotation_state_changed.
	func() {
		state, expected, guard, ok := open("CTS-3")
		if !ok {
			return
		}
		desired, err := extend(expected, record1)
		if err != nil {
			r.fail("CTS-3", "fixture extension invalid: %v", err)
			return
		}
		const workers = 4
		errs := make([]error, workers)
		done := make(chan int, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			go func(i int) {
				<-start
				errs[i] = state.CompareAndSwap(expected, desired, guard)
				done <- i
			}(i)
		}
		close(start)
		for i := 0; i < workers; i++ {
			<-done
		}
		wins, refused, other := 0, 0, 0
		for _, casErr := range errs {
			var re *rotation.Error
			switch {
			case casErr == nil:
				wins++
			case errors.As(casErr, &re) && re.Code == "rotation_state_changed":
				refused++
			default:
				other++
				t.Logf("CTS-3: unexpected CAS error: %v", casErr)
			}
		}
		if wins != 1 || refused != workers-1 || other != 0 {
			r.fail("CTS-3", "concurrent CAS: wins=%d refused=%d other=%d; want 1/%d/0", wins, refused, other, workers-1)
			return
		}
		// The single winner must have committed the ENTIRE desired snapshot:
		// records, head, keys (incl. KnownCutoff/NotBefore metadata), and the
		// clock/revision — asserted via canonical EncodeTrustSnapshot equality,
		// which covers every metadata field at once.
		got, guardAfter, err := state.Snapshot()
		if err != nil {
			r.fail("CTS-3", "Snapshot after the winning CAS failed: %v", err)
			return
		}
		gotBytes, encErr := rotation.EncodeTrustSnapshot(got, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			r.fail("CTS-3", "committed snapshot encoding failed: %v", encErr)
			return
		}
		wantBytes, encErr := rotation.EncodeTrustSnapshot(desired, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			r.fail("CTS-3", "desired snapshot encoding failed: %v", encErr)
			return
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			r.fail("CTS-3", "Snapshot after the single winning CAS does not canonically equal the fully committed desired snapshot (records/head/keys/clock drifted)")
			return
		}
		if guardAfter != guard {
			r.fail("CTS-3", "guard clock after the winning CAS = %+v; want the pre-CAS guard tuple exactly (clock/revision changed by the losing attempts)", guardAfter)
			return
		}
		r.pass("CTS-3")
	}()

	// CTS-4: a committed CAS is visible to the next Snapshot.
	func() {
		state, expected, guard, ok := open("CTS-4")
		if !ok {
			return
		}
		desired, err := extend(expected, record1)
		if err != nil {
			r.fail("CTS-4", "fixture extension invalid: %v", err)
			return
		}
		if !fxCASCommit(r, "CTS-4", state, expected, desired, guard) {
			return
		}
		got, _, err := state.Snapshot()
		if err != nil {
			r.fail("CTS-4", "Snapshot after commit failed: %v", err)
			return
		}
		// Compare the ENTIRE desired committed state — Keys (incl. pointer
		// KnownCutoff) and snapshot Clock included — via canonical
		// EncodeTrustSnapshot byte equality.
		gotBytes, encErr := rotation.EncodeTrustSnapshot(got, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			// A snapshot with missing/dropped Keys fails canonical encoding
			// BEFORE the byte comparison, so this refusal must still carry
			// the canonical-equality reason for mutant pinning.
			r.fail("CTS-4", "Snapshot does not canonically equal the committed desired snapshot: received snapshot encoding failed: %v", encErr)
			return
		}
		wantBytes, encErr := rotation.EncodeTrustSnapshot(desired, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			r.fail("CTS-4", "desired snapshot encoding failed: %v", encErr)
			return
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			r.fail("CTS-4", "Snapshot does not canonically equal the committed desired snapshot (revision %d, %d records, %d keys)", got.Revision, len(got.Records), len(got.Keys))
			return
		}
		r.pass("CTS-4")
	}()

	// CTS-6: CheckSnapshotClock compares stored bytes against expected's
	// encoding and refuses a mismatch with rotation_state_changed. The
	// guard-unavailable/unsafe precedence halves are not injectable and are
	// reported skipped with this same stable ID.
	r.skip("CTS-6", "guard-unavailable/unsafe precedence halves not injectable; only the snapshot-mismatch half executes")
	func() {
		state, expected, _, ok := open("CTS-6")
		if !ok {
			return
		}
		// Compare + fresh guard sample in one step; the returned tuple is the
		// store's current guard clock.
		guard, err := state.CheckSnapshotClock(expected)
		if err != nil {
			r.fail("CTS-6", "CheckSnapshotClock refused a matching snapshot: %v", err)
			return
		}
		desired, err := extend(expected, record1)
		if err != nil {
			r.fail("CTS-6", "fixture extension invalid: %v", err)
			return
		}
		// Same-revision different-bytes half: alt1 is valid at the same length
		// and revision as the post-commit stored snapshot (revision =
		// records+1) with a different first wire, so a revision-only comparator
		// would accept it; the stored-bytes-vs-expected-encoding comparison
		// must refuse it.
		alt1, err := extend(expected, record1Alt)
		if err != nil {
			r.fail("CTS-6", "fixture alt chain invalid: %v", err)
			return
		}
		if !fxCASCommit(r, "CTS-6", state, expected, desired, guard) {
			return
		}
		_, err = state.CheckSnapshotClock(expected)
		var re *rotation.Error
		if !errors.As(err, &re) || re.Code != "rotation_state_changed" {
			r.fail("CTS-6", "stale CheckSnapshotClock = %v; want rotation_state_changed", err)
			return
		}
		if _, err = state.CheckSnapshotClock(alt1); !errors.As(err, &re) || re.Code != "rotation_state_changed" {
			r.fail("CTS-6", "same-revision different-bytes CheckSnapshotClock = %v; want rotation_state_changed", err)
			return
		}
		r.pass("CTS-6")
	}()

	// CTS-7: guard-clock high-water. The equal-high-water half IS observable:
	// with the clock sample unchanged, CheckSnapshotClock must return the
	// pre-call guard tuple EXACTLY (no high-water advance, no revision bump,
	// no unsafe latch) and leave the snapshot untouched. The lower/out-of-range
	// sample and Unsafe-latch halves have no injection seam and are reported
	// skipped with this same stable ID.
	r.skip("CTS-7", "lower/out-of-range guard sample and Unsafe-latch halves not injectable; only the equal-high-water no-revision half executes")
	func() {
		state, expected, guard, ok := open("CTS-7")
		if !ok {
			return
		}
		before, _, err := state.Snapshot()
		if err != nil {
			r.fail("CTS-7", "pre-call Snapshot failed: %v", err)
			return
		}
		got, err := state.CheckSnapshotClock(expected)
		if err != nil {
			r.fail("CTS-7", "CheckSnapshotClock refused at an unchanged equal-high-water sample: %v", err)
			return
		}
		if got != guard {
			r.fail("CTS-7", "CheckSnapshotClock returned %+v; want the pre-call guard tuple exactly (high-water advanced, revision bumped, or unsafe latched)", got)
			return
		}
		after, guardAfter, err := state.Snapshot()
		if err != nil {
			r.fail("CTS-7", "post-call Snapshot failed: %v", err)
			return
		}
		if guardAfter != guard {
			r.fail("CTS-7", "post-call guard clock %+v; want the pre-call guard tuple exactly (stored guard state changed)", guardAfter)
			return
		}
		if after.Revision != before.Revision || after.Head != before.Head || after.Clock != before.Clock ||
			len(after.Records) != len(before.Records) || len(after.Keys) != len(before.Keys) {
			r.fail("CTS-7", "snapshot changed across the equal-high-water check")
			return
		}
		for i := range after.Records {
			if after.Records[i] != before.Records[i] {
				r.fail("CTS-7", "snapshot records changed across the equal-high-water check")
				return
			}
		}
		// Canonical full-snapshot comparison: catches ANY metadata drift the
		// per-field checks above cannot name (keys' KnownCutoff/NotBefore/
		// PublicKey, Checkpoint, Binding, Window, FormatVersion, Fenced).
		beforeBytes, encErr := rotation.EncodeTrustSnapshot(before, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			r.fail("CTS-7", "pre-call snapshot encoding failed: %v", encErr)
			return
		}
		afterBytes, encErr := rotation.EncodeTrustSnapshot(after, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			r.fail("CTS-7", "post-call snapshot encoding failed: %v", encErr)
			return
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			r.fail("CTS-7", "snapshot changed across the equal-high-water check (canonical encoding differs)")
			return
		}
		r.pass("CTS-7")
	}()

	// CTS-10: reopen — committed records and guard state persist; CAS
	// continues from the reopened snapshot.
	func() {
		rop := capable.NewReopenableClientTrustState(t)
		if hookless(t, rop) {
			r.skip("CTS-10", "no reopen hook")
			return
		}
		sess := newReopenSession(t, rop)
		state, expected, guard, ok := openAt(sess.current(), "CTS-10", profile, baselineNow, r)
		if !ok {
			return
		}
		desired, err := extend(expected, record1)
		if err != nil {
			r.fail("CTS-10", "fixture extension invalid: %v", err)
			return
		}
		if !fxCASCommit(r, "CTS-10", state, expected, desired, guard) {
			return
		}
		// Guard-advance half (OPTIONAL kit.TrustClockControl capability):
		// retarget the injected trust clock past the committed guard and
		// advance the persisted guard via CheckSnapshotClock with the
		// just-committed snapshot bytes — the snapshot bytes stay unchanged —
		// BEFORE close. A reopen that reconstructs/discards the independently
		// advanced guard from the snapshot clock is then observable as an exact
		// preclose-vs-reopened guard tuple mismatch below. Without the
		// capability this half is reported skipped (capability absent); the
		// committed-reopen persistence and guard-persistence halves still
		// execute either way.
		var advanced2 rotation.ClockTuple
		if ctl, hasCtl := f.(TrustClockControl); hasCtl && baselineNow+10 <= rotation.MaxTimestamp {
			// TWO strictly increasing advances: each CheckSnapshotClock must
			// return exactly HighWater=<fresh sample>, Revision=<previous>+1,
			// safe and strictly above the prior high-water. One re-deriving
			// startup advance at reopen can reproduce a SINGLE tuple, but not
			// two successive revisions — the pair of tuples pins the
			// independently advanced guard specifically.
			ctl.SetTrustClock(baselineNow + 5)
			first, err := state.CheckSnapshotClock(desired)
			if err != nil {
				r.fail("CTS-10", "guard-advance CheckSnapshotClock refused the committed snapshot: %v", err)
				return
			}
			if first.Unsafe || first.HighWater != baselineNow+5 || first.HighWater <= guard.HighWater || first.Revision != guard.Revision+1 {
				r.fail("CTS-10", "first guard advance returned %+v; want HighWater=%d strictly above %d and Revision=%d (initial guard %+v advanced exactly once)",
					first, baselineNow+5, guard.HighWater, guard.Revision+1, guard)
				return
			}
			ctl.SetTrustClock(baselineNow + 10)
			second, err := state.CheckSnapshotClock(desired)
			if err != nil {
				r.fail("CTS-10", "second guard-advance CheckSnapshotClock refused the committed snapshot: %v", err)
				return
			}
			if second.Unsafe || second.HighWater != baselineNow+10 || second.HighWater <= first.HighWater || second.Revision != first.Revision+1 {
				r.fail("CTS-10", "second guard advance returned %+v; want HighWater=%d strictly above %d and Revision=%d exactly once above %+v",
					second, baselineNow+10, first.HighWater, first.Revision+1, first)
				return
			}
			advanced2 = second
		}
		// Guard persistence across reopen: capture the preclose guard, then
		// compare it with the reopened guard — a guard that resets, re-derives,
		// or drifts across reopen must be caught. Before close, the SNAPSHOT
		// must still canonically equal the committed desired (the snapshot
		// clock must not have moved during the guard advances), and the
		// preclose guard must equal the SECOND returned tuple exactly.
		pre, preGuard, err := state.Snapshot()
		if err != nil {
			r.fail("CTS-10", "preclose Snapshot failed: %v", err)
			return
		}
		preBytes, encErr := rotation.EncodeTrustSnapshot(pre, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			r.fail("CTS-10", "preclose snapshot encoding failed: %v", encErr)
			return
		}
		desiredBytes, encErr := rotation.EncodeTrustSnapshot(desired, profile.Binding, profile.Window, profile.Checkpoint)
		if encErr != nil {
			r.fail("CTS-10", "desired snapshot encoding failed: %v", encErr)
			return
		}
		if !bytes.Equal(preBytes, desiredBytes) {
			r.fail("CTS-10", "preclose Snapshot does not canonically equal the committed desired snapshot (snapshot clock changed by the guard advances)")
			return
		}
		if _, hasCtl := f.(TrustClockControl); hasCtl && baselineNow+10 <= rotation.MaxTimestamp && preGuard != advanced2 {
			r.fail("CTS-10", "preclose guard clock %+v; want the second advanced tuple %+v exactly (one or both guard advances did not persist)",
				preGuard, advanced2)
			return
		}
		reopened, err := sess.reopen()
		if err != nil {
			r.fail("CTS-10", "%v", err)
			return
		}
		got, guard2, err := reopened.Snapshot()
		if err != nil {
			r.fail("CTS-10", "Snapshot after reopen failed: %v", err)
			return
		}
		if got.Revision != desired.Revision || len(got.Records) != len(desired.Records) {
			r.fail("CTS-10", "committed records lost across reopen")
			return
		}
		if got.Clock.Unsafe {
			r.fail("CTS-10", "guard state lost across reopen (clock latched Unsafe)")
			return
		}
		if guard2 != preGuard {
			r.fail("CTS-10", "reopened guard clock %+v; want the preclose guard tuple %+v exactly (guard state not persisted or re-derived across reopen)", guard2, preGuard)
			return
		}
		// A further CAS continues from the reopened snapshot.
		expected2, err := rotation.ValidateTrustSnapshot(got, profile.Binding, profile.Window, profile.Checkpoint)
		if err != nil {
			r.fail("CTS-10", "reopened snapshot invalid: %v", err)
			return
		}
		desired2, err := extend(expected2, record2)
		if err != nil {
			r.fail("CTS-10", "fixture extension invalid: %v", err)
			return
		}
		// desired.Clock must carry the (possibly independently advanced)
		// reopened guard tuple: the CAS precondition demands desired.Clock ==
		// clock exactly.
		desired2.Clock = guard2
		desired2, err = rotation.ValidateTrustSnapshot(desired2, profile.Binding, profile.Window, profile.Checkpoint)
		if err != nil {
			r.fail("CTS-10", "fixture extension invalid: %v", err)
			return
		}
		if !fxCASCommit(r, "CTS-10", reopened, expected2, desired2, guard2) {
			return
		}
		// Skipped halves: (a) uncertain-write recovery (rotation_state_unknown)
		// has no public fault-injection seam; (b) without the optional
		// TrustClockControl capability the guard-advance half cannot retarget
		// the clock mid-lane and is reported skipped instead.
		_, hasCtl := f.(TrustClockControl)
		switch {
		case hasCtl && baselineNow+10 <= rotation.MaxTimestamp:
			r.skip("CTS-10", "uncertain-write recovery half has no public fault-injection seam; committed reopen persistence, guard persistence, and the guard-advance (independent clock retarget) half asserted")
		case hasCtl:
			r.skip("CTS-10", "uncertain-write recovery half has no public fault-injection seam and the guard-advance half needs two advances below rotation.MaxTimestamp, which the supplied clock leaves no room for; committed reopen persistence and guard persistence asserted")
		default:
			r.skip("CTS-10", "uncertain-write recovery half has no public fault-injection seam and the guard-advance half needs the optional TrustClockControl capability (SetTrustClock), which was not supplied; committed reopen persistence and guard persistence asserted")
		}
		r.pass("CTS-10")
	}()
}

// openAt is the reopen-path variant of the baseline assertion: the handle is
// already owned by the caller's session.
func openAt(state rotationclient.ClientTrustState, id string, profile TrustProfile, baselineNow int64, r *reporter) (rotationclient.ClientTrustState, rotation.TrustSnapshot, rotation.ClockTuple, bool) {
	snapshot, guard, err := state.Snapshot()
	if err != nil {
		r.fail(id, "initial Snapshot failed: %v", err)
		return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
	}
	want, err := profile.Baseline(baselineNow)
	if err != nil {
		r.fail(id, "baseline fixture invalid: %v", err)
		return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
	}
	if len(snapshot.Records) != 0 || snapshot.Revision != 1 || snapshot.Head != want.Head ||
		len(snapshot.Keys) != 1 || snapshot.Keys[0].KID != profile.Checkpoint.KID ||
		snapshot.Clock.Revision != 1 || snapshot.Clock.HighWater != baselineNow {
		r.fail(id, "reopened handle is not at the TrustProfile baseline")
		return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
	}
	expected, err := profile.Baseline(guard.HighWater)
	if err != nil {
		r.fail(id, "baseline fixture invalid: %v", err)
		return nil, rotation.TrustSnapshot{}, rotation.ClockTuple{}, false
	}
	return state, expected, guard, true
}

func fxCASCommit(r *reporter, id string, state rotationclient.ClientTrustState, expected, desired rotation.TrustSnapshot, clock rotation.ClockTuple) bool {
	if err := state.CompareAndSwap(expected, desired, clock); err != nil {
		r.fail(id, "valid strict-prefix CAS refused: %v", err)
		return false
	}
	return true
}

func fxCASRefused(r *reporter, id string, state rotationclient.ClientTrustState, expected, desired rotation.TrustSnapshot, clock rotation.ClockTuple, code string) bool {
	err := state.CompareAndSwap(expected, desired, clock)
	var re *rotation.Error
	if !errors.As(err, &re) {
		r.fail(id, "CAS error = %v; want *rotation.Error coded %s", err, code)
		return false
	}
	if re.Code != code {
		r.fail(id, "CAS code = %s; want %s", re.Code, code)
		return false
	}
	return true
}

// kitSigner adapts an Ed25519 private key to the public rotation.Signer.
type kitSigner struct{ priv ed25519.PrivateKey }

func (s kitSigner) PublicKey() []byte {
	return append([]byte(nil), s.priv.Public().(ed25519.PublicKey)...)
}

func (s kitSigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}
