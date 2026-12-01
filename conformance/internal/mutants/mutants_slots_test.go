package mutants

// ClientTrustState (CTS-*) mutants (test-only; see mutants_test.go for the
// shared harness and the reference factories).

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"

	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	kit "github.com/PHPCraftdream/mcp-jack/conformance"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/rotation"
)

// ---------- CTS mutants ----------

func ctsMutant(t *testing.T, clauseID, wantReason string, f kit.Factory) {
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

// casAcceptSameLenNoExtend: CTS-1 — the strict-extension LENGTH check is
// broken ONLY on the same-length shape: after the inner CAS refuses, a
// desired with the SAME number of Records as expected and EXACT record-
// prefix equality is fabricated as accepted. The OLD kit probe's equal-
// length desired was an alternate chain whose prefix bytes DIFFERED, so it
// was still rejected by the prefix comparison and a missing length check
// passed unnoticed; the kit's new exact-record same-length desired (stored
// records + stored.Revision+1) is refusable ONLY by the length predicate,
// so this shape fails the mutant naturally. Longer desireds (strict
// extensions, alternate chains) and shorter ones delegate faithfully.
type casAcceptSameLenNoExtend struct {
	inner rotationclient.ClientTrustState
}

func (w casAcceptSameLenNoExtend) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w casAcceptSameLenNoExtend) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w casAcceptSameLenNoExtend) RawClock() (int64, error) { return w.inner.RawClock() }
func (w casAcceptSameLenNoExtend) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	err := w.inner.CompareAndSwap(e, d, c)
	if err != nil && len(d.Records) == len(e.Records) && len(e.Records) > 0 { // mutant: same-length exact-prefix desired accepted
		prefix := true
		for i := range e.Records {
			if d.Records[i] != e.Records[i] {
				prefix = false
				break
			}
		}
		if prefix {
			return nil
		}
	}
	return err
}

func TestMutantCTS1SameLenNoExtend(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return casAcceptSameLenNoExtend{next}
	}}
	ctsMutant(t, "CTS-1", "want *rotation.Error coded rotation_state_changed", f)
}

// casAcceptRevisionBytes: CTS-1 — the stored-bytes-vs-expected comparison is
// broken ONLY on the revision-only alternate-history shape: a CAS whose
// expected.Revision equals the CURRENT stored revision, whose canonical
// bytes differ from the stored snapshot, and whose desired is a VALID strict
// one-or-more prefix extension OF THE EXPECTED snapshot is fabricated as
// accepted. Both previously accepted shapes are delegated faithfully: the
// same-length desired half (expected == stored, desired an alternate chain
// of the SAME length that does not extend stored records) is rejected here
// because desired is not a strict extension of expected; and a LONGER
// desired that is not a prefix extension of expected is rejected here too.
// The OLD comparator accepted any same-revision different-byte expected
// whose desired merely did not extend the STORED records, so both delegated
// shapes were wrongly accepted and the revision-only defect passed; the
// kit's new CTS-1 revision-only half (expected=alt1, desired=alt2) pins it.
// Target reason unchanged ("want *rotation.Error coded
// rotation_state_changed").
type casAcceptRevisionBytes struct {
	inner       rotationclient.ClientTrustState
	mu          sync.Mutex
	storedRev   uint64
	storedBytes []byte
	storedRecs  []string
	armed       bool
}

func (w *casAcceptRevisionBytes) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w *casAcceptRevisionBytes) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w *casAcceptRevisionBytes) RawClock() (int64, error) { return w.inner.RawClock() }
func (w *casAcceptRevisionBytes) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	err := w.inner.CompareAndSwap(e, d, c)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err == nil { // track the freshly committed stored state
		if b, encErr := rotation.EncodeTrustSnapshot(d, trustProfile.Binding, trustProfile.Window, trustProfile.Checkpoint); encErr == nil {
			w.armed, w.storedRev, w.storedBytes, w.storedRecs = true, d.Revision, b, append([]string(nil), d.Records...)
		}
		return err
	}
	if !w.armed || e.Revision != w.storedRev {
		return err
	}
	eBytes, encErr := rotation.EncodeTrustSnapshot(e, trustProfile.Binding, trustProfile.Window, trustProfile.Checkpoint)
	if encErr != nil || bytes.Equal(eBytes, w.storedBytes) {
		return err
	}
	// Mutant: accept ONLY the revision-only expected-vs-stored shape —
	// e.Revision matches the stored revision, canonical e bytes differ from
	// the stored snapshot, and desired is a strict one-or-more prefix
	// extension of e (measured against e, not the stored records).
	extends := len(d.Records) > len(e.Records)
	if extends {
		for i := range e.Records {
			if d.Records[i] != e.Records[i] {
				extends = false
			}
		}
	}
	if extends { // mutant: revision-only alternate-history CAS accepted
		return nil
	}
	return err
}

func TestMutantCTS1RevisionBytes(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return &casAcceptRevisionBytes{inner: next}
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

// casPhantomWinner: CTS-3 — the winning concurrent CAS reports SUCCESS
// WITHOUT committing desired (the wrapper fabricates the reply without
// delegating), while the other three concurrent attempts are fabricated as
// rotation_state_changed refusals. The reply shape stays exactly 1 win /
// 3 refusals, so the OLD probe — which counted replies only — accepted the
// lost commit; the kit's new canonical full-snapshot comparison of the
// post-CAS Snapshot against desired rejects it. Gated to instance ordinal 2
// (the CTS-3 clause's own ClientTrustState, third NewClientTrustState call
// in lane order) so every single-CAS clause (CTS-1/4, CTS-10's first CAS)
// passes through faithfully.
type casPhantomWinner struct {
	inner rotationclient.ClientTrustState
	mu    sync.Mutex
	keys  map[string]int
}

func (w *casPhantomWinner) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w *casPhantomWinner) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w *casPhantomWinner) RawClock() (int64, error) { return w.inner.RawClock() }
func (w *casPhantomWinner) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	key := fmt.Sprintf("%v|%v|%v", e, d, c)
	w.mu.Lock()
	w.keys[key]++
	n := w.keys[key]
	w.mu.Unlock()
	if n == 1 { // mutant: success reported, desired never committed
		return nil
	}
	return &rotation.Error{Code: "rotation_state_changed"} // fabricated loser replies
}

func TestMutantCTS3PhantomWinner(t *testing.T) {
	f := &trustFactory{
		mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
			return &casPhantomWinner{inner: next, keys: map[string]int{}}
		},
		ordinalGate: true, mutateOrdinal: 2,
	}
	ctsMutant(t, "CTS-3", "does not canonically equal", f)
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
	f := &trustFactory{
		mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
			return &snapshotHider{inner: next}
		},
		// Gated to instance ordinal 3 (the CTS-4 clause's own
		// ClientTrustState) like snapshotKeyDropper: un-gated, the hider also
		// hides CTS-3's winning commit from the newly strengthened canonical
		// readback, and the mutant would be rejected by CTS-3 instead of its
		// target clause (requireRejected demands target-only).
		ordinalGate: true, mutateOrdinal: 3,
	}
	ctsMutant(t, "CTS-4", "Snapshot does not canonically equal", f)
}

// snapshotKeyDropper: CTS-4 — after a successful CAS the snapshot is served
// with the NEWLY COMMITTED trusted key DROPPED, while the committed
// revision, head, records, and clock are all left intact. The dropped Keys
// slice makes EncodeTrustSnapshot refuse the RECEIVED snapshot before any
// byte comparison, so the kit's CTS-4 encoding-failure refusal carries the
// canonical-equality reason. The OLD CTS-4
// oracle compared only revision/head/record-count fields and never compared
// keys, so a committed CAS that lost its new trusted key passed; the kit's
// canonical EncodeTrustSnapshot full-snapshot comparison (keys and pointer
// metadata included) fails on the encoding mismatch. Gated to instance
// ordinal 3 (the CTS-4 clause's own ClientTrustState) so CTS-3's concurrent
// winner and CTS-1's commit (each followed by a Snapshot) stay faithful.
type snapshotKeyDropper struct {
	inner    rotationclient.ClientTrustState
	mu       sync.Mutex
	armed    bool
	wantKeys int
}

func (w *snapshotKeyDropper) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	snap, guard, err := w.inner.Snapshot()
	w.mu.Lock()
	armed, wantKeys := w.armed, w.wantKeys
	w.mu.Unlock()
	if armed && len(snap.Keys) == wantKeys && len(snap.Keys) > 0 { // mutant: new key dropped
		snap.Keys = snap.Keys[:len(snap.Keys)-1]
	}
	return snap, guard, err
}
func (w *snapshotKeyDropper) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w *snapshotKeyDropper) RawClock() (int64, error) { return w.inner.RawClock() }
func (w *snapshotKeyDropper) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	err := w.inner.CompareAndSwap(e, d, c)
	if err == nil {
		w.mu.Lock()
		w.armed, w.wantKeys = true, len(d.Keys)
		w.mu.Unlock()
	}
	return err
}

func TestMutantCTS4KeyDropper(t *testing.T) {
	f := &trustFactory{
		mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
			return &snapshotKeyDropper{inner: next}
		},
		ordinalGate: true, mutateOrdinal: 3,
	}
	// Mutant: the received snapshot's committed key is dropped, so
	// EncodeTrustSnapshot rejects it before the byte comparison; the kit's
	// refusal pins the canonical-equality prefix exactly.
	ctsMutant(t, "CTS-4", "Snapshot does not canonically equal", f)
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

// clockRevisionOnly: CTS-6 — CheckSnapshotClock compares REVISIONS ONLY: an
// expected snapshot at the SAME revision as the stored one is accepted even
// when its canonical bytes differ from the stored snapshot (the OLD CTS-6
// probe only passed an OLDER-revision expected, so this comparator passed);
// a different revision delegates faithfully, so the kit's stale half still
// refuses and only the new same-revision different-bytes half detects the
// defect ("same-revision different-bytes CheckSnapshotClock").
type clockRevisionOnly struct {
	inner rotationclient.ClientTrustState
}

func (w clockRevisionOnly) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	return w.inner.Snapshot()
}
func (w clockRevisionOnly) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	snap, guard, snapErr := w.inner.Snapshot()
	if snapErr == nil && snap.Revision == e.Revision { // mutant: revision-only compare
		return guard, nil
	}
	return w.inner.CheckSnapshotClock(e)
}
func (w clockRevisionOnly) RawClock() (int64, error) { return w.inner.RawClock() }
func (w clockRevisionOnly) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	return w.inner.CompareAndSwap(e, d, c)
}

func TestMutantCTS6RevisionOnly(t *testing.T) {
	f := &trustFactory{mutate: func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		return clockRevisionOnly{next}
	}}
	ctsMutant(t, "CTS-6", "same-revision different-bytes", f)
}

// casEqualSampleRevisionBump: CTS-7 — the equal-high-water no-revision half:
// a CheckSnapshotClock at an unchanged sample mutates the STORED guard
// state: the returned tuple stays faithful (so the runner's immediate
// return-value check passes) but every subsequent Snapshot reports a guard
// tuple with a bumped Revision — modeling real persisted/observable guard
// drift. To keep every other clause's store faithful, the bump fires only
// on an instance that served TWO OR MORE Snapshot calls before its
// CheckSnapshotClock: the CTS-7 clause is the only one with that shape
// (CTS-6's instance serves exactly one Snapshot before its first
// CheckSnapshotClock; CTS-1/CTS-4 call Snapshot twice but never
// CheckSnapshotClock; CTS-10's initial handle never CheckSnapshotClocks).
// CTS-5/8/9 remain kit-reported skips.
type casEqualSampleRevisionBump struct {
	inner  rotationclient.ClientTrustState
	mu     sync.Mutex
	snaps  int
	bumped bool
}

func (w *casEqualSampleRevisionBump) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	w.mu.Lock()
	w.snaps++
	w.mu.Unlock()
	snapshot, guard, err := w.inner.Snapshot()
	w.mu.Lock()
	bumped := w.bumped
	w.mu.Unlock()
	if bumped { // mutant: the guard revision is durably/observably advanced
		guard.Revision++
	}
	return snapshot, guard, err
}
func (w *casEqualSampleRevisionBump) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	tuple, err := w.inner.CheckSnapshotClock(e)
	w.mu.Lock()
	// mutant: the equal-sample check silently advances the STORED guard
	// revision; the returned tuple itself stays faithful, so the runner
	// reaches the subsequent Snapshot and fails at the persisted-guard
	// comparison ("post-call guard clock"), not at the return-value check.
	w.bumped = w.bumped || (err == nil && w.snaps >= 2)
	w.mu.Unlock()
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
	ctsMutant(t, "CTS-7", "post-call guard clock", f)
}

// trustClockFactory is a trustFactory whose trust clock is MUTABLE through
// the kit's optional TrustClockControl capability: Factory.Now and every
// ordinary/reopen trust constructor (durable.TrustOptions.Now) sample the
// same per-factory durableClock, so kit SetTrustClock retargets the guard
// clock mid-clause for the CTS-10 guard-advance half.
type trustClockFactory struct {
	trustFactory
}

func newTrustClockFactory() *trustClockFactory {
	f := &trustClockFactory{trustFactory{clock: newDurableClock()}}
	return f
}

func (f *trustClockFactory) SetTrustClock(now int64) { f.trustFactory.clock.set(now) }
func (f *trustClockFactory) Now() func() int64       { return f.trustFactory.trustNow() }

// reconstructGuardReopen: CTS-10 — the reopened handle DISCARDS the
// independently advanced persisted guard and models the ACTUAL reopen the
// defect performs: it RECONSTRUCTS its guard clock from the snapshot's own
// committed clock (Snapshot's guard = snap.Clock) and then performs the
// ordinary SINGLE startup-clock advance every OpenTrust does
// (rotationstore/trust.go:498): one +startup high-water move and one
// revision bump, iff startup > snap.Clock.HighWater. Its subsequent CAS
// delegates using that reconstructed internal clock so the follow-up commit
// succeeds. The OLD probe made ONE explicit advance before close, and the
// one-sample reopen re-advance at the SAME sample happened to reconstruct
// exactly the same tuple, so the defect passed; the kit's TWO explicit
// strictly-increasing advances (baseline+5 then baseline+10) yield a
// preclose guard two revisions ahead of any single re-derivation, and the
// exact preclose-vs-reopened guard comparison fails specifically.
type reconstructGuardReopen struct {
	inner   rotationclient.ClientTrustState
	startup int64
}

func (w reconstructGuardReopen) Snapshot() (rotation.TrustSnapshot, rotation.ClockTuple, error) {
	snap, _, err := w.inner.Snapshot()
	if err != nil {
		return snap, rotation.ClockTuple{}, err
	}
	guard := snap.Clock // mutant: guard re-derived from the snapshot clock
	if w.startup > guard.HighWater {
		guard.HighWater = w.startup // mutant: the ordinary startup advance
		guard.Revision++
	}
	return snap, guard, nil
}
func (w reconstructGuardReopen) CheckSnapshotClock(e rotation.TrustSnapshot) (rotation.ClockTuple, error) {
	return w.inner.CheckSnapshotClock(e)
}
func (w reconstructGuardReopen) RawClock() (int64, error) { return w.inner.RawClock() }
func (w reconstructGuardReopen) CompareAndSwap(e, d rotation.TrustSnapshot, c rotation.ClockTuple) error {
	err := w.inner.CompareAndSwap(e, d, d.Clock) // mutant: delegates with the reconstructed clock
	// The wrapper cannot reset the underlying reference file's advanced persisted
	// guard through the public API, so it models the public behavior of a reopened
	// store whose guard was reconstructed/lost: when the requested guard matches
	// the desired clock and the underlying CAS refuses with
	// rotation_state_changed (persisted-guard mismatch), the reconstructed guard
	// IS the reset the defect performs, and the CAS result is fabricated as success.
	// The kit's NEW guard check (preclose vs reopened tuple) fails BEFORE this
	// follow-up CAS is ever reached, so the fabrication only preserves the old
	// probe's passing path.
	var re *rotation.Error
	if err != nil && errors.As(err, &re) && re.Code == "rotation_state_changed" && d.Clock == c {
		return nil // mutant: CAS accepted at the reconstructed (lost) guard seam
	}
	return err
}

// closeStore exposes the closable raw store through the mutant wrapper so
// kit.Reopenable.Close never panics on a type assertion (see unwrapTrustState).
func (w reconstructGuardReopen) closeStore() *durable.TrustStore {
	return w.inner.(*durable.TrustStore)
}

func TestMutantCTS10(t *testing.T) {
	f := newTrustClockFactory() // implements kit.TrustClockControl: the guard-advance half executes
	f.trustFactory.reopenMangle = func(next rotationclient.ClientTrustState) rotationclient.ClientTrustState {
		// Startup sample as the reopened store would sample it during Open:
		// the current factory clock (the kit's last SetTrustClock target,
		// baselineNow+10), driving the modeled ordinary startup advance.
		return reconstructGuardReopen{inner: next, startup: f.trustFactory.clock.sample()}
	}
	// Mutant target: the exact preclose-vs-reopened GUARD comparison — the
	// reopened guard was reconstructed from the snapshot clock instead of
	// persisting the independently advanced preclose guard (not a cleanup
	// failure, panic, or generic Snapshot error; the follow-up CAS even
	// succeeds via the reconstructed clock).
	ctsMutant(t, "CTS-10", "reopened guard clock", f)
}
