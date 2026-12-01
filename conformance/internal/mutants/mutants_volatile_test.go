package mutants

// Volatile nonce reference-lane mutants (test-only; see mutants_test.go for
// the shared harness, reference factories and expected lane outcomes).
// Each flag mutant is gated to its own clause's fixture kid identities so
// the wrapped store stays conforming in every other clause.

import (
	"strings"
	"sync"
	"testing"

	kit "github.com/PHPCraftdream/mcp-jack/conformance"
)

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
// selected per clause. Each flag is exactly one clause mutant, gated to that
// clause's fixture kid identities: the lane wraps EVERY clause's fresh store
// with the same mutant flag, so ungated behavior would fail unrelated
// clauses (their seed admissions would be refused), masking the target.
type mutVolatile struct {
	mu           sync.Mutex
	seen         map[string]int64
	admits       map[string]int
	maxNow       int64 // NA-11 clamp mutant: prior observed caller sample
	firstReplay  bool  // NA-1: first use reported as replay
	replayFresh  bool  // NA-2: replay reported as fresh
	exclusive    bool  // NA-3: boundary compare now < retainUntil
	refresh      bool  // NA-4: replay refreshes retention
	ignoreKid    bool  // NA-5: key is nonce only (no kid scoping)
	doubleFresh  bool  // NA-6: a duplicate concurrent admission also wins
	collideFresh bool  // NA-7: colliding second identity also wins
	purgeAll     bool  // NA-10: purge deletes live entries
	purgeCount   bool  // NA-10: purge counts expired entries but deletes nothing
	purgeIncl    bool  // NA-10: purge also deletes retainUntil == now
	clampNow     bool  // NA-11: backwards caller now clamped to prior observed sample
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
	case "NA-10-count":
		m.purgeCount = true
	case "NA-10-inclusive":
		m.purgeIncl = true
	case "NA-11":
		m.clampNow = true
	default:
		panic("unknown volatile mutant " + flag)
	}
	return m
}

func (m *mutVolatile) CheckAndRecord(kid, nonce string, now, retainUntil int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// NA-11 mutant: backwards caller time is clamped UP to the prior
	// observed caller sample (NA-11 lane kids only). The previous probe's
	// replay sat at the inclusive deadline itself, where clamped and
	// supplied samples agree, so this clamp was missed; the kit now uses a
	// second pair whose deadline lies strictly between the two samples.
	if m.clampNow && strings.HasPrefix(kid, "NA-11") {
		if now < m.maxNow { // mutant: clamp backwards now to the prior sample
			now = m.maxNow
		}
		if now > m.maxNow {
			m.maxNow = now
		}
	}
	mk := kid
	if m.ignoreKid && (kid == "kid-a" || kid == "kid-b") { // NA-5 lane kids only
		mk = "shared"
	}
	key := mk + "\x00" + nonce
	if m.firstReplay && kid == "NA-1" && m.admits[key] == 0 {
		m.admits[key]++
		return true, nil
	}
	if m.doubleFresh && kid == "NA-6" && m.admits[key] == 1 {
		// mutant: the second admission of the pair also wins
		m.admits[key]++
		return false, nil
	}
	if m.collideFresh && kid == "NA-7" && m.admits[key] == 1 {
		// mutant: the colliding second identity also wins
		m.admits[key]++
		return false, nil
	}
	if until, ok := m.seen[key]; ok {
		live := now <= until
		if m.exclusive && kid == "NA-3" {
			live = now < until
		}
		if live {
			if m.refresh && kid == "NA-4" {
				m.seen[key] = retainUntil
			}
			if m.replayFresh && kid == "NA-2" {
				return false, nil
			}
			m.admits[key]++
			return true, nil
		}
	}
	retain := retainUntil
	m.seen[key] = retain
	m.admits[key]++
	return false, nil
}

func (m *mutVolatile) Purge(now int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	deleted := 0
	for key, until := range m.seen {
		kid := key
		if i := strings.Index(key, "\x00"); i >= 0 {
			kid = key[:i]
		}
		mutant := m.purgeAll && (kid == "a" || kid == "b" || kid == "live") || // NA-10 lane kids only
			((m.purgeCount || m.purgeIncl) && (kid == "a" || kid == "b" || kid == "edge" || kid == "live"))
		if !mutant { // conforming: delete strictly expired entries
			if until < now {
				delete(m.seen, key)
				deleted++
			}
			continue
		}
		if m.purgeCount { // mutant: count expired entries without deleting them
			if until < now {
				deleted++
			}
			continue
		}
		if m.purgeIncl { // mutant: inclusive boundary also deletes retainUntil == now
			if until <= now {
				delete(m.seen, key)
				deleted++
			}
			continue
		}
		// purgeAll: delete every entry, live or expired
		delete(m.seen, key)
		deleted++
	}
	return deleted, nil
}

// Volatile mutant target reasons, computed from conformance/nonce.go: the
// exact stable failure text each mutant induces in its own clause.
func volatileMutant(t *testing.T, clauseID, wantReason string) {
	volatileMutantFlag(t, clauseID, clauseID, wantReason)
}

func volatileMutantFlag(t *testing.T, clauseID, flag, wantReason string) {
	t.Helper()
	f := &volatileMutantFactory{base: volatileRefFactory{}, wrap: func(kit.VolatileNonceRef) kit.VolatileNonceRef {
		return newMutVolatile(flag)
	}}
	requireRejected(t, runKit(t, "mutant-"+flag, f, kit.RunNonceVolatileReference), clauseID, wantReason)
}

func TestMutantNA1Volatile(t *testing.T) {
	volatileMutant(t, "NA-1", "first use of a pair reported replay")
}
func TestMutantNA2Volatile(t *testing.T) { volatileMutant(t, "NA-2", "same live pair reported fresh") }
func TestMutantNA3Volatile(t *testing.T) { volatileMutant(t, "NA-3", "want replay") }
func TestMutantNA4Volatile(t *testing.T) { volatileMutant(t, "NA-4", "retention was extended") }
func TestMutantNA5Volatile(t *testing.T) { volatileMutant(t, "NA-5", "second kid collided") }
func TestMutantNA6Volatile(t *testing.T) {
	volatileMutant(t, "NA-6", "exactly one fresh and one replay")
}
func TestMutantNA7Volatile(t *testing.T) {
	volatileMutant(t, "NA-7", "second identity on the same pair also won")
}
func TestMutantNA10Volatile(t *testing.T) {
	// Mutant: purge deletes even live entries (kids a, b, live; the boundary
	// entry "edge" is kept, so the pre-expiry and boundary proofs both pass)
	// and the deleted count is inflated to 3, so the first failure is the
	// count assertion (now placed AFTER both proofs in the kit) — the same
	// pinned reason as before, but now via the boundary fixture that also
	// separates the count-only and inclusive mutants.
	volatileMutant(t, "NA-10", "want the 2 expired ones")
}

func TestMutantNA10VolatileCountOnly(t *testing.T) {
	// Mutant: purge reports the expired count but deletes nothing. The old
	// probe re-admitted the purged entry only AFTER its expiry, where a
	// kept expired entry is indistinguishable from a deleted one, so this
	// defect was missed; the kit now probes at a pre-expiry supplied time.
	volatileMutantFlag(t, "NA-10", "NA-10-count", "purged entry still live")
}

func TestMutantNA10VolatileInclusive(t *testing.T) {
	// Mutant: purge deletes retainUntil == now too (inclusive boundary).
	// The old probe had no boundary entry at all and missed this defect; the
	// kit now proves the boundary entry survives the purge by replaying it
	// at now == retainUntil (BEFORE the later live probe whose opportunistic
	// sweep may legitimately drop it), and the count assertion moved AFTER
	// that proof, so the inclusive mutant fails specifically at the
	// boundary-preservation assertion, not at the count.
	volatileMutantFlag(t, "NA-10", "NA-10-inclusive", "boundary entry (retainUntil == purgeNow) not preserved")
}
func TestMutantNA11Volatile(t *testing.T) {
	// Mutant: a backwards caller now is clamped up to the prior observed
	// sample. The old NA-11 mutant used a wrong retention deadline instead
	// and was detected by the retention assertion; worse, the old probe's
	// replay sat AT the inclusive deadline, where clamped and supplied
	// samples give the same verdict, so a clamping store passed. The new
	// second pair's deadline lies strictly between the samples, and the
	// target reason now comes from the backward-now assertion itself.
	volatileMutant(t, "NA-11", "backwards now did not follow the supplied times")
}
