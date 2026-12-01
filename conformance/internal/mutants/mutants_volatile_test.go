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
		kid := key
		if i := strings.Index(key, "\x00"); i >= 0 {
			kid = key[:i]
		}
		live := !(m.purgeAll && (kid == "a" || kid == "b" || kid == "live")) // NA-10 lane kids only
		if !live || until < now {
			delete(m.seen, key)
			deleted++
		}
	}
	return deleted, nil
}

// Volatile mutant target reasons, computed from conformance/nonce.go: the
// exact stable failure text each mutant induces in its own clause.
func volatileMutant(t *testing.T, clauseID, wantReason string) {
	t.Helper()
	f := &volatileMutantFactory{base: volatileRefFactory{}, wrap: func(kit.VolatileNonceRef) kit.VolatileNonceRef {
		return newMutVolatile(clauseID)
	}}
	requireRejected(t, runKit(t, "mutant-"+clauseID, f, kit.RunNonceVolatileReference), clauseID, wantReason)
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
func TestMutantNA10Volatile(t *testing.T) { volatileMutant(t, "NA-10", "want the 2 expired ones") }
func TestMutantNA11Volatile(t *testing.T) { volatileMutant(t, "NA-11", "expired entry not refreshed") }
