package conformance

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// RunStateStore runs the StateStore lane: SS-1..10,12 (SS-11 is retired and
// never reused). SS-10 runs only when f also implements StateStoreReopenCap
// with a non-nil hook; otherwise SS-10 is reported skipped ("volatile").
// Every check builds a fresh store from the factory; cleanup runs via
// t.Cleanup. No wall-clock waits anywhere.
func RunStateStore(t testing.TB, f Factory, onSkip SkipReport) {
	t.Helper()
	r := newReporter(t, "state", onSkip)
	defer r.summary()

	stateReopenCap, hasReopen := f.(StateStoreReopenCap)

	// SS-1: a fresh factory yields an empty store, sorted.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		view := sc.Store.View()
		if len(view.Keys) != 0 || len(view.Invites) != 0 {
			r.fail("SS-1", "fresh store has %d keys, %d invites; want empty", len(view.Keys), len(view.Invites))
			return
		}
		r.pass("SS-1")
	}()

	// SS-2: Lookup of an unknown kid returns absent, never panics.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		entry, ok := sc.Store.Lookup("missing-kid")
		if ok {
			r.fail("SS-2", "Lookup of unknown kid reported found")
			return
		}
		if entry != (server.RegistryEntry{}) {
			r.fail("SS-2", "Lookup of unknown kid returned a non-zero entry: %+v", entry)
			return
		}
		r.pass("SS-2")
	}()

	// SS-3: Lookup returns a copy.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		kid := "ss3-kid"
		notBefore := int64(1234)
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(server.RegistryEntry{Kid: kid, Name: "original", NotBefore: &notBefore})
			return nil
		}); err != nil {
			r.fail("SS-3", "seed update failed: %v", err)
			return
		}
		entry, ok := sc.Store.Lookup(kid)
		if !ok {
			r.fail("SS-3", "seeded kid not found")
			return
		}
		if entry.NotBefore == nil {
			r.fail("SS-3", "seeded NotBefore missing from Lookup result")
			return
		}
		entry.Name = "mutated"
		*entry.NotBefore = 4321
		again, _ := sc.Store.Lookup(kid)
		if again.Name != "original" {
			r.fail("SS-3", "Lookup leaked a live reference (name now %q)", again.Name)
			return
		}
		if again.NotBefore == nil || *again.NotBefore != 1234 {
			now := "nil"
			if again.NotBefore != nil {
				now = fmt.Sprint(*again.NotBefore)
			}
			r.fail("SS-3", "Lookup leaked a live reference (NotBefore now %s)", now)
			return
		}
		r.pass("SS-3")
	}()

	// SS-4: LookupInvite of an unknown id returns absent; a seeded invite is
	// returned repeatedly without being consumed.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		invite, ok := sc.Store.LookupInvite("missing-invite")
		if ok {
			r.fail("SS-4", "LookupInvite of unknown id reported found")
			return
		}
		if invite != (server.InviteRecord{}) {
			r.fail("SS-4", "LookupInvite of unknown id returned a non-zero invite: %+v", invite)
			return
		}
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutInvite(server.InviteRecord{InviteID: "ss4-invite", Admin: true, CreatedBy: "ss4"})
			return nil
		}); err != nil {
			r.fail("SS-4", "seed update failed: %v", err)
			return
		}
		for i := 0; i < 3; i++ {
			invite, ok := sc.Store.LookupInvite("ss4-invite")
			if !ok {
				r.fail("SS-4", "seeded invite disappeared after %d lookups", i)
				return
			}
			if invite.InviteID != "ss4-invite" || !invite.Admin || invite.CreatedBy != "ss4" {
				r.fail("SS-4", "invite content mismatch: %+v", invite)
				return
			}
		}
		r.pass("SS-4")
	}()

	// SS-5: a single added key is visible as exactly one key via Lookup and
	// View, sorted by kid.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(server.RegistryEntry{Kid: "ss5-kid"})
			return nil
		}); err != nil {
			r.fail("SS-5", "update failed: %v", err)
			return
		}
		entry, ok := sc.Store.Lookup("ss5-kid")
		if !ok {
			r.fail("SS-5", "committed key invisible via Lookup")
			return
		}
		if entry.Kid != "ss5-kid" {
			r.fail("SS-5", "Lookup returned wrong entry %q", entry.Kid)
			return
		}
		view := sc.Store.View()
		if len(view.Keys) != 1 || view.Keys[0].Kid != "ss5-kid" {
			r.fail("SS-5", "View keys %v; want exactly [ss5-kid]", keysOf(view))
			return
		}
		if len(view.Invites) != 0 {
			r.fail("SS-5", "unexpected invites in view")
			return
		}
		r.pass("SS-5")
	}()

	// SS-6: a failing Update rolls back atomically (full logical state
	// unchanged) and propagates the callback error unchanged.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		sentinel := errors.New("ss6 boom")
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(server.RegistryEntry{Kid: "kept-kid", Name: "kept", NotBefore: ptrInt64(7)})
			edit.PutInvite(server.InviteRecord{InviteID: "kept-invite", Admin: true, KeyTTLSeconds: ptrInt64(9)})
			return nil
		}); err != nil {
			r.fail("SS-6", "seed update failed: %v", err)
			return
		}
		before := sc.Store.View()
		got := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(server.RegistryEntry{Kid: "doomed-kid"})
			edit.RemoveKey("kept-kid")
			edit.PutInvite(server.InviteRecord{InviteID: "doomed-invite", Admin: true})
			edit.RemoveInvite("kept-invite")
			return sentinel
		})
		if !errors.Is(got, sentinel) || got != sentinel {
			r.fail("SS-6", "update error = %v; want the callback error returned unchanged", got)
			return
		}
		if after := sc.Store.View(); !sameView(before, after) {
			r.fail("SS-6", "failed update changed the logical state:\nbefore %+v\nafter  %+v", before, after)
			return
		}
		r.pass("SS-6")
	}()

	// SS-7: View returns a deep copy, including pointer-bearing fields.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(server.RegistryEntry{Kid: "ss7-kid", Name: "original", NotBefore: ptrInt64(11), NotAfter: ptrInt64(22)})
			edit.PutInvite(server.InviteRecord{InviteID: "ss7-invite", KeyTTLSeconds: ptrInt64(33)})
			return nil
		}); err != nil {
			r.fail("SS-7", "seed update failed: %v", err)
			return
		}
		view := sc.Store.View()
		if len(view.Keys) != 1 || len(view.Invites) != 1 {
			r.fail("SS-7", "unexpected view size keys=%d invites=%d", len(view.Keys), len(view.Invites))
			return
		}
		view.Keys[0].Name = "mutated"
		if view.Keys[0].NotBefore != nil {
			*view.Keys[0].NotBefore = 999
		}
		if view.Keys[0].NotAfter != nil {
			*view.Keys[0].NotAfter = 999
		}
		view.Invites[0].CreatedBy = "mutated"
		if view.Invites[0].KeyTTLSeconds != nil {
			*view.Invites[0].KeyTTLSeconds = 999
		}
		again := sc.Store.View()
		if again.Keys[0].Name != "original" || *again.Keys[0].NotBefore != 11 || *again.Keys[0].NotAfter != 22 {
			r.fail("SS-7", "View leaked live references: %+v", again.Keys[0])
			return
		}
		if again.Invites[0].CreatedBy != "" || *again.Invites[0].KeyTTLSeconds != 33 {
			r.fail("SS-7", "View leaked live invite references: %+v", again.Invites[0])
			return
		}
		r.pass("SS-7")
	}()

	// SS-8: concurrent Updates serialize — with N concurrent updates each
	// appending a distinct key, the final store holds all N keys. The
	// WithAdmission mutual-exclusion half is not assertable without
	// elapsed time through this interface and is reported skipped with this
	// same stable ID (see the package documentation).
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		const n = 8
		var wg sync.WaitGroup
		errs := make([]error, n)
		start := make(chan struct{}) // release all workers at once
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				errs[i] = sc.Store.Update(func(edit *server.StateEdit) error {
					edit.PutKey(server.RegistryEntry{Kid: fmt.Sprintf("ss8-kid-%d", i)})
					return nil
				})
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				r.fail("SS-8", "concurrent update %d failed: %v", i, err)
				return
			}
		}
		view := sc.Store.View()
		if len(view.Keys) != n {
			r.fail("SS-8", "lost %d of %d concurrent updates", n-len(view.Keys), n)
			return
		}
		if _, isAdmission := sc.Store.(server.AdmissionStateStore); isAdmission {
			r.skip("SS-8", "WithAdmission mutual-exclusion half not observable without wall-clock waits")
		}
		r.pass("SS-8")
	}()

	// SS-9: an Update callback observes a consistent snapshot — the edit is
	// exactly the committed pre-state, then the callback's own edits.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(server.RegistryEntry{Kid: "ss9-a"})
			return nil
		}); err != nil {
			r.fail("SS-9", "seed update failed: %v", err)
			return
		}
		consistent := true
		err := sc.Store.Update(func(edit *server.StateEdit) error {
			seen := kidsOf(edit.Keys())
			if len(seen) != 1 || !seen["ss9-a"] {
				consistent = false // pre-state missing or polluted
			}
			edit.PutKey(server.RegistryEntry{Kid: "ss9-b"})
			seen = kidsOf(edit.Keys())
			if len(seen) != 2 || !seen["ss9-a"] || !seen["ss9-b"] {
				consistent = false // own edit not visible inside the callback
			}
			return nil
		})
		if err != nil {
			r.fail("SS-9", "update failed: %v", err)
			return
		}
		if !consistent {
			r.fail("SS-9", "callback edit was not the committed pre-state plus its own edit (half-applied or omitted state)")
			return
		}
		if _, ok := sc.Store.Lookup("ss9-b"); !ok {
			r.fail("SS-9", "committed key invisible after update")
			return
		}
		r.pass("SS-9")
	}()

	// SS-10: persistent store reopen (needs the StateStoreReopenCap hook).
	func() {
		if !hasReopen {
			r.skip("SS-10", "volatile")
			return
		}
		rop := stateReopenCap.NewReopenableStateStore(t)
		if hookless(t, rop) {
			r.skip("SS-10", "volatile")
			return
		}
		sess := newReopenSession(t, rop)
		first := sess.current()
		// Seed only values that survive the public FileState load validation
		// (server/internal/state/statefile.go validateKeys/validateRawInvites):
		// a named key with a valid base64url Ed25519 public key whose kid is
		// base64url(SHA-256(public_key)) (via jack.KeyID), and an invite with a
		// non-empty created_by and valid non-negative ordered times. The key is
		// derived from a fixed deterministic seed, so the fixture is stable.
		seed := kitBytes(343, 32)
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		kid := jack.KeyID(pub)
		if err := first.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(server.RegistryEntry{Kid: kid, PublicKey: jack.EncodeBase64URL(pub), Name: "ss10-key"})
			edit.PutInvite(server.InviteRecord{InviteID: "ss10-invite", Admin: true, CreatedBy: "ss10-kit", CreatedAt: 1, ExpiresAt: 2})
			return nil
		}); err != nil {
			r.fail("SS-10", "commit before close failed: %v", err)
			return
		}
		next, err := sess.reopen()
		if err != nil {
			r.fail("SS-10", "%v", err)
			return
		}
		if entry, ok := next.Store.Lookup(kid); !ok || entry.Name != "ss10-key" || entry.PublicKey != jack.EncodeBase64URL(pub) {
			r.fail("SS-10", "committed key lost or corrupted after reopen (found=%v)", ok)
			return
		}
		if invite, ok := next.Store.LookupInvite("ss10-invite"); !ok || !invite.Admin || invite.CreatedBy != "ss10-kit" || invite.CreatedAt != 1 || invite.ExpiresAt != 2 {
			r.fail("SS-10", "committed invite lost or corrupted after reopen (found=%v)", ok)
			return
		}
		r.pass("SS-10")
	}()

	// SS-12: the Update callback runs exactly once per successful Update.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		calls := 0
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			calls++
			return nil
		}); err != nil {
			r.fail("SS-12", "successful update failed: %v", err)
			return
		}
		if calls != 1 {
			r.fail("SS-12", "callback invoked %d times; want exactly once", calls)
			return
		}
		r.pass("SS-12")
	}()
}

func ptrInt64(v int64) *int64 { return &v }

func keysOf(view server.StateView) []string {
	out := make([]string, len(view.Keys))
	for i, k := range view.Keys {
		out[i] = k.Kid
	}
	return out
}

func kidsOf(keys []server.RegistryEntry) map[string]bool {
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k.Kid] = true
	}
	return out
}

// sameView compares the full logical state of two views. Structs are NOT
// compared wholesale: RegistryEntry and InviteRecord contain pointer fields
// (NotBefore/NotAfter/KeyTTLSeconds), so a naive x != y would report two
// logically equal deep copies as different. Scalars are compared field by
// field and pointers by pointee (nil shape included).
func sameView(a, b server.StateView) bool {
	sameTime := func(x, y *int64) bool {
		return (x == nil && y == nil) || (x != nil && y != nil && *x == *y)
	}
	sameKey := func(x, y server.RegistryEntry) bool {
		return x.Kid == y.Kid && x.PublicKey == y.PublicKey && x.Name == y.Name && x.Admin == y.Admin &&
			sameTime(x.NotBefore, y.NotBefore) && sameTime(x.NotAfter, y.NotAfter)
	}
	sameInvite := func(x, y server.InviteRecord) bool {
		return x.InviteID == y.InviteID && x.Admin == y.Admin && x.CreatedBy == y.CreatedBy &&
			x.CreatedAt == y.CreatedAt && x.ExpiresAt == y.ExpiresAt && sameTime(x.KeyTTLSeconds, y.KeyTTLSeconds)
	}
	if len(a.Keys) != len(b.Keys) || len(a.Invites) != len(b.Invites) {
		return false
	}
	for i := range a.Keys {
		if !sameKey(a.Keys[i], b.Keys[i]) {
			return false
		}
	}
	for i := range a.Invites {
		if !sameInvite(a.Invites[i], b.Invites[i]) {
			return false
		}
	}
	return true
}
