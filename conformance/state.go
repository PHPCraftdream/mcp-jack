package conformance

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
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

	// SS-5: several distinct keys added in one update are each visible
	// exactly once via Lookup and View, as the exact sorted kid set with no
	// duplicate or missing IDs.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		wantKids := []string{"ss5-a", "ss5-b", "ss5-c"}
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			// Deliberately out of sorted order: the committed view must sort.
			edit.PutKey(server.RegistryEntry{Kid: "ss5-b", Name: "b"})
			edit.PutKey(server.RegistryEntry{Kid: "ss5-a", Name: "a", NotBefore: ptrInt64(1)})
			edit.PutKey(server.RegistryEntry{Kid: "ss5-c", Name: "c", NotAfter: ptrInt64(2)})
			return nil
		}); err != nil {
			r.fail("SS-5", "update failed: %v", err)
			return
		}
		for _, kid := range wantKids {
			entry, ok := sc.Store.Lookup(kid)
			if !ok {
				r.fail("SS-5", "committed key %q invisible via Lookup", kid)
				return
			}
			if entry.Kid != kid {
				r.fail("SS-5", "Lookup(%q) returned entry %q", kid, entry.Kid)
				return
			}
		}
		view := sc.Store.View()
		got := keysOf(view)
		if len(got) != len(wantKids) {
			r.fail("SS-5", "View holds %d keys %v; want exactly %d", len(got), got, len(wantKids))
			return
		}
		seen := kidsOf(view.Keys)
		for _, kid := range wantKids {
			if !seen[kid] {
				r.fail("SS-5", "View keys %v; missing %q", got, kid)
				return
			}
		}
		for i := 1; i < len(got); i++ {
			if got[i-1] >= got[i] {
				r.fail("SS-5", "View keys %v not strictly sorted by kid (duplicate or out of order)", got)
				return
			}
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
			edit.PutInvite(server.InviteRecord{InviteID: "ss7-invite", KeyTTLSeconds: ptrInt64(33), UsedBy: "ss7-user", UsedAt: ptrInt64(44)})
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
		if view.Invites[0].UsedAt != nil {
			*view.Invites[0].UsedAt = 999
		}
		again := sc.Store.View()
		if again.Keys[0].Name != "original" || *again.Keys[0].NotBefore != 11 || *again.Keys[0].NotAfter != 22 {
			r.fail("SS-7", "View leaked live references: %+v", again.Keys[0])
			return
		}
		if again.Invites[0].CreatedBy != "" || *again.Invites[0].KeyTTLSeconds != 33 || again.Invites[0].UsedAt == nil || *again.Invites[0].UsedAt != 44 {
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
		// The exact set of n unique generated keys, sorted, no duplicates or
		// missing IDs.
		got := keysOf(view)
		seen := kidsOf(view.Keys)
		for i := 0; i < n; i++ {
			kid := fmt.Sprintf("ss8-kid-%d", i)
			if !seen[kid] {
				r.fail("SS-8", "View keys %v; missing %q", got, kid)
				return
			}
		}
		for i := 1; i < len(got); i++ {
			if got[i-1] >= got[i] {
				r.fail("SS-8", "View keys %v not strictly sorted by kid (duplicate or out of order)", got)
				return
			}
		}
		if _, isAdmission := sc.Store.(server.AdmissionStateStore); isAdmission {
			r.skip("SS-8", "WithAdmission mutual-exclusion half not observable without wall-clock waits")
		}
		r.pass("SS-8")
	}()

	// SS-9: an Update callback observes a consistent snapshot — the edit is
	// exactly the committed pre-state (full metadata-bearing keys and invites
	// with pointer fields, compared logically), then the callback's own edits.
	func() {
		sc := f.NewStateStore(t)
		t.Cleanup(func() { _ = closeHandle(sc.Close) })
		// Seed only values that survive the public FileState load validation
		// (server/internal/state/statefile.go validateKeys/validateRawInvites):
		// named keys carrying valid base64url Ed25519 public keys whose kids
		// are base64url(SHA-256(public_key)) (via jack.KeyID), derived from
		// fixed deterministic seeds so the fixtures are stable.
		seededPub := ed25519.NewKeyFromSeed(kitBytes(941, 32)).Public().(ed25519.PublicKey)
		addedPub := ed25519.NewKeyFromSeed(kitBytes(942, 32)).Public().(ed25519.PublicKey)
		seededKey := server.RegistryEntry{Kid: jack.KeyID(seededPub), PublicKey: jack.EncodeBase64URL(seededPub), Name: "ss9-alpha", Admin: true, NotBefore: ptrInt64(10), NotAfter: ptrInt64(20)}
		seededInvite := server.InviteRecord{InviteID: "ss9-inv-1", Admin: true, CreatedBy: "kit", CreatedAt: 1, ExpiresAt: 40}
		if err := sc.Store.Update(func(edit *server.StateEdit) error {
			edit.PutKey(seededKey)
			edit.PutInvite(seededInvite)
			edit.PutInvite(server.InviteRecord{InviteID: "ss9-inv-2", Admin: false, CreatedBy: "kit", CreatedAt: 5, ExpiresAt: 50, KeyTTLSeconds: ptrInt64(60), UsedBy: "ss9-user", UsedAt: ptrInt64(6)})
			return nil
		}); err != nil {
			r.fail("SS-9", "seed update failed: %v", err)
			return
		}
		pre := sc.Store.View()
		addedKey := server.RegistryEntry{Kid: jack.KeyID(addedPub), PublicKey: jack.EncodeBase64URL(addedPub), Name: "ss9-beta", NotBefore: ptrInt64(30)}
		addedInvite := server.InviteRecord{InviteID: "ss9-inv-3", Admin: true, CreatedBy: "kit", CreatedAt: 7, ExpiresAt: 70, KeyTTLSeconds: ptrInt64(90)}
		// The expected committed post-state: pre plus the callback's own edits.
		// Constructed and sorted here by Kid / InviteID (the order the edit
		// getters return), so it is correct regardless of the lexicographic
		// ordering of the generated kids.
		wantPost := server.StateView{
			Keys:    append(append([]server.RegistryEntry(nil), pre.Keys...), addedKey),
			Invites: append(append([]server.InviteRecord(nil), pre.Invites...), addedInvite),
		}
		sort.Slice(wantPost.Keys, func(i, j int) bool { return wantPost.Keys[i].Kid < wantPost.Keys[j].Kid })
		sort.Slice(wantPost.Invites, func(i, j int) bool { return wantPost.Invites[i].InviteID < wantPost.Invites[j].InviteID })
		consistent, detail := true, ""
		err := sc.Store.Update(func(edit *server.StateEdit) error {
			// The edit must start as exactly the committed pre-state, compared
			// logically (pointer fields by pointee, not address).
			if v := (server.StateView{Keys: edit.Keys(), Invites: edit.Invites()}); !sameView(v, pre) {
				consistent, detail = false, "callback edit != committed pre-state"
			}
			edit.PutKey(addedKey)
			edit.PutInvite(addedInvite)
			// The callback's own edits must be visible inside the callback.
			if v := (server.StateView{Keys: edit.Keys(), Invites: edit.Invites()}); !sameView(v, wantPost) {
				consistent, detail = false, "callback edit != pre-state plus its own edits"
			}
			return nil
		})
		if err != nil {
			r.fail("SS-9", "update failed: %v", err)
			return
		}
		if !consistent {
			r.fail("SS-9", "%s (half-applied, omitted, or reordered state)", detail)
			return
		}
		if after := sc.Store.View(); !sameView(after, wantPost) {
			r.fail("SS-9", "committed state != callback's final edit")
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
			edit.PutInvite(server.InviteRecord{InviteID: "ss10-used", CreatedBy: "ss10-kit", CreatedAt: 1, ExpiresAt: 3, UsedBy: kid, UsedAt: ptrInt64(2)})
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
		if invite, ok := next.Store.LookupInvite("ss10-used"); !ok || invite.UsedBy != kid || invite.UsedAt == nil || *invite.UsedAt != 2 {
			r.fail("SS-10", "the use of an invite was lost after reopen (found=%v)", ok)
			return
		}
		r.pass("SS-10")
	}()

	// SS-12: the Update callback runs exactly once per successful Update —
	// including concurrent DISTINCT mutating updates, each with its own
	// per-call counter. A store that retries a mutating callback after a
	// commit conflict re-runs that callback and pushes its counter past one;
	// the counters are read only after every worker has joined, so the check
	// is deterministic (no timing, ordering, or barrier assumptions — the
	// start channel only releases workers, it never waits on callback
	// progress, so serialized stores cannot deadlock).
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
		const n = 6
		counters := make([]int, n)
		var wg sync.WaitGroup
		errs := make([]error, n)
		start := make(chan struct{}) // release all workers at once
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				errs[i] = sc.Store.Update(func(edit *server.StateEdit) error {
					counters[i]++ // distinct index per update: safe under any serialization
					edit.PutKey(server.RegistryEntry{Kid: fmt.Sprintf("ss12-kid-%d", i), Name: "once"})
					return nil
				})
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				r.fail("SS-12", "concurrent mutating update %d failed: %v", i, err)
				return
			}
		}
		for i, c := range counters {
			if c != 1 {
				r.fail("SS-12", "callback for update %d invoked %d times; want exactly once (a commit-conflict retry re-runs the callback)", i, c)
				return
			}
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
// (NotBefore/NotAfter/KeyTTLSeconds/UsedAt), so a naive x != y would report two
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
			x.CreatedAt == y.CreatedAt && x.ExpiresAt == y.ExpiresAt && sameTime(x.KeyTTLSeconds, y.KeyTTLSeconds) &&
			x.UsedBy == y.UsedBy && sameTime(x.UsedAt, y.UsedAt)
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
