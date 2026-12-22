package native

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/server/internal/state"
	"github.com/PHPCraftdream/mcp-jack/server/internal/testfixture"
	"github.com/PHPCraftdream/mcp-jack/server/internal/verify"
)

// testNow and testPrivateKey are test-local shims over the shared fixtures;
// the bodies of the tests are otherwise unchanged from server/native_test.go.
const testNow = testfixture.Now

func testPrivateKey(t *testing.T, name string) ed25519.PrivateKey {
	t.Helper()
	return testfixture.PrivateKey(t, name)
}

// stateTestKey is a test-local shim over the shared fixture in
// server/internal/testfixture; see testfixture/state.go.
func stateTestKey(id, name string) state.RegistryEntry {
	return testfixture.StateTestKey(id, name)
}

func TestBootstrapAdminThenEnroll(t *testing.T) {
	st := state.NewMemoryState()
	const now = testNow

	if _, err := BootstrapAdmin(st, now, 0, NativeOptions{}); err == nil {
		t.Fatal("BootstrapAdmin accepted a zero ttl")
	}
	if _, err := BootstrapAdmin(st, now, maxInviteTTL+1, NativeOptions{}); err == nil {
		t.Fatal("BootstrapAdmin accepted a ttl above the maximum")
	}

	code, err := BootstrapAdmin(st, now, 600, NativeOptions{})
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if len(st.View().Invites) != 1 {
		t.Fatalf("invites = %d, want 1", len(st.View().Invites))
	}

	n := NewNativeTools(NativeOptions{})
	enrollAs := func(keyName, name string) (verify.NativeResult, *jack.Error) {
		key := testPrivateKey(t, keyName)
		pub := key.Public().(ed25519.PublicKey)
		args := testfixture.EnrollArguments(t, code, "aud", name, key, now)
		return n.Call(&verify.NativeCall{Tool: verify.ToolEnroll, Arguments: args, Kid: jack.KeyID(pub), TS: now, Now: now, Aud: "aud", State: st})
	}

	if _, jerr := enrollAs("newbie", "first"); jerr != nil {
		t.Fatalf("enroll with the bootstrap invite: %v", jerr)
	}
	kid := jack.KeyID(testPrivateKey(t, "newbie").Public().(ed25519.PublicKey))
	entry, ok := st.Lookup(kid)
	if !ok || !entry.Admin {
		t.Fatalf("enrolled entry = %+v (found %v), want an admin entry", entry, ok)
	}
	if invites := st.View().Invites; len(invites) != 1 || invites[0].UsedBy != kid || invites[0].UsedAt == nil || *invites[0].UsedAt != now {
		t.Fatalf("the bootstrap invite must be used by %s: %+v", kid, invites)
	}

	if _, jerr := enrollAs("newbie2", "second"); jerr == nil || jerr.Code != jack.CodeInvalidInvite {
		t.Fatalf("reusing the invite: %v, want invalid_invite", jerr)
	}
}

func TestInviteCodeIsNeverStored(t *testing.T) {
	st := state.NewMemoryState()
	admin := stateTestKey("admin-1", "admin1")
	admin.Admin = true
	if err := st.Update(func(e *state.StateEdit) error { e.PutKey(admin); return nil }); err != nil {
		t.Fatalf("seed: %v", err)
	}

	n := NewNativeTools(NativeOptions{})
	res, jerr := n.Call(&verify.NativeCall{
		Tool: verify.ToolAdminInviteCreate, Arguments: json.RawMessage("{}"),
		Caller: &admin, Kid: admin.Kid, Now: testNow, State: st,
	})
	if jerr != nil {
		t.Fatalf("invite.create: %v", jerr)
	}
	structured, ok := res.Structured.(map[string]any)
	if !ok {
		t.Fatalf("structured result is %T", res.Structured)
	}
	code, _ := structured["code"].(string)
	if len(code) != 43 {
		t.Fatalf("code = %q, want 43 characters", code)
	}

	stored, err := json.Marshal(st.View())
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if strings.Contains(string(stored), code) {
		t.Fatal("the invite code appears in the stored state")
	}
}

// TestLastAdministratorSurvivesConcurrentRevokes has two administrators try to
// revoke each other at the same time: whichever order the transactions take,
// one administrator must remain (spec 03 sections 4 and 9).
func TestLastAdministratorSurvivesConcurrentRevokes(t *testing.T) {
	n := NewNativeTools(NativeOptions{})
	for round := 0; round < 50; round++ {
		st := state.NewMemoryState()
		a := stateTestKey("admin-a", "admina")
		b := stateTestKey("admin-b", "adminb")
		a.Admin = true
		b.Admin = true
		if err := st.Update(func(e *state.StateEdit) error { e.PutKey(a); e.PutKey(b); return nil }); err != nil {
			t.Fatalf("seed: %v", err)
		}

		// Each goroutine writes only its own slot before wg.Done; read after Wait.
		errs := make([]*jack.Error, 2)
		revoke := func(i int, caller state.RegistryEntry, target state.RegistryEntry, wg *sync.WaitGroup) {
			defer wg.Done()
			args := json.RawMessage(fmt.Sprintf(`{"kid":%q}`, target.Kid))
			_, errs[i] = n.Call(&verify.NativeCall{Tool: verify.ToolAdminUserRevoke, Arguments: args, Caller: &caller, Kid: caller.Kid, Now: testNow, State: st})
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go revoke(0, a, b, &wg)
		go revoke(1, b, a, &wg)
		wg.Wait()

		succeeded := 0
		for _, jerr := range errs {
			if jerr == nil {
				succeeded++
			}
		}
		if succeeded != 1 {
			t.Fatalf("round %d: %d concurrent mutual revokes succeeded, want exactly 1", round, succeeded)
		}
		for _, jerr := range errs {
			if jerr == nil {
				continue
			}
			if jerr.Code != jack.CodeUnknownKey {
				t.Fatalf("round %d: loser error code = %v, want unknown_key (the caller was already revoked)", round, jerr.Code)
			}
		}
		if got := activeAdmins(st.View().Keys, testNow); got != 1 {
			t.Fatalf("round %d: %d administrators left, want exactly 1", round, got)
		}
	}
}

// TestConcurrentSelfRevokesKeepOneAdmin has two administrators SELF-revoke
// concurrently. Each invocation individually satisfies the last-administrator
// rule (the other admin is still active), but together they would leave none,
// so serialized evaluation must keep exactly one administrator (spec 03
// sections 4 and 9). Removing the last-admin check lets both succeed and
// leaves no administrator, so this test discriminates the rule itself rather
// than mere caller-removal ordering.
func TestConcurrentSelfRevokesKeepOneAdmin(t *testing.T) {
	n := NewNativeTools(NativeOptions{})
	for round := 0; round < 50; round++ {
		st := state.NewMemoryState()
		a := stateTestKey("admin-a", "admina")
		b := stateTestKey("admin-b", "adminb")
		a.Admin = true
		b.Admin = true
		if err := st.Update(func(e *state.StateEdit) error { e.PutKey(a); e.PutKey(b); return nil }); err != nil {
			t.Fatalf("seed: %v", err)
		}

		// Each goroutine writes only its own slot before wg.Done; read after Wait.
		errs := make([]*jack.Error, 2)
		selfRevoke := func(i int, self state.RegistryEntry, wg *sync.WaitGroup) {
			defer wg.Done()
			args := json.RawMessage(fmt.Sprintf(`{"kid":%q}`, self.Kid))
			_, errs[i] = n.Call(&verify.NativeCall{Tool: verify.ToolAdminUserRevoke, Arguments: args, Caller: &self, Kid: self.Kid, Now: testNow, State: st})
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go selfRevoke(0, a, &wg)
		go selfRevoke(1, b, &wg)
		wg.Wait()

		succeeded := 0
		for _, jerr := range errs {
			if jerr == nil {
				succeeded++
			}
		}
		if succeeded != 1 {
			t.Fatalf("round %d: %d concurrent self-revokes succeeded, want exactly 1 (the last-admin rule must stop the second)", round, succeeded)
		}
		for _, jerr := range errs {
			if jerr == nil {
				continue
			}
			if jerr.Code != jack.CodeLastAdmin {
				t.Fatalf("round %d: loser error code = %v, want last_admin", round, jerr.Code)
			}
		}
		if got := activeAdmins(st.View().Keys, testNow); got != 1 {
			t.Fatalf("round %d: %d administrators left, want exactly 1", round, got)
		}
	}
}

func TestAdminToolsRequireAdminBeforeArguments(t *testing.T) {
	st := state.NewMemoryState()
	reader := stateTestKey("reader", "reader")
	if err := st.Update(func(e *state.StateEdit) error { e.PutKey(reader); return nil }); err != nil {
		t.Fatalf("seed: %v", err)
	}
	n := NewNativeTools(NativeOptions{})
	// Malformed arguments must not be reported to a caller that may not use the tool.
	_, jerr := n.Call(&verify.NativeCall{
		Tool: verify.ToolAdminUserList, Arguments: json.RawMessage(`7`),
		Caller: &reader, Kid: reader.Kid, Now: testNow, State: st,
	})
	if jerr == nil || jerr.Code != jack.CodeAdminRequired {
		t.Fatalf("error = %v, want admin_required", jerr)
	}
}

func TestInviteCreatePurgesExpiredInvites(t *testing.T) {
	st := state.NewMemoryState()
	admin := stateTestKey("admin-1", "admin1")
	admin.Admin = true
	if err := st.Update(func(e *state.StateEdit) error {
		e.PutKey(admin)
		e.PutInvite(state.InviteRecord{InviteID: "expired", CreatedBy: admin.Kid, CreatedAt: testNow - 100, ExpiresAt: testNow - 1})
		e.PutInvite(state.InviteRecord{InviteID: "live", CreatedBy: admin.Kid, CreatedAt: testNow, ExpiresAt: testNow + 7200})
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	n := NewNativeTools(NativeOptions{})
	later := testNow + 3601
	if _, jerr := n.Call(&verify.NativeCall{
		Tool: verify.ToolAdminInviteCreate, Arguments: json.RawMessage(`{"ttl_seconds":3600}`),
		Caller: &admin, Kid: admin.Kid, Now: later, State: st,
	}); jerr != nil {
		t.Fatalf("invite.create: %v", jerr)
	}
	invites := st.View().Invites
	if len(invites) != 2 {
		t.Fatalf("stored invites = %d, want 2 (the live seed and the new invite)", len(invites))
	}
	liveKept := false
	newKept := false
	for _, inv := range invites {
		switch inv.InviteID {
		case "live":
			liveKept = true
		case "expired":
			t.Error("the expired invite is still stored after a successful invite.create")
		default:
			if inv.CreatedAt == later {
				newKept = true
			}
		}
	}
	if !liveKept {
		t.Fatal("a live invite must never be purged")
	}
	if !newKept {
		t.Fatalf("the new invite (created_at %d) is missing from the stored document", later)
	}
}

func TestFailedInviteEditsKeepExpiredInvites(t *testing.T) {
	st := state.NewMemoryState()
	admin := stateTestKey("admin-1", "admin1")
	admin.Admin = true
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	code := jack.EncodeBase64URL(raw)
	expiredID := testfixture.InviteID(t, code)
	if err := st.Update(func(e *state.StateEdit) error {
		e.PutKey(admin)
		e.PutInvite(state.InviteRecord{InviteID: expiredID, CreatedBy: admin.Kid, CreatedAt: testNow - 200, ExpiresAt: testNow - 1})
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	n := NewNativeTools(NativeOptions{})
	// An expired invite still answers invalid_invite on enroll ...
	fresh := testPrivateKey(t, "newbie")
	args := testfixture.EnrollArguments(t, code, "aud", "fresh", fresh, testNow)
	if _, jerr := n.Call(&verify.NativeCall{
		Tool: verify.ToolEnroll, Arguments: args, Kid: jack.KeyID(fresh.Public().(ed25519.PublicKey)), TS: testNow, Now: testNow, Aud: "aud", State: st,
	}); jerr == nil || jerr.Code != jack.CodeInvalidInvite {
		t.Fatalf("enroll with an expired invite: %v, want invalid_invite", jerr)
	}
	// ... and unknown_target on revoke. Both updates failed, so the atomic
	// edit rolled back and the record stays stored exactly as before.
	if _, jerr := n.Call(&verify.NativeCall{
		Tool: verify.ToolAdminInviteRevoke, Arguments: json.RawMessage(fmt.Sprintf(`{"invite_id":%q}`, expiredID)),
		Caller: &admin, Kid: admin.Kid, Now: testNow, State: st,
	}); jerr == nil || jerr.Code != jack.CodeUnknownTarget {
		t.Fatalf("revoke of an expired invite: %v, want unknown_target", jerr)
	}
	invites := st.View().Invites
	if len(invites) != 1 || invites[0].InviteID != expiredID {
		t.Fatalf("a failed invite edit must not change the stored document, got %d invites", len(invites))
	}
}

func TestBootstrapAdminPurgesExpiredInvites(t *testing.T) {
	st := state.NewMemoryState()
	if err := st.Update(func(e *state.StateEdit) error {
		e.PutInvite(state.InviteRecord{InviteID: "expired", CreatedBy: "old", CreatedAt: 0, ExpiresAt: 1})
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := BootstrapAdmin(st, testNow, 600, NativeOptions{}); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	invites := st.View().Invites
	if len(invites) != 1 || invites[0].CreatedBy != "bootstrap" {
		t.Fatalf("bootstrap must leave exactly the fresh admin invite, got %+v", invites)
	}
}

// TestRemovedAdministratorCannotReturnThroughItsInvite covers every way an
// administrator loses its rights; invites of others must survive.
func TestRemovedAdministratorCannotReturnThroughItsInvite(t *testing.T) {
	n := NewNativeTools(NativeOptions{})
	removals := map[string]func(kid string) (string, string){
		"revoke": func(kid string) (string, string) {
			return verify.ToolAdminUserRevoke, fmt.Sprintf(`{"kid":%q}`, kid)
		},
		"demote": func(kid string) (string, string) {
			return verify.ToolAdminUserSetAdmin, fmt.Sprintf(`{"kid":%q,"admin":false}`, kid)
		},
	}
	for name, removal := range removals {
		for _, rotated := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rotated=%v", name, rotated), func(t *testing.T) {
				st := state.NewMemoryState()
				entryOf := func(key, name string) state.RegistryEntry {
					pub := testPrivateKey(t, key).Public().(ed25519.PublicKey)
					return state.RegistryEntry{Kid: jack.KeyID(pub), PublicKey: jack.EncodeBase64URL(pub), Name: name, Admin: true}
				}
				leaving, staying := entryOf("alice", "leaving"), entryOf("root", "staying")
				if err := st.Update(func(e *state.StateEdit) error { e.PutKey(leaving); e.PutKey(staying); return nil }); err != nil {
					t.Fatal(err)
				}
				call := func(caller *state.RegistryEntry, tool, args string) map[string]any {
					t.Helper()
					result, jerr := n.Call(&verify.NativeCall{Tool: tool, Arguments: json.RawMessage(args), Caller: caller, Kid: caller.Kid, TS: testNow, Now: testNow, Aud: "aud", State: st})
					if jerr != nil {
						t.Fatalf("%s: %v", tool, jerr)
					}
					structured, _ := result.Structured.(map[string]any)
					return structured
				}
				code := call(&leaving, verify.ToolAdminInviteCreate, `{"admin":true}`)["code"].(string)
				kept := call(&staying, verify.ToolAdminInviteCreate, `{}`)["invite_id"].(string)
				if rotated {
					next := testPrivateKey(t, "newbie2")
					pub := next.Public().(ed25519.PublicKey)
					proof := ed25519.Sign(next, []byte(jack.RotateProofString("aud", leaving.Kid, jack.KeyID(pub), testNow)))
					call(&leaving, verify.ToolRotateKey, fmt.Sprintf(`{"public_key":%q,"proof":%q}`, jack.EncodeBase64URL(pub), jack.EncodeBase64URL(proof)))
					leaving.Kid = jack.KeyID(pub)
				}
				tool, args := removal(leaving.Kid)
				call(&staying, tool, args)

				invites := st.View().Invites
				if len(invites) != 1 || invites[0].InviteID != kept {
					t.Fatalf("invites after the removal = %+v, want only %s", invites, kept)
				}
				key := testPrivateKey(t, "newbie")
				pub := key.Public().(ed25519.PublicKey)
				enroll := testfixture.EnrollArguments(t, code, "aud", "back", key, testNow)
				_, jerr := n.Call(&verify.NativeCall{Tool: verify.ToolEnroll, Arguments: enroll, Kid: jack.KeyID(pub), TS: testNow, Now: testNow, Aud: "aud", State: st})
				if jerr == nil || jerr.Code != jack.CodeInvalidInvite {
					t.Fatalf("enroll with the invite of a removed administrator: %v", jerr)
				}
			})
		}
	}
}

// TestEnrollToolChecksTheProofItself calls the tool without the verifier: the
// tool must not trust that step 4 already checked the proof.
func TestEnrollToolChecksTheProofItself(t *testing.T) {
	st := state.NewMemoryState()
	code, err := BootstrapAdmin(st, testNow, 600, NativeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	holder, thief := testPrivateKey(t, "newbie"), testPrivateKey(t, "mallory")
	kidOf := func(key ed25519.PrivateKey) string { return jack.KeyID(key.Public().(ed25519.PublicKey)) }
	n := NewNativeTools(NativeOptions{})
	captured := testfixture.EnrollArguments(t, code, "aud", "first", holder, testNow)
	for name, c := range map[string]verify.NativeCall{
		"another key":      {Kid: kidOf(thief), TS: testNow, Aud: "aud"},
		"another audience": {Kid: kidOf(holder), TS: testNow, Aud: "other"},
		"another ts":       {Kid: kidOf(holder), TS: testNow + 1, Aud: "aud"},
	} {
		c.Tool, c.Arguments, c.Now, c.State = verify.ToolEnroll, captured, testNow, st
		if _, jerr := n.Call(&c); jerr == nil || jerr.Code != jack.CodeInvalidInvite {
			t.Errorf("%s: %v, want invalid_invite", name, jerr)
		}
	}
	bearer := json.RawMessage(fmt.Sprintf(`{"code":%q,"name":"first","public_key":%q}`, code, jack.EncodeBase64URL(holder.Public().(ed25519.PublicKey))))
	if _, jerr := n.Call(&verify.NativeCall{Tool: verify.ToolEnroll, Arguments: bearer, Kid: kidOf(holder), TS: testNow, Now: testNow, Aud: "aud", State: st}); jerr == nil || jerr.Code != jack.CodeInvalidParams {
		t.Errorf("a bearer code: %v, want invalid_params", jerr)
	}
	if len(st.View().Keys) != 0 || !st.HasLiveInvite(testNow) {
		t.Fatal("a refused enrollment changed the state")
	}
}
