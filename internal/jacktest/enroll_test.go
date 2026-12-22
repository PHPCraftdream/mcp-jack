package jack_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/spec"
)

// TestEnrollVectors pins the invite key, the invite id, the signed text and the
// proof (spec 03 section 3.2) against the shared vectors.
func TestEnrollVectors(t *testing.T) {
	vectors, err := spec.LoadEnrollVectors()
	if err != nil || len(vectors.Cases) == 0 {
		t.Fatalf("enroll-vectors.json: %d cases, %v", len(vectors.Cases), err)
	}
	for _, c := range vectors.Cases {
		t.Run(c.ID, func(t *testing.T) {
			key, err := jack.InviteKey(c.Code)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(key.Seed()); got != c.SeedHex {
				t.Errorf("seed = %s, want %s", got, c.SeedHex)
			}
			if got := jack.KeyID(key.Public().(ed25519.PublicKey)); got != c.InviteID {
				t.Errorf("invite id = %s, want %s", got, c.InviteID)
			}
			if got, want := jack.EnrollProofString(c.Aud, c.Kid, c.Name, c.TS), strings.Join(c.SigningStringLines, "\n"); got != want {
				t.Errorf("signed text = %q, want %q", got, want)
			}
			inviteKey, inviteProof, err := jack.EnrollProof(c.Code, c.Aud, c.Kid, c.Name, c.TS)
			if err != nil || inviteKey != c.InviteKey || inviteProof != c.InviteProof {
				t.Errorf("EnrollProof = %s, %s, %v", inviteKey, inviteProof, err)
			}
		})
	}
}

func TestInviteKeyRefusesNonCanonicalCodes(t *testing.T) {
	const code = "NTpoPAFYwVkAdj8kps_x_Q_pgjkaWP-pvdbaV0eQau4"
	for _, bad := range []string{"", "code", code + "=", code + "\n", code[:42], code[:42] + "5"} {
		key, err := jack.InviteKey(bad)
		if err == nil || key != nil {
			t.Errorf("InviteKey(%q) accepted", bad)
			continue
		}
		if bad != "" && strings.Contains(err.Error(), bad) && bad != "code" {
			t.Errorf("the error repeats the code: %v", err)
		}
	}
}
