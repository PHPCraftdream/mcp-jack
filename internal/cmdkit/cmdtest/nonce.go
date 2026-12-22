package cmdtest

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// NonceConfig writes a nonce store configuration.
func NonceConfig(t *testing.T, directory, path, deployment string, window int64) string {
	t.Helper()
	return SaveJSON(t, directory, "nonce.json", map[string]any{"version": 1, "path": path, "deployment_id": deployment, "window": window})
}

// Receipt is a receipt in the form nonce-inspect writes.
func Receipt(r server.NonceReceipt) map[string]any {
	return map[string]any{
		"version": r.Version, "deployment_id": r.DeploymentID, "store_generation": r.StoreGeneration,
		"owner_generation": r.OwnerGeneration, "intent_id": r.IntentID, "operation_id": jack.EncodeBase64URL(r.OperationID[:]),
		"kid": r.KID, "nonce": r.Nonce, "signature": r.Signature, "request_hash": r.RequestHash,
		"timestamp": r.Timestamp, "retain_until": r.RetainUntil, "high_water": r.HighWater,
	}
}

// RecoveryFixture builds a fenced, dirty nonce store with one authenticated
// live receipt and returns the config and receipt files.
func RecoveryFixture(t *testing.T) (string, string, string, durable.Options, durable.RecoverySnapshot) {
	t.Helper()
	directory := PrivateDir(t)
	path := filepath.Join(directory, "nonces.db")
	options := durable.Options{DeploymentID: "public-terminal-cli", Window: 30, Now: func() int64 { return 100 }}
	config := NonceConfig(t, directory, path, options.DeploymentID, options.Window)
	if err := durable.InitializeUnused(path, options); err != nil {
		t.Fatal(err)
	}
	owner, err := durable.Open(path, options)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{81}, 32))
	public := private.Public().(ed25519.PublicKey)
	kid := jack.KeyID(public)
	state := server.NewMemoryState()
	if err := state.Update(func(edit *server.StateEdit) error {
		edit.PutKey(server.RegistryEntry{Kid: kid, PublicKey: jack.EncodeBase64URL(public), Name: "operator-client"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	verifier, err := server.NewVerifier(server.Config{Aud: "operator-test", State: state, DurableNonces: owner, Now: options.Now})
	if err != nil {
		t.Fatal(err)
	}
	auth := jack.RequestAuth{Kid: kid, TS: 100, Nonce: jack.EncodeBase64URL(bytes.Repeat([]byte{7}, 16))}
	auth.Sig = jack.EncodeBase64URL(ed25519.Sign(private, []byte(jack.RequestSigningString("GET", "/mcp", "operator-test", kid, auth.TS, auth.Nonce, nil))))
	result := verifier.Verify(server.Request{Method: "GET", Target: "/mcp", AuthValues: []string{jack.FormatRequestAuth(auth)}})
	result.Done()
	if !result.Accepted {
		t.Fatal("fixture did not reserve an actual authenticated request")
	}
	owner.Fence()
	// A fenced store closes physically but reports that it needs recovery.
	if err := owner.Close(); err != nil && !errors.Is(err, durable.ErrRecoveryRequired) {
		t.Fatal("fixture physical owner close failed", err)
	}
	snapshot, err := durable.InspectRecovery(path, options)
	if err != nil || !snapshot.Dirty || len(snapshot.Live) != 1 {
		t.Fatal("closed dirty fixture missing exact receipt", err)
	}
	receiptPath := SaveJSON(t, directory, "receipt.json", Receipt(snapshot.Live[0]))
	return config, receiptPath, path, options, snapshot
}
