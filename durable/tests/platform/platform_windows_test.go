//go:build windows

package platform_test

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/rotation"
)

func TestWindowsDurableStoreOwnershipAndRestart(t *testing.T) {
	now := int64(100)
	options := durable.Options{DeploymentID: "windows-platform-test", Window: 30, Now: func() int64 { return now }}
	path := filepath.Join(t.TempDir(), "nonces.db")
	if err := durable.InitializeUnused(path, options); err != nil {
		t.Fatal(err)
	}
	metadata, err := durable.InspectRecovery(path, options)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.DeploymentID != options.DeploymentID || metadata.StoreID == "" || metadata.StoreGeneration != 1 || metadata.HighWater != now || metadata.Dirty {
		t.Fatalf("unexpected initialized store metadata: %+v", metadata)
	}

	owner, err := durable.Open(path, options)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, duplicateErr := durable.Open(path, options)
	if duplicateErr == nil || duplicate != nil {
		if duplicate != nil {
			_ = duplicate.Close()
		}
		t.Fatal("second simultaneous store owner admitted")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	metadata, err = durable.InspectRecovery(path, options)
	if err != nil || metadata.Dirty || metadata.OwnerGeneration != 2 {
		t.Fatalf("store did not close cleanly: metadata=%+v err=%v", metadata, err)
	}
	reopened, err := durable.Open(path, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsDurableTrustOwnershipAndRestart(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, ed25519.SeedSize))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	checkpoint := rotation.Checkpoint{Hash: "-", KID: jack.KeyID(publicKey)}
	copy(checkpoint.PublicKey[:], publicKey)
	now := int64(100)
	options := durable.TrustOptions{
		Binding:    rotation.Binding{Endpoint: "https://windows.invalid/mcp", Audience: "windows-platform-test"},
		Window:     30,
		Checkpoint: checkpoint,
		Now:        func() int64 { return now },
	}
	path := filepath.Join(t.TempDir(), "trust.db")
	if err := durable.InitializeTrustUnused(path, options); err != nil {
		t.Fatal(err)
	}
	owner, err := durable.OpenTrust(path, options)
	if err != nil {
		t.Fatal(err)
	}
	assertTrustStoreReady(t, owner, options, now)
	duplicate, duplicateErr := durable.OpenTrust(path, options)
	if duplicateErr == nil || duplicate != nil {
		if duplicate != nil {
			_ = duplicate.Close()
		}
		t.Fatal("second simultaneous trust owner admitted")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := durable.OpenTrust(path, options)
	if err != nil {
		t.Fatal(err)
	}
	assertTrustStoreReady(t, reopened, options, now)
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertTrustStoreReady(t *testing.T, owner *durable.TrustStore, options durable.TrustOptions, now int64) {
	t.Helper()
	snapshot, clock, err := owner.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.FormatVersion != 1 || snapshot.Binding != options.Binding || snapshot.Window != options.Window || snapshot.Checkpoint != options.Checkpoint || len(snapshot.Keys) != 1 || clock.HighWater != now || clock.Revision == 0 {
		t.Fatalf("unexpected initialized trust store: snapshot=%+v clock=%+v", snapshot, clock)
	}
}
