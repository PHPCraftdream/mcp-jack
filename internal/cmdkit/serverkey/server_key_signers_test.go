//go:build linux || darwin || windows

package serverkey

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
)

func TestSignerInventoryClearsOwnedPrivateBuffers(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(directory, 0700) != nil {
		t.Fatal("private directory unavailable", err)
	}
	var entries []ServerKeySignerConfig
	for _, name := range []string{"a", "b"} {
		seed := bytes.Repeat([]byte(name), ed25519.SeedSize)
		public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		entries = append(entries, ServerKeySignerConfig{Reference: name, KID: jack.KeyID(public), SeedFile: filepath.Join(directory, name+".seed")})
		if err := storage.Exclusive(entries[len(entries)-1].SeedFile, seed); err != nil {
			t.Fatal(err)
		}
	}
	keys, cleanup, err := LoadServerKeyInventory(entries)
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	for _, key := range keys {
		if !bytes.Equal(key.Signer.(*localServerKeySigner).private, make([]byte, ed25519.PrivateKeySize)) {
			t.Fatal("owned private buffer not cleared")
		}
	}
	entries[1].KID = entries[0].KID
	if _, _, err := LoadServerKeyInventory(entries); err == nil {
		t.Fatal("seed/KID mismatch admitted")
	}
	entries[1].SeedFile = filepath.Join(directory, "absent")
	if _, _, err := LoadServerKeyInventory(entries); err == nil {
		t.Fatal("missing seed admitted")
	}
}
