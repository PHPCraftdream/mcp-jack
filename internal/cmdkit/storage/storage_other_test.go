//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly && !windows

package storage_test

import (
	"path/filepath"
	"testing"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
)

func TestUnsupportedPlatformStorageFailsClosed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if storage.Exclusive(p, []byte("secret")) == nil {
		t.Fatal("unsupported secret creation accepted")
	}
	if _, err := storage.ReadPrivate(p, 4096); err == nil {
		t.Fatal("unsupported secret loading accepted")
	}
}
