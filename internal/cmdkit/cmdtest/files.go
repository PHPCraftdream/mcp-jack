// Package cmdtest holds private-file fixtures shared by the command and CLI
// tests.
package cmdtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
)

// PrivateDir returns a directory that passes the private-file rules.
func PrivateDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}

func Save(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := storage.Exclusive(p, b); err != nil {
		t.Fatal(err)
	}
	return p
}

func SaveJSON(t *testing.T, dir, name string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return Save(t, dir, name, b)
}
