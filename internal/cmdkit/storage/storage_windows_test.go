//go:build windows

package storage_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cli "github.com/PHPCraftdream/mcp-jack/internal/cli"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
)

func TestWindowsPathGrammar(t *testing.T) {
	for _, path := range []string{`C:\dir\file`, `z:\x`, `C:\dir\com0`, `C:\dir\com10`, `C:\dir\console`, `C:\dir.d\a b.txt`} {
		if !storage.ValidPath(path) {
			t.Errorf("refused %q", path)
		}
	}
	for _, path := range []string{
		"", `C:`, `C:\`, `C:file`, `\dir\file`, `\\server\share\file`, `\\?\C:\file`, `\\.\pipe\x`, `1:\file`,
		`C:/dir/file`, `C:\dir/file`, `C:\dir\`, `C:\\dir`, `C:\dir\.\file`, `C:\dir\..\file`, `C:\dir.\file`, `C:\dir \file`,
		`C:\a:b`, `C:\a*`, `C:\a?`, `C:\a"`, `C:\a<`, `C:\a>`, `C:\a|`, "C:\\a\x01",
		`C:\CON`, `C:\prn.txt`, `C:\Aux\file`, `C:\nul.tar.gz`, `C:\com1`, `C:\LPT9.log`,
		`C:\` + strings.Repeat("a", 4094),
	} {
		if storage.ValidPath(path) {
			t.Errorf("accepted %q", path)
		}
	}
}

func TestWindowsPrivateFilesAreNewAndNotReparsePoints(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := storage.Exclusive(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if storage.Exclusive(path, []byte("other")) == nil {
		t.Fatal("overwrite accepted")
	}
	if got, err := storage.ReadPrivate(path, 6); err != nil || string(got) != "secret" {
		t.Fatalf("read = %q, %v", got, err)
	}
	if _, err := storage.ReadPrivate(path, 5); err == nil {
		t.Fatal("oversized read accepted")
	}
	if _, err := storage.ReadPrivate(dir, 100); err == nil {
		t.Fatal("directory read accepted")
	}
	link := filepath.Join(dir, "link")
	// Creating a symbolic link needs a privilege the account may not have.
	if err := os.Symlink(path, link); err != nil {
		t.Skip("symbolic links are not permitted for this account")
	}
	if _, err := storage.ReadPrivate(link, 6); err == nil {
		t.Fatal("reparse point accepted")
	}
}

func TestWindowsServicesStayUnsupported(t *testing.T) {
	config := filepath.Join(t.TempDir(), "config.json")
	if err := storage.Exclusive(config, []byte(`{"version":1}`)); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"gateway", "--config", config},
		{"bridge", "--config", config},
		{"events", "receive", "--config", config},
	} {
		var diagnostics strings.Builder
		if cli.Run(context.Background(), args, cli.IO{Err: &diagnostics}) != 1 || diagnostics.String() != "jack: invalid configuration or private storage\n" {
			t.Errorf("%v: %q", args, diagnostics.String())
		}
	}
}
