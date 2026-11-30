//go:build (!linux && !windows) || android

package ownedfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPortablePrivateDirectoryValidation(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "store.db")
	unclean := directory + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "unclean.db"
	for _, invalid := range []string{"relative.db", unclean, filepath.Join(directory, "missing", "store.db")} {
		if err := PrivateDirectory(invalid); !errors.Is(err, ErrUnavailable) {
			t.Errorf("PrivateDirectory(%q) = %v", invalid, err)
		}
	}
	if err := PrivateDirectory(path); err != nil {
		t.Fatalf("missing final path rejected: %v", err)
	}
	if err := os.Symlink(filepath.Join(directory, "target"), path); err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, errors.ErrUnsupported) {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatalf("create symlink fixture: %v", err)
	}
	if err := PrivateDirectory(path); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("final symlink accepted: %v", err)
	}
}

func TestPortableOpenUsesExclusiveCreateAndNoPrivacyChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	file, err := openPrivateFile(path, os.O_RDWR|os.O_CREATE, 0600, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(make([]byte, 4*PageBytes)); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openPrivateFile(path, os.O_RDWR|os.O_CREATE, 0600, true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("exclusive create accepted existing path: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	file, err = openPrivateFile(path, os.O_RDONLY, 0, false)
	if err != nil {
		t.Fatalf("permissive file mode rejected: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPortableReplaceFileReplacesCompleteContents(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "store.db")
	if err := os.WriteFile(path, []byte("old complete contents"), 0600); err != nil {
		t.Fatal(err)
	}
	want := []byte("new complete contents")
	if err := replaceFile(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(want) {
		t.Fatalf("replacement = %q, %v", got, err)
	}
}

func TestPortableSyncDirectory(t *testing.T) {
	if err := syncDirectory(t.TempDir()); err != nil {
		t.Fatalf("sync temporary directory: %v", err)
	}
}
