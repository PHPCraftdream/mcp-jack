package ownedfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsExclusiveCreateNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	first, err := openPrivateFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Write([]byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openPrivateFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600, true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("second exclusive create: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "original" {
		t.Fatalf("existing file changed: %q, %v", got, err)
	}
}

func TestWindowsDirectorySyncProbe(t *testing.T) {
	path := t.TempDir()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatalf("open directory: %v", err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr == nil {
		t.Fatal("native os.Open(directory).Sync() unexpectedly succeeded; no-op not justified by this host probe")
	}
	if closeErr != nil {
		t.Fatalf("close directory: %v", closeErr)
	}
	t.Logf("native os.Open(directory).Sync() observed failure: %v", syncErr)
	if err := SyncDirectory(path); err != nil {
		t.Fatalf("SyncDirectory(existing directory) = %v, want nil best-effort no-op", err)
	}
	if err := SyncDirectory(filepath.Join(path, "missing")); err != nil {
		t.Fatalf("SyncDirectory(missing path) = %v, want nil best-effort no-op", err)
	}
}

func TestWindowsPrivateDirectoryPathChecks(t *testing.T) {
	base := t.TempDir()
	cleanExisting := filepath.Join(base, "store.db")
	if err := os.WriteFile(cleanExisting, []byte("store"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanMissing := filepath.Join(base, "new.db")
	cleanDirectory := filepath.Join(base, "existing-dir")
	if err := os.Mkdir(cleanDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{cleanExisting, cleanMissing, cleanDirectory} {
		if err := PrivateDirectory(path); err != nil {
			t.Errorf("PrivateDirectory(%q) = %v, want nil", path, err)
		}
	}

	unclean := base + string(os.PathSeparator) + "child" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "store.db"
	parentFile := filepath.Join(base, "parent-file")
	if err := os.WriteFile(parentFile, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	refused := []string{"", "relative.db", unclean, filepath.Join(base, "missing", "store.db"), filepath.Join(parentFile, "store.db")}
	for _, path := range refused {
		if err := PrivateDirectory(path); !errors.Is(err, ErrUnavailable) {
			t.Errorf("PrivateDirectory(%q) = %v, want ErrUnavailable", path, err)
		}
	}
}

func TestWindowsRejectsFinalSymlinkWhenAvailable(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	link := filepath.Join(base, "link")
	if err := os.WriteFile(target, []byte("target"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable (privilege, Developer Mode, or host policy): %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("created path was not reported as a symlink: info=%v err=%v", info, err)
	}
	if err := PrivateDirectory(link); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("PrivateDirectory accepted final symlink: %v", err)
	}
	if _, err := openPrivateFile(link, os.O_RDONLY, 0, false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("openPrivateFile accepted final symlink: %v", err)
	}
}

func TestWindowsExclusiveSecondOpenIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	first, err := openPrivateFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600, true)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := openPrivateFile(path, os.O_RDWR, 0600, false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("second ownedfile open error = %v", err)
	}
	if second, err := os.Open(path); err == nil {
		_ = second.Close()
		t.Fatal("ordinary second open unexpectedly succeeded")
	}
}

func TestWindowsReplacementIsComplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	oldValue := bytes.Repeat([]byte{0x35}, 64<<10)
	newValue := bytes.Repeat([]byte{0xc7}, 64<<10)
	if err := os.WriteFile(path, oldValue, 0600); err != nil {
		t.Fatal(err)
	}
	requested := oldValue
	for i := 0; i < 64; i++ {
		value := newValue
		if i%2 == 1 {
			value = oldValue
		}
		requested = value
		if err := replaceFile(path, value); err != nil {
			t.Fatalf("replacement %d: %v", i, err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read after replacement %d: %v", i, err)
		}
		if !bytes.Equal(got, oldValue) && !bytes.Equal(got, newValue) {
			t.Fatalf("path after replacement %d: got %d bytes, want complete old or new contents", i, len(got))
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, requested) {
		t.Fatal("final path contents do not match requested generation")
	}
}
