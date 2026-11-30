//go:build (!linux && !windows) || android

package ownedfile

import (
	"errors"
	"os"
	"path/filepath"
)

// Privacy is the operator's responsibility.
// bbolt's single-owner mechanism is its advisory database-file lock
// (exclusive read-write, shared read-only). On Solaris, illumos and AIX bbolt
// v1.5.0 takes it with fcntl F_SETLK, whose scope is the process, so a second
// open in the same process may not be excluded there: UNVERIFIED, not run.
func PrivateDirectory(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrUnavailable
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() {
		return ErrUnavailable
	}
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrUnavailable
	}
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return ErrUnavailable
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return ErrUnavailable
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return ErrUnavailable
	}
	if err := directory.Close(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func openPrivateFile(path string, flags int, mode os.FileMode, create bool) (*os.File, error) {
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	file, err := os.OpenFile(path, flags, mode)
	if err != nil {
		return nil, ErrUnavailable
	}
	info, err := file.Stat()
	valid := err == nil && info.Mode().IsRegular()
	if valid {
		valid = info.Size() <= MaxFileBytes && (create || info.Size() >= 4*PageBytes)
	}
	if !valid {
		_ = file.Close()
		return nil, ErrInvalidStore
	}
	return file, nil
}

// replaceFile syncs a same-directory temporary file before replacing the target.
func replaceFile(path string, contents []byte) error {
	if err := PrivateDirectory(path); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".ownedfile-*")
	if err != nil {
		return ErrUnavailable
	}
	temporaryPath := temporary.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(temporaryPath)
		}
	}()
	written, err := temporary.Write(contents)
	if err != nil || written != len(contents) {
		_ = temporary.Close()
		return ErrUnavailable
	}
	if temporary.Sync() != nil {
		_ = temporary.Close()
		return ErrUnavailable
	}
	if temporary.Close() != nil {
		return ErrUnavailable
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return ErrUnavailable
	}
	keep = true
	return syncDirectory(filepath.Dir(path))
}
