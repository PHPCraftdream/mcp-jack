//go:build windows

package ownedfile

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Windows does not enforce privacy in this layer. The operator is responsible for
// running it under a dedicated account and protecting the directory.
func PrivateDirectory(path string) error {
	return validateWindowsPath(path)
}

func validateWindowsPath(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrUnavailable
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() {
		return ErrUnavailable
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return ErrUnavailable
	}
	if err != nil && !os.IsNotExist(err) {
		return ErrUnavailable
	}
	return nil
}

func syncDirectory(path string) error {
	// Windows does not support syncing a directory handle through os.File.Sync
	// (the native host probe returns ERROR_ACCESS_DENIED). This best-effort no-op
	// does not guarantee directory-entry durability after power loss.
	_ = path
	return nil
}

func openPrivateFile(path string, flags int, mode os.FileMode, create bool) (*os.File, error) {
	if err := validateWindowsPath(path); err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ)
	switch flags & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	}
	if flags&os.O_CREATE != 0 {
		access |= windows.GENERIC_WRITE
	}
	creation := uint32(windows.OPEN_EXISTING)
	if flags&os.O_CREATE != 0 && flags&os.O_EXCL != 0 {
		creation = windows.CREATE_NEW
	} else if flags&os.O_CREATE != 0 {
		creation = windows.OPEN_ALWAYS
	}
	attrs := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if mode&0200 == 0 {
		attrs = windows.FILE_ATTRIBUTE_READONLY
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, ErrUnavailable
	}
	handle, err := windows.CreateFile(name, access, 0, nil, creation, attrs, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	file := os.NewFile(uintptr(handle), path)
	if flags&os.O_TRUNC != 0 {
		if err := file.Truncate(0); err != nil {
			_ = file.Close()
			return nil, ErrUnavailable
		}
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

// replaceFile writes and syncs a same-directory temp before replacing the target with
// MoveFileExW using MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH. This observes
// complete after-replacement bytes.
// UNVERIFIED: concurrent-reader atomicity and universal filesystem or power-loss guarantees are not established.
func replaceFile(path string, contents []byte) error {
	if err := validateWindowsPath(path); err != nil {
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
	from, err := windows.UTF16PtrFromString(temporaryPath)
	if err != nil {
		return ErrUnavailable
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ErrUnavailable
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return ErrUnavailable
	}
	keep = true
	return nil
}
