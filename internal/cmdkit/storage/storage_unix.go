//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package storage

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
)

// ServicesSupported reports whether gateway, bridge and events receive may run.
const ServicesSupported = true

// ValidPath reports whether path is absolute and already normalized.
func ValidPath(path string) bool {
	return len(path) <= MaxPath && path != "/" && filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

// Owned reports whether the effective user owns the file.
func Owned(info os.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid())
}

func checkDirectories(path string) error {
	parent := filepath.Dir(path)
	p, err := os.Lstat(parent)
	if err != nil || !p.IsDir() || p.Mode().Perm() != 0700 || !Owned(p) {
		return command.ErrConfig
	}
	for dir := parent; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return command.ErrConfig
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) {
			return command.ErrConfig
		}
		if info.Mode().Perm()&0022 != 0 && !(info.Mode()&os.ModeSticky != 0 && owner.Uid == 0) {
			return command.ErrConfig
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	return nil
}

func readable(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm() == 0600 && Owned(info)
}

// private restores the mode the process umask may have narrowed.
func private(f *os.File) error { return f.Chmod(0600) }

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return command.ErrConfig
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return command.ErrConfig
	}
	return nil
}
