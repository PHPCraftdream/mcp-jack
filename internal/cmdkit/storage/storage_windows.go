//go:build windows

package storage

import (
	"os"
	"strings"
	"syscall"
)

// ServicesSupported reports whether gateway, bridge and events receive may run.
const ServicesSupported = false

// ValidPath accepts only a normalized drive path such as C:\dir\file.
func ValidPath(path string) bool {
	if len(path) > MaxPath || len(path) < 4 || !driveLetter(path[0]) || path[1] != ':' || path[2] != '\\' {
		return false
	}
	for _, segment := range strings.Split(path[3:], `\`) {
		if !validSegment(segment) {
			return false
		}
	}
	return true
}

func driveLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

func validSegment(segment string) bool {
	if segment == "" || segment[len(segment)-1] == '.' || segment[len(segment)-1] == ' ' || strings.ContainsAny(segment, `/:*?"<>|`) {
		return false
	}
	for i := 0; i < len(segment); i++ {
		if segment[i] < 0x20 {
			return false
		}
	}
	base, _, _ := strings.Cut(segment, ".")
	switch name := strings.ToUpper(base); name {
	case "CON", "PRN", "AUX", "NUL":
		return false
	default:
		return len(name) != 4 || (name[:3] != "COM" && name[:3] != "LPT") || name[3] < '1' || name[3] > '9'
	}
}

// Owned is used by the services only, which do not run on Windows.
func Owned(os.FileInfo) bool { return false }

// Permissions are the operator's responsibility on Windows.
func checkDirectories(string) error { return nil }

// A junction is a directory that os does not report as one, hence the
// attribute. Other reparse points are not checked.
func readable(info os.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && data.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 &&
		info.Mode()&(os.ModeDir|os.ModeSymlink|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) == 0
}

func private(*os.File) error { return nil }

// Windows cannot flush a directory handle opened this way.
func syncDirectory(string) error { return nil }
