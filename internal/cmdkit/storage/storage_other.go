//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly && !windows

package storage

import (
	"os"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
)

// ServicesSupported reports whether gateway, bridge and events receive may run.
const ServicesSupported = false

// ValidPath refuses every path: these systems have no private file rules.
func ValidPath(string) bool { return false }

func Owned(os.FileInfo) bool { return false }

func checkDirectories(string) error { return command.ErrConfig }
func readable(os.FileInfo) bool     { return false }
func private(*os.File) error        { return command.ErrConfig }
func syncDirectory(string) error    { return command.ErrConfig }
