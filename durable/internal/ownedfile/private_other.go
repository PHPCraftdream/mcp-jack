//go:build !linux && !windows

package ownedfile

import "os"

func PrivateDirectory(string) error {
	return ErrUnsupported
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

func openPrivateFile(string, int, os.FileMode, bool) (*os.File, error) {
	return nil, ErrUnsupported
}
