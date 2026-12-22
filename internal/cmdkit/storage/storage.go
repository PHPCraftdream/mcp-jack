// Package storage reads and creates private files by the rules of spec 07
// section 4.
package storage

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/strictjson"
)

// MaxPath is the longest accepted path in bytes.
const MaxPath = 4096

// ConfigLimit bounds configuration and receipt files.
const ConfigLimit = 16384

// PrivateParent checks the path grammar and, on POSIX systems, the directories.
func PrivateParent(path string) error {
	if !ValidPath(path) {
		return command.ErrConfig
	}
	return checkDirectories(path)
}

// CheckFile applies the rules for a file that is read, without reading it.
func CheckFile(path string) error {
	_, err := statFile(path)
	return err
}

func statFile(path string) (os.FileInfo, error) {
	if PrivateParent(path) != nil {
		return nil, command.ErrConfig
	}
	info, err := os.Lstat(path)
	if err != nil || !readable(info) {
		return nil, command.ErrConfig
	}
	return info, nil
}

func ReadPrivate(path string, limit int64) ([]byte, error) {
	before, err := statFile(path)
	if err != nil || before.Size() > limit {
		return nil, command.ErrConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, command.ErrConfig
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, command.ErrConfig
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		clear(b)
		return nil, command.ErrConfig
	}
	return b, nil
}

// File is a reserved, still empty private file.
type File struct {
	file *os.File
	path string
}

// Reserve creates new private files, all or none, and flushes their directories.
func Reserve(paths ...string) ([]*File, error) {
	files := make([]*File, 0, len(paths))
	abandon := func() ([]*File, error) {
		for _, f := range files {
			_ = f.file.Close()
			_ = os.Remove(f.path)
		}
		return nil, command.ErrConfig
	}
	for _, path := range paths {
		if PrivateParent(path) != nil {
			return abandon()
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return abandon()
		}
		files = append(files, &File{file: f, path: path})
		if private(f) != nil || f.Sync() != nil || syncDirectory(filepath.Dir(path)) != nil {
			return abandon()
		}
	}
	return files, nil
}

// Commit writes, flushes and closes a reserved file. A failure leaves it.
func (f *File) Commit(data []byte) error {
	n, err := f.file.Write(data)
	ok := err == nil && n == len(data) && f.file.Sync() == nil
	if f.file.Close() != nil || !ok || syncDirectory(filepath.Dir(f.path)) != nil {
		return command.ErrConfig
	}
	return nil
}

// Close releases a reservation that will stay empty.
func (f *File) Close() { _ = f.file.Close() }

// CreateFiles reserves every file before the first write.
func CreateFiles(paths []string, contents [][]byte) error {
	if len(paths) != len(contents) {
		return command.ErrConfig
	}
	files, err := Reserve(paths...)
	if err != nil {
		return err
	}
	for i, f := range files {
		if f.Commit(contents[i]) != nil {
			err = command.ErrConfig
		}
	}
	return err
}

func Exclusive(path string, data []byte) error {
	return CreateFiles([]string{path}, [][]byte{data})
}

func LockState(path string) (func(), error) {
	if err := Exclusive(path+".owner", []byte("jack owner\n")); err != nil {
		return nil, err
	}
	return func() { _ = os.Remove(path + ".owner") }, nil
}

// ReplaceSuffix names the copy Replace writes before the rename.
const ReplaceSuffix = ".compact"

// Replace atomically substitutes a private file; the caller owns its lock.
// replaced means the new content is in place, even with an error: then its
// directory entry may not be durable.
func Replace(path string, data []byte) (replaced bool, err error) {
	next := path + ReplaceSuffix
	if PrivateParent(next) != nil {
		return false, command.ErrConfig
	}
	if e := os.Remove(next); e != nil && !os.IsNotExist(e) {
		return false, command.ErrConfig
	}
	if Exclusive(next, data) != nil || os.Rename(next, path) != nil {
		_ = os.Remove(next)
		return false, command.ErrConfig
	}
	return true, syncDirectory(filepath.Dir(path))
}

// DecodeConfig is the decoder of the jack service configurations.
func DecodeConfig(path string, dst any) error {
	b, err := ReadPrivate(path, ConfigLimit)
	if err != nil {
		return err
	}
	value, err := strictjson.Scan(b)
	// encoding/json reads null into a struct without an error.
	if _, object := value.(map[string]any); err != nil || !object || !strictjson.ExactNames(value, reflect.TypeOf(dst)) {
		return command.ErrConfig
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return command.ErrConfig
	}
	return nil
}
