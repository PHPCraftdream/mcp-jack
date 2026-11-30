//go:build linux && !android

package platform_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/durable/internal/testfixture"
)

// Linux alone checks the UID, mode, and parent-permission privacy contract.
func TestUnsafePermissionsRefuseBeforeCreation(t *testing.T) {
	now := int64(100)
	directory := testfixture.PrivateDirectory(t)
	path := filepath.Join(directory, "nonces.db")
	opts := durable.Options{DeploymentID: "public-test-deployment", Window: 30, Now: func() int64 { return now }}
	if err := durable.InitializeUnused(path, opts); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if owner, err := durable.Open(path, opts); err == nil {
		_ = owner.Close()
		t.Fatal("public-readable database admitted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(directory, "new.db")
	if err := durable.InitializeUnused(missing, opts); err == nil {
		t.Fatal("unsafe directory admitted")
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unsafe initialization created a file")
	}
}
