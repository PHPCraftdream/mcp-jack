// Package local runs the commands that only touch local files and stores.
package local

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
)

// Keygen creates a server or user key pair in two new files.
func Keygen(role, secretPath, publicPath string) error {
	if secretPath == publicPath || storage.PrivateParent(secretPath) != nil || storage.PrivateParent(publicPath) != nil {
		return command.ErrConfig
	}
	var secret, public []byte
	switch role {
	case "server":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return command.ErrConfig
		}
		secret = priv.Seed()
		clear(priv)
		public, err = json.Marshal(struct {
			Public string `json:"server_public_key"`
			KID    string `json:"server_kid"`
		}{jack.EncodeBase64URL(pub), jack.KeyID(pub)})
		if err != nil {
			return command.ErrConfig
		}
	case "user":
		issued, retained, err := userkey.IssueLocalPair()
		if err != nil {
			return command.ErrConfig
		}
		secret = issued.Secret()
		public, err = userkey.ExportPublicEnvelope(retained)
		if err != nil {
			return command.ErrConfig
		}
	default:
		return command.ErrConfig
	}
	defer clear(secret)
	return storage.CreateFiles([]string{publicPath, secretPath}, [][]byte{public, secret})
}

// Bootstrap creates a new state file with one administrator invite.
func Bootstrap(statePath, invitePath string) error {
	if statePath == invitePath || storage.PrivateParent(statePath) != nil || storage.PrivateParent(invitePath) != nil {
		return command.ErrConfig
	}
	unlock, err := storage.LockState(statePath)
	if err != nil {
		return err
	}
	defer unlock()
	state := server.NewMemoryState()
	code, err := server.BootstrapAdmin(state, time.Now().Unix(), 900, server.NativeOptions{})
	if err != nil {
		return command.ErrConfig
	}
	data, err := json.Marshal(struct {
		Version int                    `json:"version"`
		Keys    []server.RegistryEntry `json:"keys"`
		Invites []server.InviteRecord  `json:"invites"`
	}{1, []server.RegistryEntry{}, state.View().Invites})
	if err != nil {
		return command.ErrConfig
	}
	secret := []byte(code)
	defer clear(secret)
	return storage.CreateFiles([]string{statePath, invitePath}, [][]byte{data, secret})
}
