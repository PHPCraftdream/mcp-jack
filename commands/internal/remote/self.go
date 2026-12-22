package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/commands/internal/output"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
	"github.com/PHPCraftdream/mcp-jack/internal/strictjson"
	"github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
)

// Enroll enrolls the configured key with the proof of 03 section 3.2.
func Enroll(ctx context.Context, configPath, invitePath, name string) error {
	conn, err := transport.LoadCommandConnection(configPath)
	if err != nil {
		return err
	}
	code, err := storage.ReadPrivate(invitePath, 43)
	if err != nil {
		return err
	}
	defer clear(code)
	// The proof and the request must carry the same ts.
	now := time.Now()
	inviteKey, inviteProof, err := jack.EnrollProof(string(code), conn.Aud, conn.Signer.KID(), name, now.Unix())
	if err != nil {
		return command.ErrConfig
	}
	structured, err := call(ctx, conn, server.ToolEnroll, map[string]any{
		"invite_key": inviteKey, "invite_proof": inviteProof,
		"name": name, "public_key": jack.EncodeBase64URL(conn.Signer.PublicKey()),
	}, now)
	if err != nil {
		return err
	}
	f := strictjson.Object(structured)
	if f.String("kid") != conn.Signer.KID() || f.String("name") != name || !f.OK() {
		return command.ErrRemote
	}
	return nil
}

// WhoAmI describes the configured key.
func WhoAmI(ctx context.Context, configPath string) ([]byte, error) {
	conn, err := transport.LoadCommandConnection(configPath)
	if err != nil {
		return nil, err
	}
	structured, err := call(ctx, conn, server.ToolWhoAmI, map[string]any{}, time.Now())
	if err != nil {
		return nil, err
	}
	f := strictjson.Object(structured)
	line := output.Object{
		{"kid", f.String("kid")}, {"name", f.String("name")}, {"admin", f.Bool("admin")},
		{"not_before", f.NullableInt("not_before")}, {"not_after", f.NullableInt("not_after")},
	}
	if !f.OK() {
		return nil, command.ErrRemote
	}
	return output.Line(line), nil
}

// RotateKey replaces the caller's key. The new seed is on disk before the
// request, so a lost answer cannot lose it; the config is not changed.
func RotateKey(ctx context.Context, configPath, newKeyPath string) ([]byte, error) {
	conn, err := transport.LoadCommandConnection(configPath)
	if err != nil {
		return nil, err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, command.ErrConfig
	}
	seed := private.Seed()
	clear(private)
	defer clear(seed)
	next, err := userkey.ImportClientKey(seed)
	if err != nil || next.KID() == conn.Signer.KID() || next.KID() == jack.KeyID(conn.Pin) {
		return nil, command.ErrConfig
	}
	now := time.Now()
	proof, err := next.Sign([]byte(jack.RotateProofString(conn.Aud, conn.Signer.KID(), next.KID(), now.Unix())))
	if err != nil {
		return nil, command.ErrConfig
	}
	if err := storage.Exclusive(newKeyPath, seed); err != nil {
		return nil, err
	}
	structured, err := call(ctx, conn, server.ToolRotateKey, map[string]any{
		"public_key": jack.EncodeBase64URL(next.PublicKey()), "proof": jack.EncodeBase64URL(proof),
	}, now)
	if err != nil {
		return nil, err
	}
	f := strictjson.Object(structured)
	if f.String("kid") != next.KID() || !f.OK() {
		return nil, command.ErrRemote
	}
	return output.Line(output.Object{{"kid", next.KID()}}), nil
}
