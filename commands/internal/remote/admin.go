package remote

import (
	"context"
	"crypto/ed25519"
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

// admin loads the configuration and sends one administration request.
func admin(ctx context.Context, configPath, tool string, arguments map[string]any) (*strictjson.Fields, error) {
	conn, err := transport.LoadCommandConnection(configPath)
	if err != nil {
		return nil, err
	}
	structured, err := call(ctx, conn, tool, arguments, time.Now())
	if err != nil {
		return nil, err
	}
	return strictjson.Object(structured), nil
}

func userLine(f *strictjson.Fields) output.Object {
	return output.Object{
		{"kid", f.String("kid")}, {"public_key", f.String("public_key")}, {"name", f.String("name")},
		{"admin", f.Bool("admin")}, {"not_before", f.NullableInt("not_before")}, {"not_after", f.NullableInt("not_after")},
	}
}

// UserList returns the registry.
func UserList(ctx context.Context, configPath string) ([]byte, error) {
	f, err := admin(ctx, configPath, server.ToolAdminUserList, map[string]any{})
	if err != nil {
		return nil, err
	}
	users := []output.Object{}
	ok := true
	for _, item := range f.Array("users") {
		entry := strictjson.Object(item)
		users = append(users, userLine(entry))
		ok = ok && entry.OK()
	}
	if !ok || !f.OK() {
		return nil, command.ErrRemote
	}
	return output.Line(users), nil
}

// UserGet returns one registry entry.
func UserGet(ctx context.Context, configPath, kid string) ([]byte, error) {
	f, err := admin(ctx, configPath, server.ToolAdminUserGet, map[string]any{"kid": kid})
	if err != nil {
		return nil, err
	}
	line := userLine(f)
	if !f.OK() || f.String("kid") != kid {
		return nil, command.ErrRemote
	}
	return output.Line(line), nil
}

// NewUser is the input of UserCreate.
type NewUser struct {
	PublicFile, Name    string
	Admin               bool
	NotBefore, NotAfter *int64
}

// UserCreate registers the key of a public envelope.
func UserCreate(ctx context.Context, configPath string, user NewUser) ([]byte, error) {
	data, err := storage.ReadPrivate(user.PublicFile, 4096)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	public, err := userkey.ImportServerPublicEnvelope(data)
	if err != nil {
		return nil, command.ErrConfig
	}
	arguments := map[string]any{"name": user.Name, "public_key": jack.EncodeBase64URL(public.PublicKey()), "admin": user.Admin}
	if user.NotBefore != nil {
		arguments["not_before"] = *user.NotBefore
	}
	if user.NotAfter != nil {
		arguments["not_after"] = *user.NotAfter
	}
	f, err := admin(ctx, configPath, server.ToolAdminUserCreate, arguments)
	if err != nil {
		return nil, err
	}
	if f.String("kid") != public.KID() || !f.OK() {
		return nil, command.ErrRemote
	}
	return output.Line(output.Object{{"kid", public.KID()}}), nil
}

// UserSetAdmin changes the admin flag.
func UserSetAdmin(ctx context.Context, configPath, kid string, value bool) ([]byte, error) {
	f, err := admin(ctx, configPath, server.ToolAdminUserSetAdmin, map[string]any{"kid": kid, "admin": value})
	if err != nil {
		return nil, err
	}
	if f.String("kid") != kid || f.Bool("admin") != value || !f.OK() {
		return nil, command.ErrRemote
	}
	return output.Line(output.Object{{"kid", kid}, {"admin", value}}), nil
}

// UserRevoke removes a key.
func UserRevoke(ctx context.Context, configPath, kid string) ([]byte, error) {
	f, err := admin(ctx, configPath, server.ToolAdminUserRevoke, map[string]any{"kid": kid})
	if err != nil {
		return nil, err
	}
	if f.String("kid") != kid || !f.OK() {
		return nil, command.ErrRemote
	}
	return output.Line(output.Object{{"kid", kid}}), nil
}

// InviteCreate reserves the private file, then writes the code of a verified
// answer to it. The empty file stays after a failure. keyTTL 0 is not sent.
func InviteCreate(ctx context.Context, configPath, invitePath string, adminInvite bool, ttl, keyTTL int64) ([]byte, error) {
	conn, err := transport.LoadCommandConnection(configPath)
	if err != nil {
		return nil, err
	}
	files, err := storage.Reserve(invitePath)
	if err != nil {
		return nil, err
	}
	defer files[0].Close()
	arguments := map[string]any{"admin": adminInvite, "ttl_seconds": ttl}
	if keyTTL != 0 {
		arguments["key_ttl_seconds"] = keyTTL
	}
	structured, err := call(ctx, conn, server.ToolAdminInviteCreate, arguments, time.Now())
	if err != nil {
		return nil, err
	}
	f := strictjson.Object(structured)
	id, code, expires := f.String("invite_id"), f.String("code"), f.Int("expires_at")
	if !f.OK() || expires <= 0 {
		return nil, command.ErrRemote
	}
	key, err := jack.InviteKey(code)
	if err != nil {
		return nil, command.ErrRemote
	}
	defer clear(key)
	if id != jack.KeyID(key.Public().(ed25519.PublicKey)) {
		return nil, command.ErrRemote
	}
	secret := []byte(code)
	defer clear(secret)
	if err := files[0].Commit(secret); err != nil {
		return nil, err
	}
	return output.Line(output.Object{{"invite_id", id}, {"expires_at", expires}}), nil
}

// InviteList returns the live or the used invites of the same answer.
func InviteList(ctx context.Context, configPath string, used bool) ([]byte, error) {
	f, err := admin(ctx, configPath, server.ToolAdminInviteList, map[string]any{})
	if err != nil {
		return nil, err
	}
	live, spent := f.Array("invites"), f.Array("used_invites")
	lines, ok := inviteLines(live, false)
	usedLines, usedOK := inviteLines(spent, true)
	if !ok || !usedOK || !f.OK() {
		return nil, command.ErrRemote
	}
	if used {
		lines = usedLines
	}
	return output.Line(lines), nil
}

func inviteLines(items []any, used bool) ([]output.Object, bool) {
	list := []output.Object{}
	ok := true
	for _, item := range items {
		entry := strictjson.Object(item)
		line := output.Object{
			{"invite_id", entry.String("invite_id")}, {"admin", entry.Bool("admin")}, {"created_by", entry.String("created_by")},
			{"created_at", entry.Int("created_at")}, {"expires_at", entry.Int("expires_at")},
		}
		if used {
			line = append(line, output.Member{"used_by", entry.String("used_by")}, output.Member{"used_at", entry.Int("used_at")})
		}
		list = append(list, line)
		ok = ok && entry.OK()
	}
	return list, ok
}

// InviteRevoke removes a live invite.
func InviteRevoke(ctx context.Context, configPath, id string) ([]byte, error) {
	f, err := admin(ctx, configPath, server.ToolAdminInviteRevoke, map[string]any{"invite_id": id})
	if err != nil {
		return nil, err
	}
	if f.String("invite_id") != id || !f.OK() {
		return nil, command.ErrRemote
	}
	return output.Line(output.Object{{"invite_id", id}}), nil
}
