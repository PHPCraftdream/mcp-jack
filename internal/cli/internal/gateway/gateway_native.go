package gateway

import (
	"encoding/json"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/server"
)

type gatewayNative struct {
	native       *server.Native
	serverKID    string
	serverKIDs   map[string]bool
	serverKeys   server.NativeTools
	webhookKeys  server.NativeTools
	adminEnabled bool
}

func (n gatewayNative) Call(c *server.NativeCall) (server.NativeResult, *jack.Error) {
	deny := func() (server.NativeResult, *jack.Error) {
		return server.NativeResult{}, &jack.Error{HTTPStatus: 403, Code: jack.CodeOperationDenied, Message: "operation is not enabled"}
	}
	if c == nil || n.native == nil || c.Kid == n.serverKID || n.serverKIDs[c.Kid] {
		return deny()
	}
	if c.Tool == server.ToolServerKey && n.serverKeys != nil {
		return n.serverKeys.Call(c)
	}
	if c.Tool == server.ToolWebhookKey && n.webhookKeys != nil {
		return n.webhookKeys.Call(c)
	}
	switch c.Tool {
	case server.ToolEnroll, server.ToolWhoAmI:
		return n.native.Call(c)
	case server.ToolRotateKey:
		// A caller must not take over one of the server's own keys.
		if kid := rotationTarget(c.Arguments); kid != "" && (kid == n.serverKID || n.serverKIDs[kid]) {
			c.Target = kid
			return deny()
		}
		return n.native.Call(c)
	}
	if n.adminEnabled {
		switch c.Tool {
		case server.ToolAdminUserList, server.ToolAdminUserGet, server.ToolAdminUserCreate,
			server.ToolAdminUserSetAdmin, server.ToolAdminUserRevoke,
			server.ToolAdminInviteCreate, server.ToolAdminInviteList, server.ToolAdminInviteRevoke:
			return n.native.Call(c)
		}
	}
	return deny()
}

// rotationTarget returns the key id of the requested new key, or "" when the
// argument is not usable; the native tool then refuses it.
func rotationTarget(arguments json.RawMessage) string {
	var members map[string]json.RawMessage
	var encoded string
	if json.Unmarshal(arguments, &members) != nil || json.Unmarshal(members["public_key"], &encoded) != nil {
		return ""
	}
	key, err := jack.DecodeBase64URLFixed(encoded, 32)
	if err != nil {
		return ""
	}
	return jack.KeyID(key)
}
