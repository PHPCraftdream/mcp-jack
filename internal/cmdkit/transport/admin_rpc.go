package transport

import (
	"bytes"
	"encoding/json"

	"github.com/PHPCraftdream/mcp-jack/client/modern"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/mcpversion"
)

// NativeBody builds a native tools/call request with sorted members, adding the
// modern version mirror when needed.
func (c *Connection) NativeBody(tool string, arguments map[string]any) ([]byte, error) {
	params := map[string]any{"name": tool, "arguments": arguments}
	if c.Era == "modern" {
		mirrors, err := modern.BuildRequestMirrors(mcpversion.Modern, "tools/call", params, nil)
		if err != nil {
			return nil, command.ErrConfig
		}
		params["_meta"] = mirrors.Meta
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}) != nil {
		return nil, command.ErrConfig
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}
