// Package remote runs the commands that send one signed request.
package remote

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/wire"
	"github.com/PHPCraftdream/mcp-jack/internal/strictjson"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// call sends exactly one request and returns the structuredContent of a
// verified answer, checked in the order of spec 07 section 6. The body is
// signed here rather than by client.Transport, which refuses redirects and
// streams before verification and would change the diagnostic.
func call(ctx context.Context, conn *transport.Connection, tool string, arguments map[string]any, now time.Time) (any, error) {
	body, err := conn.NativeBody(tool, arguments)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, conn.Timeout)
	defer cancel()
	request, err := conn.NewRequest(bounded, body)
	if err != nil {
		return nil, err
	}
	nonce, err := client.RandomNonce()
	if err != nil {
		return nil, command.ErrConfig
	}
	header, err := client.SignRequest(conn.Signer, conn.Aud, request.Method, request.URL.RequestURI(), body, nonce, now)
	if err != nil {
		return nil, command.ErrConfig
	}
	auth, err := jack.ParseRequestAuth([]string{header})
	if err != nil {
		return nil, command.ErrConfig
	}
	request.Header.Set("Jack-Auth", header)
	// An empty value keeps net/http from adding its own.
	request.Header.Set("User-Agent", "")

	// A failed exchange is a cancellation only when the host cancelled.
	failed := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return command.ErrRemote
	}
	base := transport.DirectTransport(conn.Timeout)
	defer base.CloseIdleConnections()
	response, err := transport.NewOneShot(base).RoundTrip(request)
	if err != nil {
		return nil, failed()
	}
	defer response.Body.Close()
	// An unsigned 401 is all a server says to an enrollment without an invite.
	if tool == server.ToolEnroll && response.StatusCode == http.StatusUnauthorized {
		return nil, command.ErrEnrollRejected
	}
	switch response.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return nil, command.ErrRemote
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, wire.MaxBody+1))
	defer clear(answer)
	if err != nil || len(answer) > wire.MaxBody {
		return nil, failed()
	}
	if client.VerifyResponse(conn.Pin, response.StatusCode, response.Header.Values("Jack-Auth"), auth.Sig, answer, time.Now(), 0) != nil {
		return nil, command.ErrRemote
	}
	if response.StatusCode != http.StatusOK {
		return nil, &transport.VerifiedStatusError{Status: response.StatusCode}
	}
	if !acceptedHeaders(response.Header, conn.ProtocolVersion()) {
		return nil, command.ErrProtocol
	}
	return structuredContent(answer)
}

func acceptedHeaders(h http.Header, version string) bool {
	if len(h.Values("Content-Encoding")) != 0 || len(h.Values("Content-Type")) != 1 {
		return false
	}
	media, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	versions := h.Values("MCP-Protocol-Version")
	return len(versions) == 0 || (len(versions) == 1 && versions[0] == version)
}

// maxNesting counts objects and arrays, the outer object included.
const maxNesting = 64

func nesting(value any) int {
	deepest := 0
	switch v := value.(type) {
	case map[string]any:
		for _, item := range v {
			deepest = max(deepest, nesting(item))
		}
	case []any:
		for _, item := range v {
			deepest = max(deepest, nesting(item))
		}
	default:
		return 0
	}
	return deepest + 1
}

func structuredContent(answer []byte) (any, error) {
	value, err := strictjson.Scan(answer)
	if err != nil || nesting(value) > maxNesting {
		return nil, command.ErrRemote
	}
	message, _ := value.(map[string]any)
	result, _ := message["result"].(map[string]any)
	_, failed := message["error"]
	isError, present := result["isError"]
	structured, ok := result["structuredContent"].(map[string]any)
	if message["jsonrpc"] != "2.0" || message["id"] != json.Number("1") || failed || (present && isError != false) || !ok {
		return nil, command.ErrRemote
	}
	return structured, nil
}
