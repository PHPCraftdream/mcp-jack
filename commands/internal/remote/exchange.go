// Package remote runs the commands that send one signed request.
package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/wire"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1/encclient"
	"github.com/PHPCraftdream/mcp-jack/internal/strictjson"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// call sends the request of one command and returns the structuredContent of a
// verified answer, checked in the order of spec 07 section 6. The body is
// signed here rather than by client.Transport, which refuses redirects and
// streams before verification and would change the diagnostic. With encryption
// on, one jack.session.open precedes it; nothing is ever repeated.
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
	// A failed exchange is a cancellation only when the host cancelled.
	failed := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return command.ErrRemote
	}
	enrolling := tool == server.ToolEnroll
	send := func(header http.Header, body []byte, keys *enc1.Keys) (encclient.Reply, error) {
		limit := wire.MaxBody
		if keys != nil {
			limit += enc1.MaxOverhead
		}
		return exchange(bounded, conn, request, header, body, now, limit, enrolling, failed)
	}
	var reply encclient.Reply
	if conn.Encryption.Enabled() {
		reply, err = encclient.Plan{
			Cache: &encclient.Cache{}, Mode: conn.Encryption, Now: time.Now, NoResend: true,
			Key:    encclient.Key{KID: conn.Signer.KID(), Aud: conn.Aud, Endpoint: conn.Endpoint, ServerKID: jack.KeyID(conn.Pin)},
			Method: request.Method, Target: request.URL.RequestURI(), Header: request.Header.Clone(), Body: body,
			// The opening is signed with the current time, never with the proof's.
			Open: func(ctx context.Context, header http.Header, body []byte) (encclient.Reply, error) {
				return exchange(ctx, conn, request, header, body, time.Now(), wire.MaxBody, false, failed)
			},
			Send: send,
		}.Do(bounded)
		var refused *jack.Error
		if errors.As(err, &refused) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, failed()
		}
	} else {
		reply, err = send(request.Header.Clone(), body, nil)
	}
	if err != nil {
		return nil, err
	}
	defer clear(reply.Body)
	if reply.Status != http.StatusOK {
		return nil, &transport.VerifiedStatusError{Status: reply.Status}
	}
	if len(reply.Body) > wire.MaxBody {
		return nil, command.ErrRemote
	}
	if !acceptedHeaders(reply.Header, conn.ProtocolVersion()) {
		return nil, command.ErrProtocol
	}
	return structuredContent(reply.Body)
}

// exchange signs body, sends it exactly once with header to the endpoint of
// template and returns the verified answer, whatever its status.
func exchange(ctx context.Context, conn *transport.Connection, template *http.Request, header http.Header, body []byte,
	at time.Time, limit int, enrolling bool, failed func() error) (encclient.Reply, error) {
	none := encclient.Reply{}
	request := template.Clone(ctx)
	request.Header = header.Clone()
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	nonce, err := client.RandomNonce()
	if err != nil {
		return none, command.ErrConfig
	}
	signed, err := client.SignRequest(conn.Signer, conn.Aud, request.Method, request.URL.RequestURI(), body, nonce, at)
	if err != nil {
		return none, command.ErrConfig
	}
	auth, err := jack.ParseRequestAuth([]string{signed})
	if err != nil {
		return none, command.ErrConfig
	}
	request.Header.Set("Jack-Auth", signed)
	// An empty value keeps net/http from adding its own.
	request.Header.Set("User-Agent", "")

	base := transport.DirectTransport(conn.Timeout)
	defer base.CloseIdleConnections()
	response, err := transport.NewOneShot(base).RoundTrip(request)
	if err != nil {
		return none, failed()
	}
	defer response.Body.Close()
	// An unsigned 401 is all a server says to an enrollment without an invite.
	if enrolling && response.StatusCode == http.StatusUnauthorized {
		return none, command.ErrEnrollRejected
	}
	switch response.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return none, command.ErrRemote
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(answer) > limit {
		return none, failed()
	}
	if client.VerifyResponse(conn.Pin, response.StatusCode, response.Header.Values("Jack-Auth"), auth.Sig, answer, time.Now(), 0) != nil {
		return none, command.ErrRemote
	}
	return encclient.Reply{Status: response.StatusCode, Header: response.Header, Body: answer, RequestSig: auth.Sig}, nil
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
