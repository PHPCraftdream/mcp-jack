// Package sealed runs one call of the signing transport through the encrypted
// sessions.
package sealed

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1/encclient"
)

// MaxBody is the largest plain response body; its envelope may add
// enc1.MaxOverhead.
const MaxBody = 1 << 20

// Call is one request of a transport with encryption on.
type Call struct {
	Cache     *encclient.Cache
	Mode      jack.Encryption
	KID, Aud  string
	ServerKey []byte
	Now       func() time.Time
	// Request is the request as given; its body has been read into Body.
	Request *http.Request
	Body    []byte
	// Exchange signs req, sends it and verifies the answer, reading at most
	// limit body bytes. opening selects the current signing clock.
	Exchange func(req *http.Request, opening bool, limit int) (*http.Response, []byte, string, error)
}

// WithBody returns a copy of req that carries body.
func WithBody(req *http.Request, ctx context.Context, body []byte) *http.Request {
	r := req.Clone(ctx)
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	r.ContentLength = int64(len(body))
	return r
}

// Do sends the call by send, encrypted whenever the mode and the server allow
// it. keys is nil for a plain request.
func (c Call) Do(send func(req *http.Request, keys *enc1.Keys) (encclient.Reply, error)) (encclient.Reply, error) {
	ctx := c.Request.Context()
	// An opening may outlive this call, so it works on its own copy.
	template := c.Request.Clone(context.Background())
	template.Body, template.GetBody, template.Trailer = nil, nil, nil
	if template.Header == nil {
		template.Header = http.Header{}
	}
	host := template.Host
	if host == "" {
		host = template.URL.Host
	}
	target := template.URL.RequestURI()
	return encclient.Plan{
		Cache: c.Cache, Mode: c.Mode, Now: c.Now,
		Key:    encclient.Key{KID: c.KID, Aud: c.Aud, Endpoint: template.URL.Scheme + "://" + host + target, ServerKID: jack.KeyID(c.ServerKey)},
		Method: c.Request.Method, Target: target, Header: template.Header, Body: c.Body,
		Open: func(ctx context.Context, header http.Header, body []byte) (encclient.Reply, error) {
			r := WithBody(template, ctx, body)
			r.Method, r.Header = http.MethodPost, header
			resp, answer, signature, err := c.Exchange(r, true, MaxBody)
			if err != nil {
				return encclient.Reply{}, err
			}
			return encclient.Reply{Status: resp.StatusCode, Header: resp.Header, Body: answer, RequestSig: signature}, nil
		},
		Send: func(header http.Header, body []byte, keys *enc1.Keys) (encclient.Reply, error) {
			r := WithBody(c.Request, ctx, body)
			r.Header = header
			if keys != nil || c.Mode == jack.EncryptionRequired {
				// Neither an envelope nor an exempt call has content outside its body.
				r.Trailer = nil
			}
			if keys == nil {
				// The rest of a plain request stays as the caller built it.
				r.ContentLength = c.Request.ContentLength
			}
			return send(r, keys)
		},
	}.Do(ctx)
}

// Frames returns the frame decryptor factory of a stream opened inside keys,
// or nil for a plain request.
func Frames(keys *enc1.Keys) func(requestSig, streamSID string) (func(uint64, string) (string, error), error) {
	if keys == nil {
		return nil
	}
	own := *keys
	return func(requestSig, streamSID string) (func(uint64, string) (string, error), error) {
		defer own.Erase()
		bad := &jack.Error{Code: jack.CodeEncryptionBadResponse, Message: "the stream cannot be decrypted"}
		signature, err := jack.DecodeBase64URLFixed(requestSig, 64)
		if err != nil {
			return nil, bad
		}
		sid, err := jack.DecodeBase64URLFixed(streamSID, 16)
		if err != nil {
			return nil, bad
		}
		frames, err := own.Stream(signature, sid)
		if err != nil {
			return nil, err
		}
		return frames.Open, nil
	}
}
