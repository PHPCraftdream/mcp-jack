package rotationclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/client/internal/urlpolicy"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1/encclient"
	"github.com/PHPCraftdream/mcp-jack/rotation"
)

var ErrRequestUnavailable = errors.New("rotation client: request outcome unavailable; no retry performed")

// HTTPClient does not own the store; without a caller transport it creates one anew for each attempt.
type HTTPClient struct {
	controller *Controller
	signer     client.Signer
	endpoint   *url.URL
	timeout    time.Duration
	base       http.RoundTripper
	encryption jack.Encryption
	sessions   encclient.Cache
}

// SetEncryption selects the client mode of encrypted sessions
// (spec/candidate/session-encryption.md section 5); call it before the first
// request. With encryption on, an attempt may be preceded by jack.session.open
// and, after encryption_session_unknown, repeated once. An http endpoint on a
// non-loopback host needs EncryptionRequired; without it every request fails.
func (sender *HTTPClient) SetEncryption(mode jack.Encryption) error {
	if !mode.Valid() {
		return localError("rotation_state_unknown")
	}
	sender.encryption = mode
	return nil
}

// Reply contains only the authenticated status/body after the final gate.
type Reply struct {
	Status int
	Body   []byte
}

// NewHTTP uses a built-in per-attempt transport: no proxy, TLS 1.2+, HTTP/1.1, no keep-alive.
func NewHTTP(store ClientTrustState, signer client.Signer, timeout time.Duration) (*HTTPClient, error) {
	return NewHTTPWithTransport(store, signer, timeout, nil)
}

// NewHTTPWithTransport sends every attempt through base, for example a caller's
// tunnel; nil means the built-in transport of NewHTTP. The SDK still makes one
// attempt with no retry, refuses redirects and content encodings, bounds the
// body, applies timeout and verifies the signed response. Dialing, proxying,
// TLS, connection reuse and header-size limits belong to base. A signing
// *client.Transport or a typed nil base is refused.
func NewHTTPWithTransport(store ClientTrustState, signer client.Signer, timeout time.Duration, base http.RoundTripper) (*HTTPClient, error) {
	if timeout <= 0 || timeout > 30*time.Second {
		return nil, localError("rotation_state_unknown")
	}
	if base != nil {
		if _, signing := base.(*client.Transport); signing || isNil(base) {
			return nil, localError("rotation_state_unknown")
		}
	}
	controller, err := New(store)
	if err != nil {
		return nil, err
	}
	if _, err := client.NewClient(client.Config{BaseURL: controller.binding.Endpoint, Aud: controller.binding.Audience, Signer: signer, ServerKey: controller.checkpoint.PublicKey[:],
		// The real mode is set later; every request checks the endpoint under it.
		Encryption: jack.EncryptionRequired}); err != nil {
		return nil, localError("rotation_state_unknown")
	}
	endpoint, err := url.Parse(controller.binding.Endpoint)
	if err != nil {
		return nil, localError("rotation_state_unknown")
	}
	return &HTTPClient{controller: controller, signer: signer, endpoint: endpoint, timeout: timeout, base: base}, nil
}

func (sender *HTTPClient) exchange(ctx context.Context, body []byte, limit int, expected *rotation.TrustSnapshot) (Response, error) {
	if ctx == nil || len(body) > 1<<20 {
		return Response{}, localError("rotation_result_invalid")
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	if err := urlpolicy.Check(sender.controller.binding.Endpoint, sender.encryption); err != nil {
		return Response{}, err
	}
	owned := append([]byte(nil), body...)
	snapshot, err := sender.controller.state()
	if err != nil {
		return Response{}, err
	}
	if expected != nil && !sender.controller.equal(snapshot, *expected) {
		return Response{}, localError("rotation_state_changed")
	}
	clock, err := sender.controller.store.CheckSnapshotClock(snapshot)
	if err != nil {
		return Response{}, mappedError(err, "rotation_clock_unavailable")
	}
	if !capacityValid(snapshot, clock.HighWater) {
		return Response{}, localError("rotation_state_changed")
	}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	header.Set("Accept", "application/json, text/event-stream")
	header.Set("MCP-Protocol-Version", "2025-11-25")
	at := time.Unix(clock.HighWater, 0)
	if !sender.encryption.Enabled() {
		return sender.post(ctx, at, header, owned, limit)
	}
	return sender.sealed(ctx, at, header, owned, limit)
}

// sealed runs one call through an encrypted session. Every answer is verified
// by the controller before anything in it is used.
func (sender *HTTPClient) sealed(ctx context.Context, at time.Time, header http.Header, body []byte, limit int) (Response, error) {
	var last Response
	attempt := func(ctx context.Context, header http.Header, body []byte, limit int) (encclient.Reply, Response, error) {
		response, err := sender.post(ctx, at, header, body, limit)
		if err != nil {
			return encclient.Reply{}, Response{}, err
		}
		verified, err := sender.controller.VerifyResponse(response)
		if err != nil {
			return encclient.Reply{}, Response{}, err
		}
		return encclient.Reply{Status: response.Status, Body: verified, RequestSig: response.RequestSignature}, response, nil
	}
	reply, err := encclient.Plan{
		Cache: &sender.sessions, Mode: sender.encryption, Now: time.Now,
		Key: encclient.Key{KID: sender.signer.KID(), Aud: sender.controller.binding.Audience,
			Endpoint: sender.endpoint.String(), ServerKID: jack.KeyID(sender.controller.checkpoint.PublicKey[:])},
		Method: "POST", Target: sender.endpoint.RequestURI(), Header: header, Body: body,
		Open: func(ctx context.Context, header http.Header, body []byte) (encclient.Reply, error) {
			reply, _, err := attempt(ctx, header, body, 1<<20)
			return reply, err
		},
		Send: func(header http.Header, body []byte, keys *enc1.Keys) (encclient.Reply, error) {
			bound := limit
			if keys != nil {
				bound += enc1.MaxOverhead
			}
			reply, response, err := attempt(ctx, header, body, bound)
			last = response
			last.sealed = keys != nil
			return reply, err
		},
	}.Do(ctx)
	if err != nil {
		return Response{}, err
	}
	if last.sealed {
		if len(reply.Body) > limit {
			return Response{}, localError("rotation_result_invalid")
		}
		last.plain = reply.Body
	}
	return last, nil
}

// post signs body, sends it once and returns the unverified answer.
func (sender *HTTPClient) post(ctx context.Context, at time.Time, outer http.Header, owned []byte, limit int) (Response, error) {
	nonce, err := client.RandomNonce()
	if err != nil {
		return Response{}, localError("rotation_state_unknown")
	}
	header, err := client.SignRequest(sender.signer, sender.controller.binding.Audience, "POST", sender.endpoint.RequestURI(), owned, nonce, at)
	if err != nil {
		return Response{}, localError("rotation_state_unknown")
	}
	auth, err := jack.ParseRequestAuth([]string{header})
	if err != nil {
		return Response{}, localError("rotation_state_unknown")
	}
	request, err := http.NewRequestWithContext(ctx, "POST", sender.endpoint.String(), bytes.NewReader(owned))
	if err != nil {
		return Response{}, localError("rotation_state_unknown")
	}
	request.GetBody = nil
	request.Close = true
	request.Header = outer.Clone()
	request.Header.Set("Jack-Auth", header)
	transport := sender.base
	if transport == nil {
		built := &http.Transport{
			Proxy: nil, DialContext: (&net.Dialer{Timeout: sender.timeout}).DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{}, ForceAttemptHTTP2: false,
			DisableKeepAlives: true, DisableCompression: true,
			TLSHandshakeTimeout: sender.timeout, ResponseHeaderTimeout: sender.timeout, MaxResponseHeaderBytes: 16384,
		}
		defer built.CloseIdleConnections()
		transport = built
	} else {
		// An explicit encoding stops a caller transport from decoding bodies transparently.
		request.Header.Set("Accept-Encoding", "identity")
	}
	network := &http.Client{Transport: transport, Timeout: sender.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := network.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return Response{}, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return Response{}, context.DeadlineExceeded
		}
		return Response{}, ErrRequestUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode <= 399 {
		return Response{}, client.ErrRedirectRefused
	}
	if len(response.Header.Values("Content-Encoding")) != 0 {
		return Response{}, localError("rotation_result_invalid")
	}
	reply, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		if ctx.Err() != nil {
			return Response{}, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return Response{}, context.DeadlineExceeded
		}
		return Response{}, ErrRequestUnavailable
	}
	if len(reply) > limit {
		return Response{}, localError("rotation_result_invalid")
	}
	return Response{Status: response.StatusCode, Headers: append([]string(nil), response.Header.Values("Jack-Auth")...), RequestSignature: auth.Sig, Body: reply}, nil
}

// Call sends exactly one POST; a response never extends trust automatically.
func (sender *HTTPClient) Call(ctx context.Context, body []byte) (Reply, error) {
	if ctx == nil {
		return Reply{}, localError("rotation_state_unknown")
	}
	ctx, cancel := context.WithTimeout(ctx, sender.timeout)
	defer cancel()
	response, err := sender.exchange(ctx, body, 1<<20, nil)
	if err != nil {
		return Reply{}, err
	}
	if ctx.Err() != nil {
		return Reply{}, ctx.Err()
	}
	verified, err := sender.controller.VerifyResponse(response)
	if err != nil {
		return Reply{}, err
	}
	if ctx.Err() != nil {
		return Reply{}, ctx.Err()
	}
	return Reply{Status: response.Status, Body: verified}, nil
}

// Refresh explicitly requests one page from the current ACKed cursor, without retries/pagination.
func (sender *HTTPClient) Refresh(ctx context.Context) (RefreshResult, error) {
	if ctx == nil {
		return RefreshResult{}, localError("rotation_state_unknown")
	}
	ctx, cancel := context.WithTimeout(ctx, sender.timeout)
	defer cancel()
	snapshot, err := sender.controller.state()
	if err != nil {
		return RefreshResult{}, err
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "jack.server.key", "arguments": map[string]any{"after_ordinal": snapshot.Head.Ordinal, "after_hash": snapshot.Head.Hash}},
	})
	if err != nil {
		return RefreshResult{}, localError("rotation_state_unknown")
	}
	response, err := sender.exchange(ctx, body, rotation.MaxResultBodyBytes, &snapshot)
	if err != nil {
		return RefreshResult{}, err
	}
	if ctx.Err() != nil {
		return RefreshResult{}, ctx.Err()
	}
	result, err := sender.controller.acceptRefresh(response, json.RawMessage("1"), snapshot.Head, &snapshot)
	if err != nil {
		return result, err
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	return result, nil
}
