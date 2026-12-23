package enctest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// faulty answers every request itself and records the bytes it was given.
type faulty struct {
	mu     sync.Mutex
	bodies []string
	answer func(*http.Request) (*http.Response, error)
}

func (f *faulty) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, string(body))
	f.mu.Unlock()
	return f.answer(r)
}

func denial(r *http.Request, sign ed25519.PrivateKey) (*http.Response, error) {
	body := []byte(`{"error":{"code":"operation_denied","message":"no"}}`)
	header := http.Header{}
	if sign != nil {
		auth, err := jack.ParseRequestAuth(r.Header.Values("Jack-Auth"))
		if err != nil {
			return nil, err
		}
		public := sign.Public().(ed25519.PublicKey)
		now := auth.TS
		signature := ed25519.Sign(sign, []byte(jack.ResponseSigningString(403, auth.Sig, jack.KeyID(public), now, body)))
		header.Set("Jack-Auth", jack.FormatResponseAuth(jack.ResponseAuth{Kid: jack.KeyID(public), TS: now, Sig: jack.EncodeBase64URL(signature)}))
	}
	return &http.Response{StatusCode: 403, Header: header, Body: io.NopCloser(bytes.NewReader(body))}, nil
}

// Section 5.2: only a verified refusal of the opening lets content go plain.
func TestNoSilentDowngrade(t *testing.T) {
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	faults := map[string]func(*http.Request) (*http.Response, error){
		"dropped":      func(*http.Request) (*http.Response, error) { return nil, errors.New("connection reset") },
		"unsigned":     func(r *http.Request) (*http.Response, error) { return denial(r, nil) },
		"wrong signer": func(r *http.Request) (*http.Response, error) { return denial(r, stranger) },
	}
	for name, fault := range faults {
		for _, mode := range []jack.Encryption{jack.EncryptionOptional, jack.EncryptionRequired} {
			t.Run(name+"/"+string(mode), func(t *testing.T) {
				w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionOptional})
				base := &faulty{answer: fault}
				tr := w.transport(mode, w.signer)
				tr.Base = base
				for range 2 {
					if _, err := tr.RoundTrip(w.request(client.EraLegacy, "tools/call", map[string]any{"name": "secret_tool_zq"}, false)); err == nil {
						t.Fatal("the call succeeded")
					}
				}
				if _, _, err := tr.OpenStream(w.streamRequest()); err == nil {
					t.Fatal("the stream opened")
				}
				if len(base.bodies) != 3 {
					t.Fatal("requests", len(base.bodies))
				}
				for _, body := range base.bodies {
					if !strings.Contains(body, "jack.session.open") || strings.Contains(body, "secret_tool_zq") {
						t.Fatal("content was sent", body)
					}
				}
			})
		}
	}
}

// An optional client remembers "not supported" for an hour, then asks again.
func TestUnsupportedIsRemembered(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{})
	c := w.client(jack.EncryptionOptional, client.EraLegacy)
	for range 3 {
		if _, err := call(c, "secret_tool_zq"); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.tape.count(exchange.isOpen); n != 1 {
		t.Fatal("openings", n)
	}
	w.advance(3601)
	if _, err := call(c, "secret_tool_zq"); err != nil {
		t.Fatal(err)
	}
	if n := w.tape.count(exchange.isOpen); n != 2 {
		t.Fatal("openings after an hour", n)
	}
}

// A server that starts to require encryption ends the memory of "not supported"
// at its first refusal; the refused request itself is not repeated.
func TestRequirementEndsTheMemory(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{})
	c := w.client(jack.EncryptionOptional, client.EraLegacy)
	if _, err := call(c, "secret_tool_zq"); err != nil {
		t.Fatal(err)
	}
	w.restart(server.HandlerConfig{Encryption: jack.EncryptionRequired})
	before := len(w.tape.exchanges())
	_, err := call(c, "secret_tool_zq")
	wantCode(t, err, jack.CodeEncryptionRequired)
	if n := len(w.tape.exchanges()) - before; n != 1 {
		t.Fatal("requests for the refused call", n)
	}
	if _, err := call(c, "secret_tool_zq"); err != nil {
		t.Fatal(err)
	}
	if n := w.tape.count(exchange.isEnvelope); n != 1 {
		t.Fatal("envelopes", n)
	}
}

// Once a session was opened, the client object never sends a plain request.
func TestNoFallbackAfterASession(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionOptional})
	c := w.client(jack.EncryptionOptional, client.EraLegacy)
	if _, err := call(c, "secret_tool_zq"); err != nil {
		t.Fatal(err)
	}
	w.restart(server.HandlerConfig{})
	// The server that lost the feature refuses the envelope in the clear.
	_, err := call(c, "secret_tool_zq")
	wantCode(t, err, jack.CodeInvalidRequest)
	w.advance(3600)
	_, err = call(c, "secret_tool_zq")
	wantCode(t, err, jack.CodeEncryptionUnavailable)
	w.tape.noSecrets(t)
}

type countingSigner struct {
	client.Signer
	calls atomic.Int32
}

func (s *countingSigner) Sign(message []byte) ([]byte, error) {
	s.calls.Add(1)
	return s.Signer.Sign(message)
}

// What a required client cannot encrypt is refused before anything happens.
func TestRequiredClientRefusesLocally(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired})
	signer := &countingSigner{Signer: w.signer}
	tr := w.transport(jack.EncryptionRequired, signer)
	get, err := http.NewRequestWithContext(context.Background(), http.MethodGet, w.url, nil)
	if err != nil {
		t.Fatal(err)
	}
	repeated := w.request(client.EraLegacy, "ping", map[string]any{}, false)
	repeated.Header["Mcp-Session-Id"] = []string{"a", "b"}
	control := w.request(client.EraLegacy, "ping", map[string]any{}, false)
	control.Header["Mcp-Name"] = []string{"a\x01"}
	for name, r := range map[string]*http.Request{"repeated": repeated, "control": control} {
		_, err := tr.RoundTrip(r)
		var refused *jack.Error
		if !errors.As(err, &refused) || refused.Code != jack.CodeEncryptionRequired {
			t.Error(name, err)
		}
	}
	// An official MCP client ends its session on an error here, but not on 405.
	const refusal = `{"error":{"code":"encryption_required","message":"only a POST can be encrypted"}}`
	resp, err := tr.RoundTrip(get)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" || string(body) != refusal {
		t.Errorf("GET: %d %v %q %v", resp.StatusCode, resp.Header, body, err)
	}
	stream, buffered, err := tr.OpenStream(get.Clone(get.Context()))
	if err != nil || stream != nil || buffered.Status != http.StatusMethodNotAllowed || string(buffered.Body) != refusal {
		t.Errorf("GET stream: %v %+v %v", stream, buffered, err)
	}
	if signer.calls.Load() != 0 || len(w.tape.exchanges()) != 0 {
		t.Fatal("signatures", signer.calls.Load(), "requests", len(w.tape.exchanges()))
	}
}
