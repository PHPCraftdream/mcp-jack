package enctest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/client/modern"
	clientstream "github.com/PHPCraftdream/mcp-jack/client/stream"
	"github.com/PHPCraftdream/mcp-jack/server"
)

var modes = []jack.Encryption{jack.EncryptionOff, jack.EncryptionOptional, jack.EncryptionRequired}

// request builds a POST in the given era, with mirrors in the modern one.
func (w *world) request(era client.Era, method string, params map[string]any, notification bool) *http.Request {
	w.t.Helper()
	message := map[string]any{"jsonrpc": "2.0", "method": method}
	if !notification {
		message["id"] = 7
	}
	var mirrors []modern.Header
	if era == client.EraModern {
		built, err := modern.BuildRequestMirrors(version, method, params, nil)
		if err != nil {
			w.t.Fatal(err)
		}
		params["_meta"], mirrors = built.Meta, built.Headers
	}
	message["params"] = params
	body, err := json.Marshal(message)
	if err != nil {
		w.t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(context.Background(), http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	for _, h := range mirrors {
		r.Header.Set(h.Name, h.Value)
	}
	return r
}

func (w *world) streamRequest() *http.Request {
	return w.request(client.EraModern, "tools/call", map[string]any{"name": "stream_tool_zq", "arguments": map[string]any{"text": argMark}}, false)
}

func messages(t *testing.T, s *clientstream.Stream) ([]string, error) {
	t.Helper()
	defer s.Close()
	var out []string
	for {
		message, err := s.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, message)
	}
}

// TestModeMatrix is section 5.1 for every pair of modes, buffered and streamed.
func TestModeMatrix(t *testing.T) {
	for _, era := range []client.Era{client.EraLegacy, client.EraModern} {
		for _, serverMode := range modes {
			for _, clientMode := range modes {
				t.Run(string(era)+"/server-"+string(serverMode)+"/client-"+string(clientMode), func(t *testing.T) {
					testModes(t, era, serverMode, clientMode)
				})
			}
		}
	}
}

func testModes(t *testing.T, era client.Era, serverMode, clientMode jack.Encryption) {
	profile := server.ProfileLegacy
	if era == client.EraModern {
		profile = server.ProfileModern
	}
	w := newWorld(t, server.HandlerConfig{Encryption: serverMode, Profile: profile})
	c := w.client(clientMode, era)
	tr := w.transport(clientMode, w.signer)

	refused := clientMode == jack.EncryptionOff && serverMode == jack.EncryptionRequired
	unavailable := clientMode == jack.EncryptionRequired && serverMode == jack.EncryptionOff
	encrypted := clientMode.Enabled() && serverMode.Enabled()

	text, err := call(c, "secret_tool_zq")
	var whoami struct {
		Name string `json:"name"`
	}
	nativeErr := c.CallTool(context.Background(), "jack.whoami", nil, &whoami)
	_, failure := call(c, "fail_tool_zq")
	notified, notifyErr := tr.RoundTrip(w.request(era, "notifications/roots/list_changed", map[string]any{}, true))

	switch {
	case refused:
		for _, e := range []error{err, nativeErr, failure} {
			wantCode(t, e, jack.CodeEncryptionRequired)
		}
		if notifyErr != nil || notified.StatusCode != 403 {
			t.Fatal("notification", notified, notifyErr)
		}
	case unavailable:
		for _, e := range []error{err, nativeErr, failure, notifyErr} {
			wantCode(t, e, jack.CodeEncryptionUnavailable)
		}
		if w.tape.count(func(e exchange) bool { return !e.isOpen() }) != 0 {
			t.Fatal("a required client sent more than jack.session.open")
		}
		w.tape.noSecrets(t)
	default:
		if err != nil || text != resMark {
			t.Fatal("call", text, err)
		}
		if nativeErr != nil || whoami.Name != "alice" {
			t.Fatal("native", whoami, nativeErr)
		}
		wantCode(t, failure, "boom_zq")
		if notifyErr != nil || notified.StatusCode != 202 {
			t.Fatal("notification", notified, notifyErr)
		}
		if body, _ := io.ReadAll(notified.Body); len(body) != 0 {
			t.Fatalf("notification body %q", body)
		}
	}
	if era == client.EraModern {
		s, verified, err := tr.OpenStream(w.streamRequest())
		switch {
		case refused:
			if err != nil || verified == nil || verified.Status != 403 || !strings.Contains(string(verified.Body), jack.CodeEncryptionRequired) {
				t.Fatal("stream", verified, err)
			}
		case unavailable:
			wantCode(t, err, jack.CodeEncryptionUnavailable)
		default:
			if err != nil || s == nil {
				t.Fatal("stream", verified, err)
			}
			got, err := messages(t, s)
			if err != nil || len(got) != 2 || got[0] != w.app.frame || got[1] != w.app.frame {
				t.Fatal("stream messages", got, err)
			}
		}
	}

	for _, seen := range w.app.executed() {
		if refused || unavailable {
			t.Fatal("a refused request reached the handler", seen.name)
		}
		if seen.encrypted != encrypted || seen.identity != "alice" {
			t.Fatalf("handler saw encrypted=%v identity=%q", seen.encrypted, seen.identity)
		}
	}
	if encrypted {
		w.tape.noSecrets(t)
		if n := w.tape.count(func(e exchange) bool { return !e.isOpen() && !e.isEnvelope() }); n != 0 {
			t.Fatalf("%d plain requests from an encrypting client", n)
		}
		// The Client and the raw transport each open one session.
		if n := w.tape.count(exchange.isOpen); n != 2 {
			t.Fatalf("%d openings", n)
		}
	} else if w.tape.count(exchange.isEnvelope) != 0 {
		t.Fatal("an envelope between peers that cannot use it")
	}
}

// The frame cap bounds the decrypted value, and the transport signal of the
// server is recognised after decryption.
func TestStreamFrameLimit(t *testing.T) {
	frame := `{"x":"` + strings.Repeat("a", 1100-8) + `"}`
	config := server.HandlerConfig{Encryption: jack.EncryptionRequired, Profile: server.ProfileModern}
	w := newWorld(t, config)
	w.app.frame = frame
	tr := w.transport(jack.EncryptionRequired, w.signer)
	tr.Stream = &clientstream.ClientConfig{FrameMaxBytes: int64(len(frame))}
	s, _, err := tr.OpenStream(w.streamRequest())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := messages(t, s); err != nil || len(got) != 2 {
		t.Fatal("a frame of exactly the cap", len(got), err)
	}

	tr.Stream = &clientstream.ClientConfig{FrameMaxBytes: int64(len(frame)) - 1}
	s, _, err = tr.OpenStream(w.streamRequest())
	if err != nil {
		t.Fatal(err)
	}
	_, err = messages(t, s)
	wantStreamCode(t, err, clientstream.FrameTooLarge)

	config.Streams = &server.StreamOptions{FrameMaxBytes: 1024}
	w.restart(config)
	s, _, err = w.transport(jack.EncryptionRequired, w.signer).OpenStream(w.streamRequest())
	if err != nil {
		t.Fatal(err)
	}
	got, err := messages(t, s)
	if len(got) != 0 {
		t.Fatal("delivered", got)
	}
	wantStreamCode(t, err, clientstream.FrameTooLarge)
}

func wantStreamCode(t *testing.T, err error, code clientstream.Code) {
	t.Helper()
	failure, ok := err.(*clientstream.Error)
	if !ok || failure.Code != code {
		t.Fatalf("stream error = %v, want %s", err, code)
	}
}
