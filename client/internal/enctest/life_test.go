package enctest

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/server"
)

func TestResendAfterRestartExecutesOnce(t *testing.T) {
	config := server.HandlerConfig{Encryption: jack.EncryptionRequired, Profile: server.ProfileModern}
	w := newWorld(t, config)
	tr := w.transport(jack.EncryptionRequired, w.signer)
	ping := func() *http.Request {
		return w.request(client.EraModern, "tools/call", map[string]any{"name": "secret_tool_zq", "arguments": map[string]any{}}, false)
	}
	send := func() {
		t.Helper()
		response, err := tr.RoundTrip(ping())
		if err != nil || response.StatusCode != 200 || response.Header.Get("Mcp-Session-Id") != sessMark {
			t.Fatal(response, err)
		}
	}
	send()
	w.restart(config)
	before := len(w.tape.exchanges())
	send()
	got := w.tape.exchanges()[before:]
	if len(got) != 3 || !got[0].isEnvelope() || got[0].status != 409 || !got[1].isOpen() || !got[2].isEnvelope() {
		t.Fatal("expected refusal, opening and one resend, got", len(got))
	}
	if len(w.app.executed()) != 2 {
		t.Fatal("executions", len(w.app.executed()))
	}

	w.restart(config)
	s, _, err := tr.OpenStream(w.streamRequest())
	if err != nil || s == nil {
		t.Fatal("a stream after a restart", err)
	}
	if messages, err := messages(t, s); err != nil || len(messages) != 2 {
		t.Fatal(messages, err)
	}
}

// resigned replaces the answers to envelopes by what change returns, signed
// with the real server key.
func (w *world) resigned(change func(status int, body []byte) (int, []byte)) {
	w.intercept.Store(interceptor(func(rw http.ResponseWriter, r *http.Request, body []byte, next http.Handler) {
		record := httptest.NewRecorder()
		next.ServeHTTP(record, r)
		status, answer := record.Code, record.Body.Bytes()
		if enc1.IsRequest(body) {
			status, answer = change(status, answer)
		}
		auth, err := jack.ParseRequestAuth(r.Header.Values("Jack-Auth"))
		if err != nil {
			w.t.Error(err)
			return
		}
		public := w.serverKey.Public().(ed25519.PublicKey)
		now := w.now().Unix()
		signature := ed25519.Sign(w.serverKey, []byte(jack.ResponseSigningString(status, auth.Sig, jack.KeyID(public), now, answer)))
		rw.Header().Set("Jack-Auth", jack.FormatResponseAuth(jack.ResponseAuth{Kid: jack.KeyID(public), TS: now, Sig: jack.EncodeBase64URL(signature)}))
		rw.WriteHeader(status)
		_, _ = rw.Write(answer)
	}))
}

// Only one resend, however often the server forgets the session.
func TestSecondUnknownSessionIsAnError(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired})
	w.resigned(func(int, []byte) (int, []byte) {
		return 409, []byte(`{"error":{"code":"encryption_session_unknown","message":"x"}}`)
	})
	_, err := call(w.client(jack.EncryptionRequired, client.EraLegacy), "secret_tool_zq")
	wantCode(t, err, jack.CodeEncryptionSessionUnknown)
	if opens, envelopes := w.tape.count(exchange.isOpen), w.tape.count(exchange.isEnvelope); opens != 2 || envelopes != 2 {
		t.Fatal("openings", opens, "envelopes", envelopes)
	}
}

// A validly signed answer must still be the encrypted answer to this request.
func TestAnswerIsBoundToItsRequest(t *testing.T) {
	var first []byte
	for name, c := range map[string]struct {
		change func(int, []byte) (int, []byte)
		code   string
	}{
		"other request": {func(status int, body []byte) (int, []byte) {
			if first == nil {
				first = append([]byte(nil), body...)
			}
			return status, first
		}, jack.CodeEncryptionBadResponse},
		"other status": {func(_ int, body []byte) (int, []byte) { return 201, body }, jack.CodeEncryptionBadResponse},
		"changed byte": {func(status int, body []byte) (int, []byte) {
			body[len(body)-1] ^= 1
			return status, body
		}, jack.CodeEncryptionBadResponse},
		"plain": {func(status int, _ []byte) (int, []byte) { return status, []byte(`{}`) }, jack.CodeEncryptionPlaintextResponse},
		"plain durable refusal": {func(int, []byte) (int, []byte) {
			return 503, []byte(`{"error":{"code":"durability_unavailable","message":"no"}}`)
		}, "durability_unavailable"},
		"plain unknown refusal": {func(int, []byte) (int, []byte) {
			return 503, []byte(`{"error":{"code":"other","message":"no"}}`)
		}, jack.CodeEncryptionPlaintextResponse},
	} {
		t.Run(name, func(t *testing.T) {
			first = nil
			w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired})
			w.resigned(c.change)
			cl := w.client(jack.EncryptionRequired, client.EraLegacy)
			_, err := call(cl, "secret_tool_zq")
			if name == "other request" {
				if err != nil {
					t.Fatal(err)
				}
				_, err = call(cl, "secret_tool_zq")
			}
			wantCode(t, err, c.code)
		})
	}
}

func TestConcurrentCallsShareOneOpening(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired})
	c := w.client(jack.EncryptionRequired, client.EraLegacy)
	release := make(chan struct{})
	w.intercept.Store(interceptor(func(rw http.ResponseWriter, r *http.Request, body []byte, next http.Handler) {
		if !enc1.IsRequest(body) {
			<-release
		}
		next.ServeHTTP(rw, r)
	}))
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			if _, err := call(c, "secret_tool_zq"); err != nil {
				t.Error(err)
			}
		})
	}
	close(release)
	group.Wait()
	if n := w.tape.count(exchange.isOpen); n != 1 {
		t.Fatal("openings", n)
	}
}

func TestRenewalBeforeExpiry(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired, Sessions: server.SessionLimits{Lifetime: 1000 * time.Second}})
	c := w.client(jack.EncryptionRequired, client.EraLegacy)
	send := func(opens int) {
		t.Helper()
		if _, err := call(c, "secret_tool_zq"); err != nil {
			t.Fatal(err)
		}
		if n := w.tape.count(exchange.isOpen); n != opens {
			t.Fatal("openings", n, "want", opens)
		}
	}
	send(1)
	w.advance(900)
	send(1)
	w.advance(50)
	send(2)
	if n := w.tape.count(func(e exchange) bool { return e.status == 409 }); n != 0 {
		t.Fatal("the client used an expired session", n)
	}
}

// A cancelled caller leaves; the last one leaving cancels the opening.
func TestCancelledOpening(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired})
	arrived, gone := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.intercept.Store(interceptor(func(rw http.ResponseWriter, r *http.Request, body []byte, next http.Handler) {
		stalled := false
		once.Do(func() { stalled = true })
		if !stalled {
			next.ServeHTTP(rw, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		close(arrived)
		<-r.Context().Done()
		close(gone)
	}))
	tr := w.transport(jack.EncryptionRequired, w.signer)
	ctx, cancel := context.WithCancel(context.Background())
	failed := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(w.request(client.EraLegacy, "ping", map[string]any{}, false).WithContext(ctx))
		failed <- err
	}()
	<-arrived
	cancel()
	if err := <-failed; err == nil {
		t.Fatal("the cancelled call succeeded")
	}
	<-gone
	response, err := tr.RoundTrip(w.request(client.EraLegacy, "tools/call", map[string]any{"name": "secret_tool_zq"}, false))
	if err != nil || response.StatusCode != 200 {
		t.Fatal(response, err)
	}
}
