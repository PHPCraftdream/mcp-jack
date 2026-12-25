package enctest

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// remote gives the server a name that is not loopback and no certificate: the
// returned dialer leads every connection to it.
func (w *world) remote() *http.Transport {
	u, err := url.Parse(w.url)
	if err != nil {
		w.t.Fatal(err)
	}
	address := u.Host
	w.url = "http://port.example.test:8080/mcp"
	base := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, address)
	}}
	w.t.Cleanup(base.CloseIdleConnections)
	return base
}

// Section 5.5: an encrypted port needs the keys of both sides and nothing else.
func TestPlainHTTPPort(t *testing.T) {
	for _, era := range []client.Era{client.EraLegacy, client.EraModern} {
		w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired, Profile: server.ProfileBoth})
		base := w.remote()
		c, err := client.NewClient(client.Config{
			BaseURL: w.url, Aud: aud, Signer: w.signer, ServerKey: w.serverPublic(), Now: w.now,
			HTTP: &http.Client{Transport: base}, Encryption: jack.EncryptionRequired, Era: era,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.CallTool(context.Background(), "secret_tool_zq", map[string]any{"text": argMark}, nil); err != nil {
			t.Fatal(era, err)
		}
		if calls := w.app.executed(); len(calls) != 1 || !calls[0].encrypted || calls[0].identity != "alice" {
			t.Fatalf("%s: %+v", era, calls)
		}
		tr := w.transport(jack.EncryptionRequired, w.signer)
		tr.Base = base
		s, _, err := tr.OpenStream(w.streamRequest())
		if err != nil || s == nil {
			t.Fatal(era, s, err)
		}
		if got, err := messages(t, s); err != nil || len(got) != 2 {
			t.Fatal(era, got, err)
		}
		w.tape.noSecrets(t)
	}
}

func TestPlainHTTPPortRefusals(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionOptional})
	base := w.remote()
	signer := &countingSigner{Signer: w.signer}
	request := func() *http.Request {
		return w.request(client.EraLegacy, "tools/call", map[string]any{"name": "secret_tool_zq", "arguments": map[string]any{"text": argMark}}, false)
	}
	refuse := func(name string, tr *client.Transport, r func() *http.Request) {
		t.Helper()
		tr.Base = base
		if _, err := tr.RoundTrip(r()); err == nil {
			t.Error(name, "was sent")
		}
		if _, _, err := tr.OpenStream(r()); err == nil {
			t.Error(name, "stream was sent")
		}
	}
	for _, mode := range []jack.Encryption{"", jack.EncryptionOff, jack.EncryptionOptional} {
		refuse("mode "+string(mode), w.transport(mode, signer), request)
		_, err := client.NewClient(client.Config{BaseURL: w.url, Aud: aud, Signer: signer, ServerKey: w.serverPublic(), Encryption: mode})
		if err == nil {
			t.Errorf("mode %q: a client was built", mode)
		}
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
		refuse(name, w.transport(jack.EncryptionRequired, signer), func() *http.Request {
			r := request()
			r.Header.Set(name, "secret")
			return r
		})
	}
	if signer.calls.Load() != 0 || len(w.tape.exchanges()) != 0 {
		t.Fatal("signatures", signer.calls.Load(), "requests", len(w.tape.exchanges()))
	}

	// The mode of a caller's own signing transport counts.
	inherited := w.transport(jack.EncryptionRequired, w.signer)
	inherited.Base = base
	if _, err := client.NewClient(client.Config{BaseURL: w.url, Aud: aud, Signer: w.signer, ServerKey: w.serverPublic(), HTTP: &http.Client{Transport: inherited}}); err != nil {
		t.Error("inherited mode:", err)
	}

	// A server with another key gets the opening and nothing more.
	stranger, err := client.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	wrong := client.NewTransport(base, aud, w.signer, stranger.PublicKey())
	wrong.Encryption, wrong.Now = jack.EncryptionRequired, w.now
	_, err = wrong.RoundTrip(request())
	var failed *jack.Error
	if !errors.As(err, &failed) || failed.Code != jack.CodeUnknownServerKey {
		t.Error("wrong server key:", err)
	}
	if n := len(w.tape.exchanges()); n != 1 || w.tape.count(exchange.isOpen) != 1 || len(w.app.executed()) != 0 {
		t.Error("requests after a wrong key:", n)
	}
	w.tape.noSecrets(t)
}

// A cookie added on the path must not make a client with a Jar refuse its own calls.
func TestPlainHTTPPortIgnoresCookies(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired})
	base := w.remote()
	w.intercept.Store(interceptor(func(rw http.ResponseWriter, r *http.Request, _ []byte, next http.Handler) {
		rw.Header().Set("Set-Cookie", "injected=1")
		next.ServeHTTP(rw, r)
	}))
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewClient(client.Config{BaseURL: w.url, Aud: aud, Signer: w.signer, ServerKey: w.serverPublic(), Now: w.now,
		HTTP: &http.Client{Transport: base, Jar: jar}, Encryption: jack.EncryptionRequired})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := c.CallTool(context.Background(), "secret_tool_zq", map[string]any{"text": argMark}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range w.tape.exchanges() {
		if e.requestHeader.Get("Cookie") != "" {
			t.Error("a cookie was sent")
		}
	}
}

type lowering struct {
	*strings.Reader
	tr *client.Transport
}

func (l lowering) Read(p []byte) (int, error) {
	l.tr.Encryption = jack.EncryptionOff
	return l.Reader.Read(p)
}

func (lowering) Close() error { return nil }

// One call keeps the mode it was checked with.
func TestModeIsReadOncePerCall(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionOptional})
	base := w.remote()
	tr := w.transport(jack.EncryptionRequired, w.signer)
	tr.Base = base
	r := w.request(client.EraLegacy, "ping", map[string]any{}, false)
	r.Body = lowering{strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"secret_tool_zq","arguments":{"text":"` + argMark + `"}}}`), tr}
	if _, err := tr.RoundTrip(r); err != nil {
		t.Fatal(err)
	}
	if len(w.app.executed()) != 1 {
		t.Error("the call was not executed")
	}
	w.tape.noSecrets(t)
}
