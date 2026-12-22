package commands_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/commands"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/cmdtest"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
	"github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
)

const (
	usageLine    = "jack: invalid command or options; see help\n"
	configLine   = "jack: invalid configuration or private storage\n"
	protocolLine = "jack: unsupported or invalid protocol message\n"
	remoteLine   = "jack: remote call failed; no retry performed\n"
	enrollLine   = "jack: enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown\n"
	cancelLine   = "jack: operation cancelled or deadline exceeded\n"
)

func statusLine(status string) string {
	return "jack: authenticated HTTP " + status + "; no retry performed\n"
}

type result struct {
	status         int
	stdout, stderr string
}

// run also checks that a failure leaves the output empty and writes one line.
func run(t *testing.T, ctx context.Context, args ...string) result {
	t.Helper()
	var out, diagnostics bytes.Buffer
	status := commands.Run(ctx, args, commands.Options{Stdout: &out, Stderr: &diagnostics})
	if status == 0 && diagnostics.Len() != 0 || status != 0 && (status != 1 || out.Len() != 0 || strings.Count(diagnostics.String(), "\n") != 1) {
		t.Fatalf("%s: status %d, stdout %q, stderr %q", args[0], status, out.String(), diagnostics.String())
	}
	return result{status, out.String(), diagnostics.String()}
}

func succeed(t *testing.T, args ...string) string {
	t.Helper()
	r := run(t, context.Background(), args...)
	if r.status != 0 {
		t.Fatalf("%v failed: %s", args, r.stderr)
	}
	return r.stdout
}

func refuse(t *testing.T, want string, args ...string) {
	t.Helper()
	if r := run(t, context.Background(), args...); r.stderr != want {
		t.Fatalf("%v: diagnostic %q, want %q", args, r.stderr, want)
	}
}

func noSecrets(t *testing.T, text string, secrets ...[]byte) {
	t.Helper()
	for _, secret := range secrets {
		for _, form := range []string{string(secret), jack.EncodeBase64URL(secret)} {
			if len(secret) != 0 && strings.Contains(text, form) {
				t.Fatal("a secret reached a stream")
			}
		}
	}
}

type request struct {
	method string
	header http.Header
	body   string
}

type recorder struct {
	mu       sync.Mutex
	requests []request
}

func (r *recorder) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		body, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		r.requests = append(r.requests, request{q.Method, q.Header.Clone(), string(body)})
		r.mu.Unlock()
		q.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, q)
	})
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

func (r *recorder) last(t *testing.T) request {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.requests) == 0 {
		t.Fatal("no request was sent")
	}
	return r.requests[len(r.requests)-1]
}

// fixture is a real SDK server with one registered caller, "alice".
type fixture struct {
	dir, config, kid string
	seed             []byte
	cfg              transport.Config
	state            *server.MemoryState
	verifier         *server.Verifier
	serverKey        ed25519.PrivateKey
	handler          http.Handler
	recorder         recorder
}

func newFixture(t *testing.T, era string, admin bool) *fixture {
	t.Helper()
	f := &fixture{dir: cmdtest.PrivateDir(t), state: server.NewMemoryState()}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.serverKey = private
	issued, retained, err := userkey.IssueLocalPair()
	if err != nil {
		t.Fatal(err)
	}
	f.kid, f.seed = retained.KID(), issued.Secret()
	f.update(t, func(e *server.StateEdit) {
		e.PutKey(server.RegistryEntry{Kid: f.kid, PublicKey: jack.EncodeBase64URL(retained.PublicKey()), Name: "alice", Admin: admin})
	})
	f.verifier, err = server.NewVerifier(server.Config{Aud: "svc", State: f.state, Nonces: server.NewNonceStore(), Native: server.NewNativeTools(server.NativeOptions{})})
	if err != nil {
		t.Fatal(err)
	}
	profile := server.ProfileLegacy
	if era == "modern" {
		profile = server.ProfileModern
	}
	f.handler, err = server.NewHandler(server.HandlerConfig{Verifier: f.verifier, ServerKey: private, Profile: profile}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a native tool reached the application")
	}))
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(f.recorder.wrap(f.handler))
	t.Cleanup(s.Close)
	f.cfg = transport.Config{Version: 1, Endpoint: s.URL + "/mcp", Aud: "svc", ServerPublicKey: jack.EncodeBase64URL(public), ServerKID: jack.KeyID(public),
		KeyFile: cmdtest.Save(t, f.dir, "user.seed", f.seed), KeyFormat: "raw-seed", CallTimeoutMS: 10000, Era: era}
	f.config = cmdtest.SaveJSON(t, f.dir, "client.json", f.cfg)
	return f
}

func (f *fixture) update(t *testing.T, edit func(*server.StateEdit)) {
	t.Helper()
	if err := f.state.Update(func(e *server.StateEdit) error { edit(e); return nil }); err != nil {
		t.Fatal(err)
	}
}

// configFor writes a variant of the client configuration.
func (f *fixture) configFor(t *testing.T, name string, change func(*transport.Config)) string {
	t.Helper()
	cfg := f.cfg
	change(&cfg)
	return cmdtest.SaveJSON(t, f.dir, name, cfg)
}
