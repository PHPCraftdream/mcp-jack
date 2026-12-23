// Package enctest runs the client SDK against the server SDK with encrypted
// sessions over real sockets.
package enctest

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/server"
)

const (
	aud     = "svc"
	version = "2026-07-28"

	argMark  = "ARGMARK7"
	resMark  = "RESMARK7"
	sessMark = "SESSMARK7"
)

// secrets must never cross the wire of an encrypted exchange.
var secrets = []string{argMark, resMark, sessMark, "secret_tool_zq", "fail_tool_zq", "stream_tool_zq", "boom_zq"}

// seen is what the wrapped handler observed of one request.
type seen struct {
	method, name, identity string
	encrypted              bool
	header                 http.Header
}

type app struct {
	mu    sync.Mutex
	calls []seen
	// frame is the data value of a streamed message.
	frame string
}

func (a *app) executed() []seen {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []seen
	for _, c := range a.calls {
		if c.method == "tools/call" {
			out = append(out, c)
		}
	}
	return out
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var message struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				Text string `json:"text"`
			} `json:"arguments"`
		} `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &message)
	identity := ""
	if id, ok := server.IdentityFromContext(r.Context()); ok {
		identity = id.Name()
	}
	a.mu.Lock()
	a.calls = append(a.calls, seen{message.Method, message.Params.Name, identity, server.EncryptedFromContext(r.Context()), r.Header.Clone()})
	frame := a.frame
	a.mu.Unlock()

	reply := func(status int, result string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, result)
	}
	switch {
	case message.Params.Name == "bodiless_tool_zq":
		status, _ := strconv.Atoi(message.Params.Arguments.Text)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", sessMark)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, resMark)
	case message.ID == nil:
		w.WriteHeader(http.StatusAccepted)
	case message.Method == "tools/list":
		var tools []string
		for _, name := range []string{"secret_tool_zq", "fail_tool_zq"} {
			tools = append(tools, `{"name":"`+name+`","inputSchema":{"type":"object","properties":{"text":{"type":"string","x-mcp-header":"Text"}}}}`)
		}
		reply(200, `{"jsonrpc":"2.0","id":`+string(message.ID)+`,"result":{"tools":[`+strings.Join(tools, ",")+`]}}`)
	case message.Params.Name == "fail_tool_zq":
		reply(500, `{"error":{"code":"boom_zq","message":"`+resMark+`"}}`)
	case message.Params.Name == "stream_tool_zq":
		w.Header().Set("Content-Type", "text/event-stream")
		for range 2 {
			_, _ = io.WriteString(w, "data: "+frame+"\n\n")
		}
	default:
		w.Header().Set("Mcp-Session-Id", sessMark)
		reply(200, `{"jsonrpc":"2.0","id":`+string(message.ID)+`,"result":{"content":[],"structuredContent":{"text":"`+resMark+`"}}}`)
	}
}

// exchange is one request and answer as they crossed the wire.
type exchange struct {
	method, target             string
	requestHeader, replyHeader http.Header
	request, reply             []byte
	status                     int
}

func (e exchange) isOpen() bool     { return bytes.Contains(e.request, []byte(enc1.ToolOpen)) }
func (e exchange) isEnvelope() bool { return enc1.IsRequest(e.request) }

type tapped struct {
	http.ResponseWriter
	tape *tape
	at   *exchange
}

func (t tapped) WriteHeader(status int) {
	t.tape.mu.Lock()
	t.at.status, t.at.replyHeader = status, t.Header().Clone()
	t.tape.mu.Unlock()
	t.ResponseWriter.WriteHeader(status)
}

func (t tapped) Write(p []byte) (int, error) {
	t.tape.mu.Lock()
	t.at.reply = append(t.at.reply, p...)
	t.tape.mu.Unlock()
	return t.ResponseWriter.Write(p)
}

func (t tapped) Unwrap() http.ResponseWriter { return t.ResponseWriter }
func (t tapped) Flush()                      { _ = http.NewResponseController(t.ResponseWriter).Flush() }

type tape struct {
	mu  sync.Mutex
	all []*exchange
}

func (t *tape) exchanges() []exchange {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]exchange, len(t.all))
	for i, e := range t.all {
		out[i] = *e
	}
	return out
}

func (t *tape) count(match func(exchange) bool) int {
	n := 0
	for _, e := range t.exchanges() {
		if match(e) {
			n++
		}
	}
	return n
}

// noSecrets fails when a body or header of the wire carries a marker.
func (t *tape) noSecrets(tb testing.TB) {
	tb.Helper()
	for _, e := range t.exchanges() {
		wire := string(e.request) + string(e.reply)
		for _, header := range []http.Header{e.requestHeader, e.replyHeader} {
			for name, values := range header {
				wire += name + strings.Join(values, ",")
				if e.isEnvelope() && strings.HasPrefix(strings.ToLower(name), "mcp-") {
					tb.Errorf("an encrypted exchange carries the outer header %s", name)
				}
			}
		}
		for _, secret := range secrets {
			if strings.Contains(wire, secret) {
				tb.Errorf("the wire carries %q", secret)
			}
		}
	}
}

type world struct {
	t         *testing.T
	config    server.HandlerConfig
	state     *server.MemoryState
	serverKey ed25519.PrivateKey
	signer    client.Signer
	app       *app
	tape      tape
	handler   atomic.Value
	url       string
	// The clock stands still unless a test moves it, so no expiry depends on
	// how long the test runs.
	base   time.Time
	offset atomic.Int64
	// skew moves only the server's raw clock away from the client's.
	skew atomic.Int64
	// intercept, when set, answers instead of the server.
	intercept atomic.Value
}

type interceptor func(w http.ResponseWriter, r *http.Request, body []byte, next http.Handler)

func (w *world) now() time.Time { return w.base.Add(time.Duration(w.offset.Load()) * time.Second) }

func (w *world) serverNow() time.Time { return w.now().Add(time.Duration(w.skew.Load()) * time.Second) }

func (w *world) advance(seconds int64) { w.offset.Add(seconds) }

func (w *world) register(name string) client.Signer {
	w.t.Helper()
	signer, err := client.GenerateSigner()
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.state.Update(func(e *server.StateEdit) error {
		e.PutKey(server.RegistryEntry{Kid: signer.KID(), PublicKey: jack.EncodeBase64URL(signer.PublicKey()), Name: name})
		return nil
	}); err != nil {
		w.t.Fatal(err)
	}
	return signer
}

// restart replaces the server by a new one over the same registry.
func (w *world) restart(config server.HandlerConfig) {
	w.t.Helper()
	verifier, err := server.NewVerifier(server.Config{
		Aud: aud, State: w.state, Nonces: server.NewNonceStore(), Native: server.NewNativeTools(server.NativeOptions{}),
		Now: func() int64 { return w.serverNow().Unix() },
	})
	if err != nil {
		w.t.Fatal(err)
	}
	config.Verifier, config.ServerKey = verifier, w.serverKey
	handler, err := server.NewHandler(config, w.app)
	if err != nil {
		w.t.Fatal(err)
	}
	w.config = config
	w.handler.Store(handler)
}

func newWorld(t *testing.T, config server.HandlerConfig) *world {
	t.Helper()
	_, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, base: time.Now().Truncate(time.Second), state: server.NewMemoryState(), serverKey: serverKey, app: &app{frame: `{"jsonrpc":"2.0","method":"notifications/progress","params":{"note":"` + resMark + `"}}`}}
	w.signer = w.register("alice")
	w.restart(config)
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		at := &exchange{method: r.Method, target: r.RequestURI, requestHeader: r.Header.Clone(), request: body}
		w.tape.mu.Lock()
		w.tape.all = append(w.tape.all, at)
		w.tape.mu.Unlock()
		out := tapped{rw, &w.tape, at}
		next := w.handler.Load().(http.Handler)
		if f, ok := w.intercept.Load().(interceptor); ok && f != nil {
			f(out, r, body, next)
			return
		}
		next.ServeHTTP(out, r)
	}))
	t.Cleanup(s.Close)
	w.url = s.URL + "/mcp"
	return w
}

func (w *world) serverPublic() []byte { return w.serverKey.Public().(ed25519.PublicKey) }

func (w *world) transport(mode jack.Encryption, signer client.Signer) *client.Transport {
	t := client.NewTransport(nil, aud, signer, w.serverPublic())
	t.Encryption, t.Now = mode, w.now
	return t
}

func (w *world) client(mode jack.Encryption, era client.Era) *client.Client {
	w.t.Helper()
	c, err := client.NewClient(client.Config{BaseURL: w.url, Aud: aud, Signer: w.signer, ServerKey: w.serverPublic(), Encryption: mode, Era: era, Now: w.now})
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func call(c *client.Client, tool string) (string, error) {
	var out struct {
		Text string `json:"text"`
	}
	err := c.CallTool(context.Background(), tool, map[string]any{"text": argMark}, &out)
	return out.Text, err
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var refused *jack.Error
	var answered *client.HTTPError
	switch {
	case errors.As(err, &refused) && refused.Code == code:
	case errors.As(err, &answered) && answered.Code == code:
	default:
		t.Fatalf("error = %v, want code %s", err, code)
	}
}

// reply is a raw verified answer.
type reply struct {
	status    int
	body      []byte
	signature []byte
}

func (r reply) code() string {
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(r.body, &refusal)
	return refusal.Error.Code
}

// signed builds a signed request without any client policy.
func (w *world) signed(signer client.Signer, method, target string, body []byte) (*http.Request, string) {
	w.t.Helper()
	nonce, err := client.RandomNonce()
	if err != nil {
		w.t.Fatal(err)
	}
	header, err := client.SignRequest(signer, aud, method, target, body, nonce, w.now())
	if err != nil {
		w.t.Fatal(err)
	}
	request, err := http.NewRequest(method, strings.TrimSuffix(w.url, "/mcp")+target, bytes.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	request.Header.Set("Jack-Auth", header)
	auth, err := jack.ParseRequestAuth([]string{header})
	if err != nil {
		w.t.Fatal(err)
	}
	return request, auth.Sig
}

func (w *world) do(request *http.Request, signature string) reply {
	w.t.Helper()
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		w.t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	raw, err := jack.DecodeBase64URLFixed(signature, 64)
	if err != nil {
		w.t.Fatal(err)
	}
	if len(response.Header.Values("Jack-Auth")) != 0 {
		if err := client.VerifyResponse(w.serverPublic(), response.StatusCode, response.Header.Values("Jack-Auth"), signature, body, w.serverNow(), 0); err != nil {
			w.t.Fatal(err)
		}
	}
	return reply{response.StatusCode, body, raw}
}

func (w *world) post(signer client.Signer, target string, body []byte) reply {
	w.t.Helper()
	request, signature := w.signed(signer, http.MethodPost, target, body)
	request.Header.Set("Content-Type", "application/json")
	return w.do(request, signature)
}

func openBody(arguments string) []byte {
	return []byte(`{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":` + arguments + `,"name":"jack.session.open"}}`)
}

// open performs jack.session.open by hand and derives the client's keys.
func (w *world) open(signer client.Signer) (enc1.Keys, reply) {
	w.t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		w.t.Fatal(err)
	}
	public := private.PublicKey().Bytes()
	body := openBody(`{"public_key":"` + jack.EncodeBase64URL(public) + `","suite":"enc1"}`)
	request, signature := w.signed(signer, http.MethodPost, "/mcp", body)
	answer := w.do(request, signature)
	if answer.status != 200 {
		return enc1.Keys{}, answer
	}
	var result struct {
		Result struct {
			Content struct {
				SID    string `json:"sid"`
				Public string `json:"public_key"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(answer.body, &result); err != nil {
		w.t.Fatal(err)
	}
	sid, err := jack.DecodeBase64URLFixed(result.Result.Content.SID, 16)
	if err != nil {
		w.t.Fatal(err)
	}
	peer, err := jack.DecodeBase64URLFixed(result.Result.Content.Public, 32)
	if err != nil {
		w.t.Fatal(err)
	}
	keys, err := enc1.Derive(private, peer, enc1.Transcript{Aud: aud, ClientKID: signer.KID(), RequestSig: signature,
		ClientPublic: public, ServerPublic: peer, SID: enc1.SID(sid)})
	if err != nil {
		w.t.Fatal(err)
	}
	return keys, answer
}

const echoCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"secret_tool_zq","arguments":{"text":"ARGMARK7"}}}`

func (w *world) seal(keys enc1.Keys, method, target string, headers []enc1.Header, body string) []byte {
	w.t.Helper()
	plaintext, err := enc1.EncodePlaintext(headers, []byte(body))
	if err != nil {
		w.t.Fatal(err)
	}
	var mid [16]byte
	_, _ = rand.Read(mid[:])
	envelope, err := keys.SealRequest(mid, method, target, plaintext)
	if err != nil {
		w.t.Fatal(err)
	}
	return envelope
}

// opened decrypts an answer to an envelope.
func (w *world) opened(keys enc1.Keys, r reply) reply {
	w.t.Helper()
	_, body, err := keys.OpenResponse(r.signature, r.status, r.body)
	if err != nil {
		w.t.Fatal(err)
	}
	r.body = body
	return r
}
