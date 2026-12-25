package enctest

import (
	"crypto/ed25519"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/server"
)

var required = server.HandlerConfig{Encryption: jack.EncryptionRequired}

func (w *world) expect(name string, got reply, status int, code string) {
	w.t.Helper()
	if got.status != status || got.code() != code {
		w.t.Errorf("%s: %d %s, want %d %s", name, got.status, got.body, status, code)
	}
}

func TestEnvelopeRefusals(t *testing.T) {
	w := newWorld(t, required)
	bob := w.register("bob")
	keys, _ := w.open(w.signer)
	envelope := w.seal(keys, "POST", "/mcp", nil, echoCall)
	flip := func(at int) []byte {
		out := append([]byte(nil), envelope...)
		out[at] ^= 1
		return out
	}
	w.expect("sid", w.post(w.signer, "/mcp", flip(4)), 409, jack.CodeEncryptionSessionUnknown)
	w.expect("mid", w.post(w.signer, "/mcp", flip(20)), 400, jack.CodeDecryptionFailed)
	w.expect("ciphertext", w.post(w.signer, "/mcp", flip(36)), 400, jack.CodeDecryptionFailed)
	w.expect("tag", w.post(w.signer, "/mcp", flip(len(envelope)-1)), 400, jack.CodeDecryptionFailed)
	w.expect("short", w.post(w.signer, "/mcp", envelope[:51]), 400, jack.CodeInvalidRequest)
	w.expect("target", w.post(w.signer, "/mcp?x=1", envelope), 400, jack.CodeDecryptionFailed)
	w.expect("kid", w.post(bob, "/mcp", envelope), 409, jack.CodeEncryptionSessionUnknown)
	get, signature := w.signed(w.signer, http.MethodGet, "/mcp", w.seal(keys, "GET", "/mcp", nil, echoCall))
	w.expect("method", w.do(get, signature), 400, jack.CodeInvalidRequest)
	if len(w.app.executed()) != 0 {
		t.Fatal("a refused envelope was executed")
	}

	request, signature := w.signed(w.signer, "POST", "/mcp", envelope)
	again := request.Clone(request.Context())
	again.Body, _ = request.GetBody()
	if got := w.do(request, signature); got.status != 200 || !enc1.IsResponse(got.body) {
		t.Fatalf("a valid envelope: %d %s", got.status, got.body)
	}
	w.expect("replay", w.do(again, signature), 401, jack.CodeReplayedNonce)
	if len(w.app.executed()) != 1 {
		t.Fatal("executions", len(w.app.executed()))
	}

	// Inside a session every answer is encrypted, refusals included.
	inner := w.opened(keys, w.post(w.signer, "/mcp", w.seal(keys, "POST", "/mcp", nil, string(openBody(`{"suite":"enc1","public_key":"x"}`)))))
	w.expect("open inside", inner, 403, jack.CodeOperationDenied)
	inner = w.opened(keys, w.post(w.signer, "/mcp", w.seal(keys, "POST", "/mcp", nil, `[1]`)))
	w.expect("bad inner body", inner, 400, jack.CodeInvalidRequest)

	// The registry is consulted on every request.
	if err := w.state.Update(func(e *server.StateEdit) error { e.RemoveKey(w.signer.KID()); return nil }); err != nil {
		t.Fatal(err)
	}
	w.expect("revoked", w.post(w.signer, "/mcp", w.seal(keys, "POST", "/mcp", nil, echoCall)), 401, jack.CodeUnknownKey)
}

func TestOpenArguments(t *testing.T) {
	w := newWorld(t, required)
	zero := jack.EncodeBase64URL(make([]byte, 32))
	point := jack.EncodeBase64URL(append([]byte{9}, make([]byte, 31)...))
	for name, c := range map[string]struct{ arguments, code string }{
		"all zero result": {`{"public_key":"` + zero + `","suite":"enc1"}`, jack.CodeKeyRejected},
		"other suite":     {`{"public_key":"` + point + `","suite":"enc2"}`, jack.CodeInvalidParams},
		"no suite":        {`{"public_key":"` + point + `"}`, jack.CodeInvalidParams},
		"short key":       {`{"public_key":"AAAA","suite":"enc1"}`, jack.CodeInvalidParams},
		"no arguments":    {`{}`, jack.CodeInvalidParams},
		"not an object":   {`[]`, jack.CodeInvalidParams},
	} {
		w.expect(name, w.post(w.signer, "/mcp", openBody(c.arguments)), 400, c.code)
	}
}

func TestRequiredServerRefusesPlain(t *testing.T) {
	w := newWorld(t, required)
	w.expect("call", w.post(w.signer, "/mcp", []byte(echoCall)), 403, jack.CodeEncryptionRequired)
	w.expect("garbage", w.post(w.signer, "/mcp", []byte("x")), 403, jack.CodeEncryptionRequired)
	get, signature := w.signed(w.signer, http.MethodGet, "/mcp", nil)
	w.expect("get", w.do(get, signature), 403, jack.CodeEncryptionRequired)
	if len(w.app.calls) != 0 {
		t.Fatal("a plain request was dispatched")
	}
}

// jack.enroll goes in the clear: an unregistered key cannot open a session.
func TestEnrollIsExempt(t *testing.T) {
	w := newWorld(t, required)
	code, err := server.BootstrapAdmin(w.state, w.now().Unix(), 60, server.NativeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := client.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	c := w.client(jack.EncryptionRequired, client.EraLegacy)
	if _, err := c.Enroll(t.Context(), code, "carol", fresh); err != nil {
		t.Fatal(err)
	}
	if got := w.tape.exchanges(); len(got) != 1 || got[0].isEnvelope() {
		t.Fatal("enroll did not go out as the one plain request")
	}
}

// Only an enrollment or an opening and nothing else goes out under their names.
func TestExemptCallsCarryNothingElse(t *testing.T) {
	w := newWorld(t, required)
	key, proof := jack.EncodeBase64URL(make([]byte, 32)), jack.EncodeBase64URL(make([]byte, 64))
	exact := `"invite_key":"` + key + `","invite_proof":"` + proof + `","name":"carol","public_key":"` + key + `"`
	for name, c := range map[string]struct {
		params string
		plain  bool
	}{
		"exact":            {`"name":"jack.enroll","arguments":{` + exact + `}`, true},
		"extra argument":   {`"name":"jack.enroll","arguments":{` + exact + `,"note":"` + argMark + `"}`, false},
		"content in name":  {`"name":"jack.enroll","arguments":{` + strings.Replace(exact, "carol", argMark+" x", 1) + `}`, false},
		"content in proof": {`"name":"jack.enroll","arguments":{` + strings.Replace(exact, proof, argMark, 1) + `}`, false},
		"extra parameter":  {`"name":"jack.enroll","arguments":{` + exact + `},"note":"` + argMark + `"`, false},
		"opening":          {`"name":"jack.session.open","arguments":{"suite":"enc1","public_key":"` + key + `"}`, true},
		"opening, extra":   {`"name":"jack.session.open","arguments":{"suite":"enc1","public_key":"` + key + `","note":"` + argMark + `"}`, false},
		"opening, content": {`"name":"jack.session.open","arguments":{"suite":"enc1","public_key":"` + argMark + `"}`, false},
		"content in _meta": {`"name":"jack.enroll","arguments":{` + exact + `},"_meta":{"note":"` + argMark + `"}`, false},
	} {
		before := len(w.tape.exchanges())
		request, err := http.NewRequest(http.MethodPost, w.url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{`+c.params+`}}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header["mcp-session-id"] = []string{sessMark}
		if c.plain {
			// An envelope would carry it inside; an exempt call must drop it.
			request.Header.Set("Mcp-Param-Text", argMark)
			request.Header.Set("Mcp-Name", argMark)
			request.ContentLength, request.Trailer = -1, http.Header{"Mcp-Param-Text": {argMark}}
		}
		response, err := w.transport(jack.EncryptionRequired, w.signer).RoundTrip(request)
		if err != nil {
			t.Fatal(name, err)
		}
		_ = response.Body.Close()
		got := w.tape.exchanges()[before:]
		if last := got[len(got)-1]; last.isEnvelope() == c.plain {
			t.Errorf("%s: sent plain = %v", name, !last.isEnvelope())
		}
	}
	for _, message := range []string{
		`{"jsonrpc":"2.0","id":"` + argMark + `","method":"tools/call","params":{"name":"jack.enroll","arguments":{` + exact + `}}}`,
		`{"jsonrpc":"2.0","id":1,"note":"` + argMark + `","method":"tools/call","params":{"name":"jack.enroll","arguments":{` + exact + `}}}`,
	} {
		request, err := http.NewRequest(http.MethodPost, w.url, strings.NewReader(message))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.transport(jack.EncryptionRequired, w.signer).RoundTrip(request); err != nil {
			t.Fatal(err)
		}
		if got := w.tape.exchanges(); !got[len(got)-1].isEnvelope() {
			t.Error("sent plain:", message)
		}
	}
	for _, e := range w.tape.exchanges() {
		for name := range e.requestHeader {
			if !e.isEnvelope() && strings.HasPrefix(strings.ToLower(name), "mcp-") {
				t.Error("an exempt call carries", name)
			}
		}
	}
	w.tape.noSecrets(t)
}

// Rotation works inside a session, and the new key opens its own.
func TestKeyRotationInsideSession(t *testing.T) {
	w := newWorld(t, required)
	fresh, err := client.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	c := w.client(jack.EncryptionRequired, client.EraLegacy)
	if _, err := c.RotateKey(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	w.signer = fresh
	if text, err := call(w.client(jack.EncryptionRequired, client.EraLegacy), "secret_tool_zq"); err != nil || text != resMark {
		t.Fatal(text, err)
	}
	w.tape.noSecrets(t)
}

// Only the header block speaks for the Mcp-* headers.
func TestOuterHeadersAreDiscarded(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired, Profile: server.ProfileBoth})
	keys, _ := w.open(w.signer)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"secret_tool_zq","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	headers := []enc1.Header{{Name: "mcp-method", Value: "tools/call"}, {Name: "mcp-name", Value: "secret_tool_zq"}, {Name: "mcp-protocol-version", Value: version}}
	request, signature := w.signed(w.signer, "POST", "/mcp", w.seal(keys, "POST", "/mcp", headers, body))
	request.Header.Set("Mcp-Method", "resources/read")
	request.Header.Set("Mcp-Name", "other")
	request.Header.Set("Mcp-Protocol-Version", "1999-01-01")
	request.Header.Set("Mcp-Session-Id", "outer")
	if got := w.opened(keys, w.do(request, signature)); got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	calls := w.app.executed()
	if len(calls) != 1 || calls[0].header.Get("Mcp-Method") != "tools/call" || calls[0].header.Get("Mcp-Name") != "secret_tool_zq" || calls[0].header.Get("Mcp-Session-Id") != "" {
		t.Fatal("outer headers reached the handler", calls)
	}
}

func TestExpiryRestartAndLimits(t *testing.T) {
	config := server.HandlerConfig{Encryption: jack.EncryptionRequired, Sessions: server.SessionLimits{Lifetime: 100 * time.Second, PerKey: 2, Total: 3}}
	w := newWorld(t, config)
	send := func(keys enc1.Keys) reply {
		return w.post(w.signer, "/mcp", w.seal(keys, "POST", "/mcp", nil, echoCall))
	}

	first, _ := w.open(w.signer)
	w.advance(99)
	if got := send(first); got.status != 200 {
		t.Fatalf("before expiry: %d %s", got.status, got.body)
	}
	w.advance(1)
	w.expect("expired", send(first), 409, jack.CodeEncryptionSessionUnknown)
	// A step back of the server clock does not revive a session: requests are
	// judged by the highest time seen.
	w.skew.Store(-100)
	w.expect("expired, clock stepped back", send(first), 409, jack.CodeEncryptionSessionUnknown)
	w.skew.Store(0)

	oldest, _ := w.open(w.signer)
	second, _ := w.open(w.signer)
	third, _ := w.open(w.signer)
	w.expect("evicted", send(oldest), 409, jack.CodeEncryptionSessionUnknown)
	for _, keys := range []enc1.Keys{second, third} {
		if got := send(keys); got.status != 200 {
			t.Fatalf("kept session: %d %s", got.status, got.body)
		}
	}
	bob, carol := w.register("bob"), w.register("carol")
	if _, answer := w.open(bob); answer.status != 200 {
		t.Fatal(answer.status)
	}
	_, answer := w.open(carol)
	w.expect("total", answer, 429, jack.CodeSessionLimitExceeded)

	w.restart(config)
	w.expect("restart", send(third), 409, jack.CodeEncryptionSessionUnknown)
}

// The limit is that of a user: a new key does not bring new sessions.
func TestKeyRotationDoesNotRaiseTheSessionLimit(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired, Sessions: server.SessionLimits{PerKey: 2, Total: 3}})
	bob := w.register("bob")
	for range 4 {
		for range 2 {
			if _, answer := w.open(w.signer); answer.status != 200 {
				t.Fatal(answer.status, answer.code())
			}
		}
		fresh, err := client.GenerateSigner()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.client(jack.EncryptionRequired, client.EraLegacy).RotateKey(t.Context(), fresh); err != nil {
			t.Fatal(err)
		}
		w.signer = fresh
	}
	if _, answer := w.open(bob); answer.status != 200 {
		t.Fatal("another user is locked out:", answer.status, answer.code())
	}
}

func TestModeOffIsUnchanged(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{})
	_, answer := w.open(w.signer)
	w.expect("open", answer, 403, jack.CodeOperationDenied)
	w.expect("magic", w.post(w.signer, "/mcp", []byte("JKE1 something")), 400, jack.CodeInvalidRequest)
}

func TestConfigurationErrors(t *testing.T) {
	w := newWorld(t, server.HandlerConfig{})
	for name, config := range map[string]server.HandlerConfig{
		"mode":       {Encryption: "on"},
		"lifetime":   {Sessions: server.SessionLimits{Lifetime: 3601 * time.Second}},
		"fraction":   {Sessions: server.SessionLimits{Lifetime: 1500 * time.Millisecond}},
		"per key":    {Sessions: server.SessionLimits{PerKey: -1}},
		"total":      {Sessions: server.SessionLimits{Total: -1}},
		"short life": {Sessions: server.SessionLimits{Lifetime: -time.Second}},
	} {
		config.Verifier, config.ServerKey = w.config.Verifier, ed25519.PrivateKey(w.serverKey)
		if _, err := server.NewHandler(config, w.app); err == nil {
			t.Error(name, "was accepted")
		}
	}
	if _, err := client.NewClient(client.Config{BaseURL: w.url, Aud: aud, Signer: w.signer, ServerKey: w.serverPublic(), Encryption: "Required"}); err == nil {
		t.Error("an unknown client mode was accepted")
	}
	tr := w.transport("on", w.signer)
	if _, err := tr.RoundTrip(w.request(client.EraLegacy, "ping", map[string]any{}, false)); err == nil || len(w.tape.exchanges()) != 0 {
		t.Error("an unknown transport mode sent a request")
	}
}

// Section 4.3: these statuses cannot carry an envelope, and nothing that would
// be inside it may travel outside.
func TestBodilessStatusesInSession(t *testing.T) {
	w := newWorld(t, required)
	tr := w.transport(jack.EncryptionRequired, w.signer)
	for _, status := range []int{204, 205, 304} {
		response, err := tr.RoundTrip(w.request(client.EraLegacy, "tools/call", map[string]any{"name": "bodiless_tool_zq", "arguments": map[string]any{"text": strconv.Itoa(status)}}, false))
		if err != nil {
			t.Fatal(status, err)
		}
		body, _ := io.ReadAll(response.Body)
		if response.StatusCode != status || len(body) != 0 || response.Header.Get("Mcp-Session-Id") != "" {
			t.Fatal(status, response.StatusCode, body, response.Header)
		}
		got := w.tape.exchanges()
		wire := got[len(got)-1]
		if len(wire.reply) != 0 || wire.replyHeader.Get("Content-Type") != "" || wire.replyHeader.Get("Mcp-Session-Id") != "" {
			t.Fatal(status, "sent outside", wire.replyHeader, len(wire.reply))
		}
	}
	w.tape.noSecrets(t)
}

// Section 3.1: the opening takes the outer headers of the call, but none of its
// Mcp-*, Content-* or Jack-* headers.
func TestOpeningHeaders(t *testing.T) {
	for era, profile := range map[client.Era]server.Profile{client.EraLegacy: server.ProfileLegacy, client.EraModern: server.ProfileModern} {
		w := newWorld(t, server.HandlerConfig{Encryption: jack.EncryptionRequired, Profile: profile})
		r := w.request(era, "tools/call", map[string]any{"name": "secret_tool_zq", "arguments": map[string]any{}}, false)
		for name, value := range map[string]string{
			"Authorization": "Bearer proxy", "Content-Language": "en", "Jack-Accept": "s1", "Jack-Custom": "x",
			"Mcp-Session-Id": sessMark, "Mcp-Param-Text": argMark,
		} {
			r.Header.Set(name, value)
		}
		if era == client.EraLegacy {
			r.Header.Set("Mcp-Protocol-Version", "2025-11-25")
		}
		if _, err := w.transport(jack.EncryptionRequired, w.signer).RoundTrip(r); err != nil {
			t.Fatal(era, err)
		}
		opening := w.tape.exchanges()[0]
		header := opening.requestHeader
		if !opening.isOpen() || header.Get("Authorization") != "Bearer proxy" || header.Get("Content-Type") != "application/json" {
			t.Fatal(era, header)
		}
		for _, name := range []string{"Content-Language", "Jack-Accept", "Jack-Custom", "Mcp-Session-Id", "Mcp-Param-Text"} {
			if header.Get(name) != "" {
				t.Error(era, "the opening carries", name)
			}
		}
		want := map[client.Era][3]string{client.EraLegacy: {"2025-11-25", "", ""}, client.EraModern: {version, "tools/call", "jack.session.open"}}[era]
		if got := [3]string{header.Get("Mcp-Protocol-Version"), header.Get("Mcp-Method"), header.Get("Mcp-Name")}; got != want {
			t.Error(era, "opening mirrors", got)
		}
	}
}
