package portable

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
	"sync/atomic"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	rotationclient "github.com/PHPCraftdream/mcp-jack/client/rotation"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/rotation"
)

func httpPortableResponse(w http.ResponseWriter, r *http.Request, key portableSigner, body []byte) {
	auth, err := jack.ParseRequestAuth(r.Header.Values("Jack-Auth"))
	if err != nil {
		w.WriteHeader(400)
		return
	}
	kid := key.KID()
	msg := jack.ResponseSigningString(200, auth.Sig, kid, 1200, body)
	w.Header().Set("Jack-Auth", jack.FormatResponseAuth(jack.ResponseAuth{Kid: kid, TS: 1200, Sig: jack.EncodeBase64URL(ed25519.Sign(key.key, []byte(msg)))}))
	_, _ = w.Write(body)
}
func TestPortableHTTPCallAndRefresh(t *testing.T) {
	anchor, next := portableKey(41), portableKey(42)
	binding := rotation.Binding{Audience: "portable-http"}
	var record rotation.Record
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		responseBody := []byte("http ordinary")
		if json.Valid(body) && bytes.Contains(body, []byte("jack.server.key")) {
			responseBody = pageEnvelope(t, anchor, []rotation.Record{record}, rotation.ResultCursor{Ordinal: 1, Hash: record.Hash})
		}
		httpPortableResponse(w, r, anchor, responseBody)
	}))
	defer server.Close()
	binding.Endpoint = server.URL + "/mcp"
	checkpoint := rotation.Checkpoint{Hash: "-", KID: anchor.KID()}
	copy(checkpoint.PublicKey[:], anchor.PublicKey())
	record, err := rotation.CreateRecord(binding, checkpoint, anchor, next, 1000)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore(binding, 30, checkpoint, anchor, 1200)
	sender, err := rotationclient.NewHTTP(store, portableKey(43), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := sender.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil || string(reply.Body) != "http ordinary" {
		t.Fatalf("call %+v %v", reply, err)
	}
	result, err := sender.Refresh(context.Background())
	if err != nil || !result.Committed {
		t.Fatalf("refresh %+v %v", result, err)
	}
}
func TestPortableHTTPTimeoutAndStoreFailure(t *testing.T) {
	store, _, _ := portableSetup(t)
	for _, timeout := range []time.Duration{0, 31 * time.Second} {
		if _, err := rotationclient.NewHTTP(store, portableKey(44), timeout); err == nil {
			t.Fatal("accepted invalid timeout")
		} else {
			portableCode(t, err, "rotation_state_unknown")
		}
	}
	anchor := portableKey(31)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpPortableResponse(w, r, anchor, []byte("raw clock refused"))
	}))
	defer server.Close()
	binding := rotation.Binding{Endpoint: server.URL + "/mcp", Audience: "portable-test"}
	cp := rotation.Checkpoint{Hash: "-", KID: anchor.KID()}
	copy(cp.PublicKey[:], anchor.PublicKey())
	store = newMemStore(binding, 30, cp, anchor, 1200)
	store.rawErr = &rotation.Error{Code: "rotation_clock_unavailable"}
	sender, err := rotationclient.NewHTTP(store, portableKey(45), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sender.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	portableCode(t, err, "rotation_clock_unavailable")
}

func TestPortableHTTPRefreshConflictAndUnknownOutcome(t *testing.T) {
	anchor, next := portableKey(51), portableKey(52)
	binding := rotation.Binding{Audience: "portable-http-conflict"}
	var store *memStore
	var record rotation.Record
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := pageEnvelope(t, anchor, []rotation.Record{record}, rotation.ResultCursor{Ordinal: 1, Hash: record.Hash})
		httpPortableResponse(w, r, anchor, page)
	}))
	defer server.Close()
	binding.Endpoint = server.URL + "/mcp"
	checkpoint := rotation.Checkpoint{Hash: "-", KID: anchor.KID()}
	copy(checkpoint.PublicKey[:], anchor.PublicKey())
	record, err := rotation.CreateRecord(binding, checkpoint, anchor, next, 1000)
	if err != nil {
		t.Fatal(err)
	}
	store = newMemStore(binding, 30, checkpoint, anchor, 1200)
	sender, err := rotationclient.NewHTTP(store, portableKey(53), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	store.casConflict = true
	before := append([]byte(nil), store.encoded...)
	_, err = sender.Refresh(context.Background())
	portableCode(t, err, "rotation_state_changed")
	if !bytes.Equal(before, store.encoded) {
		t.Fatal("CAS conflict modified snapshot")
	}
}

// silentServer reads each request in full, signals the first delivery and then holds the hijacked
// socket silent. The returned stop closes the held sockets after the client gave up.
func silentServer(t *testing.T) (url string, calls *atomic.Int32, delivered <-chan struct{}, stop func()) {
	t.Helper()
	calls = new(atomic.Int32)
	signal := make(chan struct{}, 1)
	held := make(chan io.Closer, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
			return
		}
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		held <- connection
		select {
		case signal <- struct{}{}:
		default:
		}
	}))
	return server.URL, calls, signal, func() {
		server.Close()
		for {
			select {
			case connection := <-held:
				_ = connection.Close()
			default:
				return
			}
		}
	}
}

// The client gives up only after the server holds the whole request, so the outcome is unknown
// and not "never sent"; the cancel is tied to the delivery, not to a clock.
func TestPortableHTTPUnknownRefreshOutcome(t *testing.T) {
	anchor := portableKey(54)
	url, calls, delivered, stop := silentServer(t)
	defer stop()
	binding := rotation.Binding{Endpoint: url + "/mcp", Audience: "portable-http-unknown"}
	checkpoint := rotation.Checkpoint{Hash: "-", KID: anchor.KID()}
	copy(checkpoint.PublicKey[:], anchor.PublicKey())
	store := newMemStore(binding, 30, checkpoint, anchor, 1200)
	before := append([]byte(nil), store.encoded...)
	// The sender timeout only bounds a hung test; it never decides the outcome.
	sender, err := rotationclient.NewHTTP(store, portableKey(55), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-delivered:
			cancel()
		case <-ctx.Done():
		}
	}()
	_, err = sender.Refresh(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("unknown outcome: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("request count: got %d want 1", calls.Load())
	}
	if !bytes.Equal(before, store.encoded) {
		t.Fatal("unknown outcome modified snapshot")
	}
}

// The http.Client timeout surfaces as context.DeadlineExceeded whatever the machine load; whether
// the request was delivered before it fired is not part of this check.
func TestPortableHTTPClientTimeoutIsDeadlineExceeded(t *testing.T) {
	anchor := portableKey(58)
	url, _, _, stop := silentServer(t)
	defer stop()
	binding := rotation.Binding{Endpoint: url + "/mcp", Audience: "portable-http-timeout"}
	checkpoint := rotation.Checkpoint{Hash: "-", KID: anchor.KID()}
	copy(checkpoint.PublicKey[:], anchor.PublicKey())
	store := newMemStore(binding, 30, checkpoint, anchor, 1200)
	before := append([]byte(nil), store.encoded...)
	sender, err := rotationclient.NewHTTP(store, portableKey(59), 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sender.Refresh(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("client timeout: %v", err)
	}
	if !bytes.Equal(before, store.encoded) {
		t.Fatal("client timeout modified snapshot")
	}
}

func TestPortableHTTPLostResponse(t *testing.T) {
	anchor := portableKey(56)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
			return
		}
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = connection.Close()
	}))
	defer server.Close()
	binding := rotation.Binding{Endpoint: server.URL + "/mcp", Audience: "portable-http-lost-response"}
	checkpoint := rotation.Checkpoint{Hash: "-", KID: anchor.KID()}
	copy(checkpoint.PublicKey[:], anchor.PublicKey())
	store := newMemStore(binding, 30, checkpoint, anchor, 1200)
	before := append([]byte(nil), store.encoded...)
	sender, err := rotationclient.NewHTTP(store, portableKey(57), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sender.Refresh(context.Background())
	if !errors.Is(err, rotationclient.ErrRequestUnavailable) {
		t.Fatalf("lost response: got %v want ErrRequestUnavailable", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("request count: got %d want 1", calls.Load())
	}
	if !bytes.Equal(before, store.encoded) {
		t.Fatal("lost response modified snapshot")
	}
}

// The server-key client works inside a session: the call and the refresh are
// encrypted, and a plain answer to an envelope is refused.
func TestPortableHTTPEncryptedSession(t *testing.T) {
	anchor, next := portableKey(41), portableKey(42)
	binding := rotation.Binding{Audience: "portable-http"}
	var record rotation.Record
	var keys enc1.Keys
	var opens, plain atomic.Int32
	var answerInClear atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth, err := jack.ParseRequestAuth(r.Header.Values("Jack-Auth"))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		switch {
		case enc1.IsRequest(body):
			_, inner, err := keys.OpenRequest("POST", r.URL.RequestURI(), body)
			if err != nil {
				t.Error(err)
				return
			}
			answer := []byte("http ordinary")
			if bytes.Contains(inner, []byte("jack.server.key")) {
				answer = pageEnvelope(t, anchor, []rotation.Record{record}, rotation.ResultCursor{Ordinal: 1, Hash: record.Hash})
			}
			if !answerInClear.Load() {
				signature, _ := jack.DecodeBase64URLFixed(auth.Sig, 64)
				plaintext, _ := enc1.EncodePlaintext(nil, answer)
				answer, err = keys.SealResponse([16]byte{byte(plain.Load())}, signature, 200, plaintext)
				if err != nil {
					t.Error(err)
				}
			}
			httpPortableResponse(w, r, anchor, answer)
		case bytes.Contains(body, []byte("jack.session.open")):
			opens.Add(1)
			var call struct {
				Params struct {
					Arguments struct {
						Public string `json:"public_key"`
					} `json:"arguments"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &call)
			peer, _ := jack.DecodeBase64URLFixed(call.Params.Arguments.Public, 32)
			private, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Error(err)
				return
			}
			sid := enc1.SID{1}
			keys, err = enc1.Derive(private, peer, enc1.Transcript{Aud: binding.Audience, ClientKID: auth.Kid, RequestSig: auth.Sig,
				ClientPublic: peer, ServerPublic: private.PublicKey().Bytes(), SID: sid})
			if err != nil {
				t.Error(err)
			}
			httpPortableResponse(w, r, anchor, []byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"suite":"enc1","sid":"`+
				jack.EncodeBase64URL(sid[:])+`","public_key":"`+jack.EncodeBase64URL(private.PublicKey().Bytes())+`","expires_in":3600}}}`))
		default:
			plain.Add(1)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	binding.Endpoint = server.URL + "/mcp"
	checkpoint := rotation.Checkpoint{Hash: "-", KID: anchor.KID()}
	copy(checkpoint.PublicKey[:], anchor.PublicKey())
	record, err := rotation.CreateRecord(binding, checkpoint, anchor, next, 1000)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore(binding, 30, checkpoint, anchor, 1200)
	sender, err := rotationclient.NewHTTP(store, portableKey(43), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if sender.SetEncryption("on") == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if err := sender.SetEncryption(jack.EncryptionRequired); err != nil {
		t.Fatal(err)
	}
	reply, err := sender.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil || string(reply.Body) != "http ordinary" {
		t.Fatalf("call %q %v", reply.Body, err)
	}
	result, err := sender.Refresh(context.Background())
	if err != nil || !result.Committed {
		t.Fatalf("refresh %+v %v", result, err)
	}
	answerInClear.Store(true)
	_, err = sender.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	var refused *jack.Error
	if !errors.As(err, &refused) || refused.Code != jack.CodeEncryptionPlaintextResponse {
		t.Fatalf("a plain answer: %v", err)
	}
	if opens.Load() != 1 || plain.Load() != 0 {
		t.Fatal("openings", opens.Load(), "plain requests", plain.Load())
	}
}
