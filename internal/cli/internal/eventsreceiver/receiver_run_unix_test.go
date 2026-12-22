//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package eventsreceiver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/webhook"
)

// startReceiver runs the command in this process on a free port. stop ends it
// and returns after all its writes are done.
func startReceiver(t *testing.T, out, diag io.Writer, args ...string) (address string, stop func()) {
	t.Helper()
	addresses := make(chan string, 1)
	previous := listening
	listening = func(a net.Addr) { addresses <- a.String() }
	t.Cleanup(func() { listening = previous })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- Run(ctx, args, out, diag) }()
	select {
	case address = <-addresses:
	case err := <-done:
		t.Fatalf("receiver did not start: %v", err)
	}
	return address, func() {
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("receiver failed: %v", err)
		}
	}
}

func writeReceiverConfig(t *testing.T, c config) string {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(c.StateFile), "receiver.json")
	if err := storage.Exclusive(path, data); err != nil {
		t.Fatal(err)
	}
	return path
}

// deliver posts one signed delivery and returns the status and the answer.
func deliver(t *testing.T, address string, key []byte, subscriptionID, id, body, timestamp, jackAuth string) string {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, "http://"+address+"/hooks", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, id+"."+timestamp+"."+body)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Webhook-Id", id)
	request.Header.Set("Webhook-Timestamp", timestamp)
	request.Header.Set("Webhook-Signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	request.Header.Set("X-MCP-Subscription-Id", subscriptionID)
	if jackAuth != "" {
		request.Header.Set("Jack-Webhook-Auth", jackAuth)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(response.StatusCode) + " " + string(answer)
}

func TestPendingSecretAcceptsJackSignedDeliveries(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(public)
	kid := base64.RawURLEncoding.EncodeToString(digest[:])
	jwk := json.RawMessage(`{"kty":"OKP","crv":"Ed25519","kid":"` + kid + `","x":"` + base64.RawURLEncoding.EncodeToString(public) + `"}`)
	const subscriptionID, audience, callbackURL = "sub_0123456789abcdef", "receiver-under-test", "https://receiver.example.test/hooks"
	c := config{Version: 1, Listen: "127.0.0.1:0", CallbackPath: "/hooks", StateFile: filepath.Join(eventsPrivateDir(t), "events.jsonl"),
		Subscriptions:      []subscription{{Secret: "whsec_" + base64.StdEncoding.EncodeToString(key), CallbackURL: callbackURL}},
		AllowPendingSecret: true, JackAudience: audience, ServerKeys: []json.RawMessage{jwk}}
	out := &bytes.Buffer{}
	address, stop := startReceiver(t, out, io.Discard, "--config", writeReceiverConfig(t, c), "--loopback-http-test")
	send := func(id, body string) string {
		t.Helper()
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		auth, err := webhook.JackHeader(private, kid, webhook.JackParts{Aud: audience, SubscriptionID: subscriptionID,
			WebhookID: id, Timestamp: timestamp, CallbackURL: callbackURL, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return deliver(t, address, key, subscriptionID, id, body, timestamp, auth)
	}
	if got := send("msg_verify", `{"type":"verification","challenge":"AAAAAAAAAAAAAAAAAAAAAA"}`); got != `200 {"challenge":"AAAAAAAAAAAAAAAAAAAAAA"}` {
		t.Fatalf("echo = %s", got)
	}
	const event = `{"data":{},"eventId":"first","name":"order.created","timestamp":"2026-11-24T00:00:00Z"}`
	if got := send("msg_event", event); got != `200 {"status":"accepted"}` {
		t.Fatalf("delivery = %s", got)
	}
	stop()
	if want := `{"subscription_id":"` + subscriptionID + `","event":` + event + "}\n"; out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
}

func TestReceiverRestartsAfterVerification(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	const subscriptionID = "sub_0123456789abcdef"
	c := config{Version: 1, Listen: "127.0.0.1:0", CallbackPath: "/hooks", StateFile: filepath.Join(eventsPrivateDir(t), "events.jsonl"),
		Subscriptions: []subscription{{ID: subscriptionID, Secret: "whsec_" + base64.StdEncoding.EncodeToString(key)}}}
	configPath := writeReceiverConfig(t, c)
	send := func(address, id, body string) string {
		t.Helper()
		return deliver(t, address, key, subscriptionID, id, body, strconv.FormatInt(time.Now().Unix(), 10), "")
	}
	const challenge = `{"type":"verification","challenge":"AAAAAAAAAAAAAAAAAAAAAA"}`
	out := &bytes.Buffer{}
	address, stop := startReceiver(t, out, io.Discard, "--config", configPath, "--loopback-http-test")
	if got := send(address, "msg_verify", challenge); got != `200 {"challenge":"AAAAAAAAAAAAAAAAAAAAAA"}` {
		t.Fatalf("echo = %s", got)
	}
	stop()

	leftover := c.StateFile + storage.ReplaceSuffix
	if err := os.WriteFile(leftover, []byte("left by a crash"), 0600); err != nil {
		t.Fatal(err)
	}
	address, stop = startReceiver(t, out, io.Discard, "--config", configPath, "--loopback-http-test")
	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Fatalf("temporary copy not removed at start: %v", err)
	}
	const event = `{"data":{},"eventId":"first","name":"order.created","timestamp":"2026-11-24T00:00:00Z"}`
	if got := send(address, "msg_event", event); got != `200 {"status":"accepted"}` {
		t.Fatalf("first delivery after restart = %s", got)
	}
	stop()
	if want := `{"subscription_id":"` + subscriptionID + `","event":` + event + "}\n"; out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
}

func TestReceiverStartsAfterAHalfWrittenRecord(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	const subscriptionID = "sub_0123456789abcdef"
	c := config{Version: 1, Listen: "127.0.0.1:0", CallbackPath: "/hooks", StateFile: filepath.Join(eventsPrivateDir(t), "events.jsonl"),
		Subscriptions: []subscription{{ID: subscriptionID, Secret: "whsec_" + base64.StdEncoding.EncodeToString(key)}}}
	configPath := writeReceiverConfig(t, c)
	send := func(address, id string) string {
		t.Helper()
		body := `{"data":{},"eventId":"` + id + `","name":"order.created","timestamp":"2026-11-24T00:00:00Z"}`
		return deliver(t, address, key, subscriptionID, id, body, strconv.FormatInt(time.Now().Unix(), 10), "")
	}
	out := &bytes.Buffer{}
	address, stop := startReceiver(t, out, io.Discard, "--config", configPath, "--loopback-http-test")
	if got := send(address, "msg_first"); got != `200 {"status":"accepted"}` {
		t.Fatalf("delivery = %s", got)
	}
	stop()

	// A crash while the second record was being written.
	whole, err := os.ReadFile(c.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.StateFile, append(bytes.Clone(whole), whole[:len(whole)/2]...), 0600); err != nil {
		t.Fatal(err)
	}

	diag := &bytes.Buffer{}
	address, stop = startReceiver(t, out, diag, "--config", configPath, "--loopback-http-test")
	if got := send(address, "msg_first"); got != `200 {"status":"duplicate"}` {
		t.Fatalf("recorded delivery = %s", got)
	}
	if got := send(address, "msg_second"); got != `200 {"status":"accepted"}` {
		t.Fatalf("delivery after the cut = %s", got)
	}
	stop()
	if diag.String() != diagTorn {
		t.Fatalf("diagnostics = %q, want %q", diag.String(), diagTorn)
	}
	if loaded := reloadReceipts(t, c.StateFile); len(loaded) != 2 {
		t.Fatalf("receipts = %v", loaded)
	}
}

func TestReceiverLeavesAForeignStateFileUntouched(t *testing.T) {
	c := config{Version: 1, Listen: "127.0.0.1:0", CallbackPath: "/hooks", StateFile: filepath.Join(eventsPrivateDir(t), "seed"),
		Subscriptions: []subscription{{ID: "sub_0123456789abcdef", Secret: "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))}}}
	foreign := bytes.Repeat([]byte{'k'}, 32)
	if err := storage.Exclusive(c.StateFile, foreign); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), []string{"--config", writeReceiverConfig(t, c), "--loopback-http-test"}, io.Discard, io.Discard)
	if !errors.Is(err, command.ErrConfig) {
		t.Fatalf("start on a foreign file = %v", err)
	}
	if kept, err := os.ReadFile(c.StateFile); err != nil || !bytes.Equal(kept, foreign) {
		t.Fatalf("foreign file changed: %q, %v", kept, err)
	}
}

func TestReceiverServerErrorsAreFixedLines(t *testing.T) {
	dir := eventsPrivateDir(t)
	certPEM, keyPEM, err := processTLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "receiver.crt"), filepath.Join(dir, "receiver.key")
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	c := config{Version: 1, Listen: "127.0.0.1:0", TLSCertFile: certPath, TLSKeyFile: keyPath, CallbackPath: "/hooks",
		StateFile:     filepath.Join(dir, "events.jsonl"),
		Subscriptions: []subscription{{ID: "sub_0123456789abcdef", Secret: "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))}}}
	diag := &bytes.Buffer{}
	address, stop := startReceiver(t, io.Discard, diag, "--config", writeReceiverConfig(t, c))
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := io.WriteString(connection, "not a TLS handshake\r\n"); err != nil {
		t.Fatal(err)
	}
	// The server logs before it closes the connection. The deadline only bounds a hang.
	_ = connection.SetReadDeadline(time.Now().Add(time.Minute))
	_, _ = io.Copy(io.Discard, connection)
	stop()
	if diag.String() != diagServer {
		t.Fatalf("diagnostics = %q, want %q", diag.String(), diagServer)
	}
}
