//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package eventsreceiver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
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

func TestReceiverRestartsAfterVerification(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	const subscriptionID = "sub_0123456789abcdef"
	c := config{Version: 1, Listen: "127.0.0.1:0", CallbackPath: "/hooks", StateFile: filepath.Join(eventsPrivateDir(t), "events.jsonl"),
		Subscriptions: []subscription{{ID: subscriptionID, Secret: "whsec_" + base64.StdEncoding.EncodeToString(key)}}}
	configPath := writeReceiverConfig(t, c)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	send := func(address, id, body string) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, "http://"+address+"/hooks", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, key)
		_, _ = io.WriteString(mac, id+"."+timestamp+"."+body)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Webhook-Id", id)
		request.Header.Set("Webhook-Timestamp", timestamp)
		request.Header.Set("Webhook-Signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		request.Header.Set("X-MCP-Subscription-Id", subscriptionID)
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
