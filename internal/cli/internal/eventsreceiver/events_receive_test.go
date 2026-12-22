package eventsreceiver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PHPCraftdream/mcp-jack/webhook"
)

func TestLoadReceiptsStrictAndDeduplicated(t *testing.T) {
	valid := `{"subscription_id":"sub_1","webhook_id":"evt_1","kind":"event","message":{"eventId":"one"}}` + "\n"
	loaded, err := loadReceipts([]byte(valid))
	if err != nil || !loaded[receiptKey("sub_1", "evt_1")] {
		t.Fatalf("load valid receipt: loaded=%v err=%v", loaded, err)
	}
	for _, invalid := range []string{
		strings.TrimSuffix(valid, "\n"),
		`{"subscription_id":"sub_1","webhook_id":"evt_1","kind":"event","message":{}}` + "\n" + `{"subscription_id":"sub_1","webhook_id":"evt_1","kind":"event","message":{}}` + "\n",
		`{"subscription_id":"sub_1","webhook_id":"evt_1","kind":"event","message":{},"extra":true}` + "\n",
	} {
		if _, err := loadReceipts([]byte(invalid)); err == nil {
			t.Fatalf("accepted invalid receipt log: %q", invalid)
		}
	}
}

func TestPendingSecretRequiresSecretAndCallback(t *testing.T) {
	c := eventsConfigForTest(t)
	tlsDir := t.TempDir()
	c.TLSCertFile = filepath.Join(tlsDir, "cert.pem")
	c.TLSKeyFile = filepath.Join(tlsDir, "key.pem")
	c.Subscriptions = []subscription{{ID: "", Secret: "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32)), CallbackURL: "https://example.test/hook"}}
	c.AllowPendingSecret = true
	if err := validate(&c, false); err != nil {
		t.Fatalf("valid pending secret rejected: %v", err)
	}
	c.Subscriptions[0].Secret = ""
	if validate(&c, false) == nil {
		t.Fatal("empty pending secret accepted")
	}
}

func TestStateLimit(t *testing.T) {
	if _, err := loadReceipts(make([]byte, stateLimit+1)); err == nil {
		t.Fatal("oversized in-memory state accepted")
	}
}

func TestEventsReceiveRequiresTLSUnlessExplicitLoopback(t *testing.T) {
	base := eventsConfigForTest(t)
	if validate(&base, false) == nil {
		t.Fatal("expected TLS configuration refusal")
	}
	validTLSDir := t.TempDir()
	base.TLSCertFile, base.TLSKeyFile = filepath.Join(validTLSDir, "cert.pem"), filepath.Join(validTLSDir, "key.pem")
	if validate(&base, false) != nil {
		t.Fatal("valid TLS listener rejected")
	}
	base.TLSCertFile, base.TLSKeyFile = "", ""
	base.Listen = "localhost:8080"
	if validate(&base, true) == nil {
		t.Fatal("hostname loopback must not be accepted")
	}
	base.Listen = "127.0.0.1:8080"
	if validate(&base, true) != nil {
		t.Fatal("literal loopback test listener rejected")
	}
}

func TestEventsReceiveRequiresPrivateConfigFields(t *testing.T) {
	c := eventsConfigForTest(t)
	c.Listen = "0.0.0.0:8080"
	if validate(&c, true) == nil {
		t.Fatal("non-loopback plaintext listener accepted")
	}
	c = eventsConfigForTest(t)
	c.CallbackPath = "/"
	if validate(&c, false) == nil {
		t.Fatal("root callback path accepted")
	}
}

func eventsConfigForTest(t *testing.T) config {
	t.Helper()
	stateFile := filepath.Join(t.TempDir(), "events.log")
	return config{Listen: "127.0.0.1:8080", CallbackPath: "/hooks", StateFile: stateFile, Subscriptions: []subscription{{ID: "sub_0123456789abcdef", Secret: "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))}}}
}

// faultyLog fails one write after half of the line, or one sync.
type faultyLog struct {
	*os.File
	failWrite, failSync bool
}

func (l *faultyLog) WriteAt(line []byte, offset int64) (int, error) {
	if l.failWrite {
		l.failWrite = false
		n, _ := l.File.WriteAt(line[:len(line)/2], offset)
		return n, errors.New("disk full")
	}
	return l.File.WriteAt(line, offset)
}

func (l *faultyLog) Sync() error {
	if l.failSync {
		l.failSync = false
		return errors.New("sync failed")
	}
	return l.File.Sync()
}

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, errors.New("closed pipe") }

func receiptSinkForTest(t *testing.T) (*receiptSink, *faultyLog, *bytes.Buffer, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "receipts")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := openReceiptLog(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	log, out := &faultyLog{File: file}, &bytes.Buffer{}
	return &receiptSink{log: log, out: out, receipts: map[string]bool{}, failed: make(chan struct{})}, log, out, path
}

func receivedForTest(id string) webhook.ReceivedMessage {
	return webhook.ReceivedMessage{SubscriptionID: "sub_1", WebhookID: id, Kind: "event", Raw: json.RawMessage(`{"eventId":"` + id + `"}`)}
}

func reloadReceipts(t *testing.T, path string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := loadReceipts(data)
	if err != nil {
		t.Fatalf("the receipt log does not reload: %v\n%s", err, data)
	}
	return loaded
}

func TestReceiptLogSurvivesAFailedAppend(t *testing.T) {
	for name, fault := range map[string]func(*faultyLog){
		"short write": func(l *faultyLog) { l.failWrite = true },
		"sync":        func(l *faultyLog) { l.failSync = true },
	} {
		t.Run(name, func(t *testing.T) {
			sink, log, out, path := receiptSinkForTest(t)
			if err := sink.record(receivedForTest("evt_1")); err != nil {
				t.Fatal(err)
			}
			fault(log)
			if sink.record(receivedForTest("evt_2")) == nil {
				t.Fatal("a failed append was acknowledged")
			}
			if loaded := reloadReceipts(t, path); len(loaded) != 1 {
				t.Fatalf("receipts after the failure = %v", loaded)
			}
			if err := sink.record(receivedForTest("evt_2")); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if loaded := reloadReceipts(t, path); len(loaded) != 2 {
				t.Fatalf("receipts after the retry = %v", loaded)
			}
			if got := strings.Count(out.String(), "\n"); got != 2 {
				t.Fatalf("printed events = %d: %q", got, out.String())
			}
		})
	}
}

func TestFailedEventOutputStopsTheCommandAndKeepsNoReceipt(t *testing.T) {
	sink, _, _, path := receiptSinkForTest(t)
	sink.out = brokenOutput{}
	for range 2 {
		if sink.record(receivedForTest("evt_1")) == nil {
			t.Fatal("an event that was not printed was acknowledged")
		}
	}
	select {
	case <-sink.failed:
	default:
		t.Fatal("the command was not told to stop")
	}
	if loaded := reloadReceipts(t, path); len(loaded) != 0 {
		t.Fatalf("receipts = %v; the event would be hidden after a restart", loaded)
	}
}
