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
	"time"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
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

func TestCompleteRecordsLeavesOutOnlyATornRecord(t *testing.T) {
	record, err := json.Marshal(receipt{SubscriptionID: "sub_1", WebhookID: "evt_1", Kind: "event", Message: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	line := string(record) + "\n"
	for _, test := range []struct{ name, log, want string }{
		{"empty", "", ""},
		{"whole", line, line},
		{"torn", line + string(record[:len(record)-3]), line},
		{"torn first record", string(record[:5]), ""},
		{"only the newline is missing", line + string(record), line},
		{"zero filled", line + "\x00\x00\x00", line},
		{"not a log", "0123456789abcdef", "0123456789abcdef"},
		{"a configuration", `{"version":1}`, `{"version":1}`},
		{"text after a record", line + "note", line + "note"},
	} {
		if got := string(completeRecords([]byte(test.log))); got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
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

// faultyLog fails one write after half of the line, one sync or one truncate.
type faultyLog struct {
	*os.File
	failWrite, failSync, failTruncate bool
	beforeWrite, beforeSync           func()
}

func (l *faultyLog) Truncate(size int64) error {
	if l.failTruncate {
		l.failTruncate = false
		return errors.New("truncate failed")
	}
	return l.File.Truncate(size)
}

func (l *faultyLog) WriteAt(line []byte, offset int64) (int, error) {
	if l.beforeWrite != nil {
		l.beforeWrite()
	}
	if l.failWrite {
		l.failWrite = false
		n, _ := l.File.WriteAt(line[:len(line)/2], offset)
		return n, errors.New("disk full")
	}
	return l.File.WriteAt(line, offset)
}

func (l *faultyLog) Sync() error {
	if l.beforeSync != nil {
		l.beforeSync()
	}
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
	path := filepath.Join(privateDirForTest(t), "receipts")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := openReceiptLog(path)
	if err != nil {
		t.Fatal(err)
	}
	log, out := &faultyLog{File: file}, &bytes.Buffer{}
	sink := newReceiptSink(path, log, out, &diagnostics{out: &bytes.Buffer{}}, map[string]bool{}, time.Unix(sinkStart, 0))
	sink.now = func() time.Time { return time.Unix(sinkStart, 0) }
	t.Cleanup(sink.close)
	return sink, log, out, path
}

const sinkStart = 1_800_000_000

func privateDirForTest(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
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
			// The event of the failed record is printed again by the retry.
			if got := strings.Count(out.String(), "\n"); got != 3 {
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

func TestLoadReceiptsAcceptsVerificationRecords(t *testing.T) {
	journal := `{"subscription_id":"sub_1","webhook_id":"msg_1","kind":"verification","message":{"type":"verification","challenge":"AAAAAAAAAAAAAAAAAAAAAA"}}` + "\n"
	loaded, err := loadReceipts([]byte(journal))
	if err != nil || !loaded[receiptKey("sub_1", "msg_1")] {
		t.Fatalf("loaded=%v err=%v", loaded, err)
	}
}

func TestEventIsPrintedBeforeItIsRecorded(t *testing.T) {
	sink, log, out, path := receiptSinkForTest(t)
	log.beforeWrite = func() { panic("crash") }
	func() {
		defer func() { _ = recover() }()
		_ = sink.record(receivedForTest("evt_1"))
		t.Error("the simulated crash did not happen")
	}()
	want := `{"subscription_id":"sub_1","event":{"eventId":"evt_1"}}` + "\n"
	if out.String() != want {
		t.Fatalf("output at the crash = %q, want %q", out.String(), want)
	}
	if loaded := reloadReceipts(t, path); len(loaded) != 0 {
		t.Fatalf("receipts = %v; the retry would be hidden", loaded)
	}
}

func TestFailedRollbackIsReportedAndStops(t *testing.T) {
	sink, log, _, _ := receiptSinkForTest(t)
	diag := &bytes.Buffer{}
	sink.diag = &diagnostics{out: diag}
	log.failSync, log.failTruncate = true, true
	if sink.record(receivedForTest("evt_1")) == nil {
		t.Fatal("a failed record was acknowledged")
	}
	if diag.String() != diagRollback {
		t.Fatalf("diagnostics = %q", diag.String())
	}
	select {
	case <-sink.failed:
	default:
		t.Fatal("the command was not told to stop")
	}
}

// fillForCompaction records an old event, a termination and a recent event,
// then leaves no room in the log.
func fillForCompaction(t *testing.T) (*receiptSink, *bytes.Buffer, string) {
	t.Helper()
	sink, _, out, path := receiptSinkForTest(t)
	now := int64(sinkStart)
	sink.now = func() time.Time { return time.Unix(now, 0) }
	padded := func(subscriptionID, id, kind string) webhook.ReceivedMessage {
		raw := json.RawMessage(`{"pad":"` + strings.Repeat("x", 300) + `"}`)
		return webhook.ReceivedMessage{SubscriptionID: subscriptionID, WebhookID: id, Kind: kind, Raw: raw}
	}
	for _, m := range []webhook.ReceivedMessage{padded("sub_1", "evt_old", "event"), padded("sub_2", "msg_end", "terminated")} {
		if err := sink.record(m); err != nil {
			t.Fatal(err)
		}
	}
	now += diskRetention + 1
	if err := sink.record(padded("sub_1", "evt_recent", "event")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	sink.limit = info.Size()
	out.Reset()
	return sink, out, path
}

func TestFullReceiptLogIsCompacted(t *testing.T) {
	sink, out, path := fillForCompaction(t)
	unlock, err := storage.LockState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := os.WriteFile(path+storage.ReplaceSuffix, []byte("left by a crash"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sink.record(receivedForTest("evt_new")); err != nil {
		t.Fatal(err)
	}
	loaded := reloadReceipts(t, path)
	if len(loaded) != 3 || loaded["evt_old"] || !loaded["msg_end"] || !loaded["evt_recent"] || !loaded["evt_new"] {
		t.Fatalf("receipts = %v", loaded)
	}
	data, err := storage.ReadPrivate(path, sink.limit) // also checks the mode
	if err != nil {
		t.Fatalf("the log exceeds its limit or is not private: %v", err)
	}
	if _, terminated := restoreReceiverState(data); len(terminated) != 1 || terminated[0] != "sub_2" {
		t.Fatalf("terminated = %v", terminated)
	}
	if bytes.Contains(data, []byte("xxx")) {
		t.Fatalf("compaction kept message bodies: %s", data)
	}
	if sink.receipts["evt_old"] {
		t.Fatal("a dropped ID is still held in memory")
	}
	if _, err := os.Lstat(path + storage.ReplaceSuffix); !os.IsNotExist(err) {
		t.Fatalf("temporary copy left: %v", err)
	}
	if _, err := storage.LockState(path); err == nil {
		t.Fatal("compaction released the ownership lock")
	}
	// The log stays usable through the new file.
	sink.limit = stateLimit
	if err := sink.record(receivedForTest("evt_next")); err != nil {
		t.Fatal(err)
	}
	if loaded := reloadReceipts(t, path); len(loaded) != 4 {
		t.Fatalf("receipts = %v", loaded)
	}
	if got := strings.Count(out.String(), "\n"); got != 2 {
		t.Fatalf("printed = %q", out.String())
	}
}

func TestReceiptLogThatCannotShrinkRefusesBeforePrinting(t *testing.T) {
	for name, block := range map[string]func(*receiptSink, string) error{
		"too many live records": func(s *receiptSink, _ string) error { s.limit = 50; return nil },
		"copy cannot be written": func(_ *receiptSink, path string) error {
			return os.MkdirAll(filepath.Join(path+storage.ReplaceSuffix, "kept"), 0700)
		},
	} {
		t.Run(name, func(t *testing.T) {
			sink, out, path := fillForCompaction(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := block(sink, path); err != nil {
				t.Fatal(err)
			}
			if sink.record(receivedForTest("evt_new")) == nil {
				t.Fatal("a delivery without room was acknowledged")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) || out.Len() != 0 {
				t.Fatalf("log changed or event printed: err=%v output=%q", err, out.String())
			}
			select {
			case <-sink.failed:
				t.Fatal("a full log stopped the command")
			default:
			}
		})
	}
}

func TestUndatedRecordsExpireFromTheLastWrite(t *testing.T) {
	journal := []byte(`{"subscription_id":"sub_1","webhook_id":"evt_1","kind":"event","message":{}}` + "\n")
	for now, want := range map[int64]int{sinkStart + diskRetention: 0, sinkStart + diskRetention + 1: 1} {
		kept, dropped, err := compactReceipts(journal, now, sinkStart)
		if err != nil || len(dropped) != want {
			t.Fatalf("now=%d dropped=%v err=%v", now, dropped, err)
		}
		if _, err := loadReceipts(kept); err != nil {
			t.Fatal(err)
		}
	}
}

// Every line the sink writes must load again, whatever body the SDK accepted.
func TestEveryWrittenRecordLoadsAgain(t *testing.T) {
	// The SDK decoder accepts nesting up to 10,000; the record adds one level.
	deep := strings.Repeat("[", 9999) + strings.Repeat("]", 9999)
	bodies := map[string]string{
		"repeated name":         `{"data":{"a":1,"a":2}}`,
		"repeated escaped name": `{"data":[{"a":1,"\u0061":2}]}`,
		"lone surrogate names":  `{"data":{"\ud800":1,"\udc00":2}}`,
		"repeated top name":     `{"data":{},"data":{},"message":1,"message":2}`,
		"deepest nesting":       `{"data":` + deep + `}`,
		"invalid UTF-8":         "{\"data\":{\"a\":\"\xff\",\"\xfe\":1,\"\xfd\":2}}",
		"escaped characters":    "{\"data\":\"<>&\u2028\"}",
	}
	for name, body := range bodies {
		for _, kind := range []string{"event", "gap", "terminated", "verification"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				if !json.Valid([]byte(body)) {
					t.Fatal("the body is not one the SDK would accept")
				}
				sink, _, _, path := receiptSinkForTest(t)
				m := webhook.ReceivedMessage{SubscriptionID: "sub_1", WebhookID: "msg_1", Kind: kind, Raw: json.RawMessage(body)}
				if err := sink.record(m); err != nil {
					t.Fatal(err)
				}
				if loaded := reloadReceipts(t, path); !loaded["msg_1"] {
					t.Fatalf("receipts = %v", loaded)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				accepted, terminated := restoreReceiverState(data)
				if len(accepted) != 1 || accepted[0] != "msg_1" || (len(terminated) == 1) != (kind == "terminated") {
					t.Fatalf("restored accepted=%q terminated=%q", accepted, terminated)
				}
				kept, _, err := compactReceipts(data, sinkStart, sinkStart)
				if err != nil {
					t.Fatal(err)
				}
				if loaded, err := loadReceipts(kept); err != nil || !loaded["msg_1"] {
					t.Fatalf("compacted: %v, %v", loaded, err)
				}
			})
		}
	}
}

func TestRecordThatFillsTheLogLoadsAgain(t *testing.T) {
	sink, _, _, path := receiptSinkForTest(t)
	m := webhook.ReceivedMessage{SubscriptionID: "sub_1", WebhookID: "msg_1", Kind: "gap", Raw: json.RawMessage(`""`)}
	line, err := json.Marshal(receipt{SubscriptionID: m.SubscriptionID, WebhookID: m.WebhookID, Kind: m.Kind, AcceptedAt: sinkStart, Message: m.Raw})
	if err != nil {
		t.Fatal(err)
	}
	m.Raw = json.RawMessage(`"` + strings.Repeat("x", stateLimit-len(line)-1) + `"`)
	if err := sink.record(m); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != stateLimit {
		t.Fatalf("log: %v, %v", info, err)
	}
	reloadReceipts(t, path)
}

func TestLoadReceiptsKeepsRecordMembersStrict(t *testing.T) {
	for _, line := range []string{
		`{"subscription_id":"s","webhook_id":"a","webhook_id":"b","kind":"event","message":{}}`,
		`{"subscription_id":"s","webhook_id":"a","kind":"event","Kind":"gap","message":{}}`,
		`{"subscription_id":"s","webhook_id":"a","kind":"event","message":{},"message":{}}`,
		`{"subscription_id":"s","webhook_id":"a","kind":"event","message":{},"extra":1}`,
		`{"subscription_id":"s","webhook_id":"a","kind":"event","message":{}} {}`,
		`{"subscription_id":"s","webhook_id":"a","kind":"event","message":{]}`,
		`{"subscription_id":"s","webhook_id":"a","kind":"event"}`,
		"{\"subscription_id\":\"\xff\",\"webhook_id\":\"a\",\"kind\":\"event\",\"message\":{}}",
		"",
	} {
		if _, err := loadReceipts([]byte(line + "\n")); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

// outputFunc is an output under the test's control.
type outputFunc func([]byte) (int, error)

func (f outputFunc) Write(p []byte) (int, error) { return f(p) }

func TestRetentionCountsFromTheAcceptance(t *testing.T) {
	sink, log, _, path := receiptSinkForTest(t)
	now := int64(sinkStart)
	sink.now = func() time.Time { return time.Unix(now, 0) }
	sink.out = outputFunc(func(p []byte) (int, error) { now += 3600; return len(p), nil })
	log.beforeSync = func() { now += syncAllowance }
	if err := sink.record(receivedForTest("evt_1")); err != nil {
		t.Fatal(err)
	}
	accepted := now
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, dropped, err := compactReceipts(data, accepted+webhook.DedupRetention, sinkStart); err != nil || len(dropped) != 0 {
		t.Fatalf("dropped within the window: %v, %v", dropped, err)
	}
	if _, dropped, err := compactReceipts(data, accepted+diskRetention+1, sinkStart); err != nil || len(dropped) != 1 {
		t.Fatalf("kept after the window: %v, %v", dropped, err)
	}
}

func TestRecordWithATooSlowSyncIsRefused(t *testing.T) {
	sink, log, _, path := receiptSinkForTest(t)
	now := int64(sinkStart)
	sink.now = func() time.Time { return time.Unix(now, 0) }
	log.beforeSync = func() { now += syncAllowance + 1 }
	if sink.record(receivedForTest("evt_1")) == nil {
		t.Fatal("a record older than its acceptance was acknowledged")
	}
	if loaded := reloadReceipts(t, path); len(loaded) != 0 {
		t.Fatalf("receipts = %v", loaded)
	}
	log.beforeSync = nil
	if err := sink.record(receivedForTest("evt_1")); err != nil {
		t.Fatalf("retry: %v", err)
	}
}

func TestStopDoesNotWaitForABlockedOutput(t *testing.T) {
	sink, _, _, path := receiptSinkForTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	sink.out = outputFunc(func(p []byte) (int, error) {
		close(entered)
		<-release
		return len(p), nil
	})
	done := make(chan error, 1)
	go func() { done <- sink.record(receivedForTest("evt_1")) }()
	<-entered
	if err := sink.stop(); !errors.Is(err, errOutput) {
		t.Errorf("stop with a blocked output = %v", err)
	}
	sink.close()
	close(release)
	if <-done == nil {
		t.Fatal("a delivery was acknowledged after the stop")
	}
	if loaded := reloadReceipts(t, path); len(loaded) != 0 {
		t.Fatalf("receipts = %v", loaded)
	}
}
