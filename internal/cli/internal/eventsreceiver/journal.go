package eventsreceiver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/wire"
	"github.com/PHPCraftdream/mcp-jack/webhook"
)

const stateLimit = 1 << 24

type receipt struct {
	SubscriptionID string          `json:"subscription_id"`
	WebhookID      string          `json:"webhook_id"`
	Kind           string          `json:"kind"`
	AcceptedAt     int64           `json:"accepted_at,omitempty"`
	Message        json.RawMessage `json:"message"`
}

// errOutput ends the command: an event could not be handed over, or the
// receipt log could not be restored or replaced safely.
var errOutput = errors.New("event output or receipt log failed")

// Fixed diagnostic lines: no dynamic text reaches stderr.
const (
	diagServer   = "jack: events receive: HTTP server error\n"
	diagRollback = "jack: events receive: receipt log rollback failed; the log may end in an incomplete record\n"
	diagTorn     = "jack: events receive: dropped an incomplete last record of the receipt log\n"
)

type diagnostics struct {
	mu  sync.Mutex
	out io.Writer
}

func (d *diagnostics) line(text string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.out != nil {
		_, _ = io.WriteString(d.out, text)
	}
}

// serverErrors replaces each net/http log message by one fixed line.
type serverErrors struct{ diag *diagnostics }

func (s serverErrors) Write(p []byte) (int, error) {
	s.diag.line(diagServer)
	return len(p), nil
}

// openReceiptLog opens the existing log. It is written at explicit offsets
// under the exclusive state lock: with O_APPEND a file cannot be truncated on
// Windows, and a failed record could not be rolled back.
func openReceiptLog(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY, 0600)
}

// receiptLog is the log file; records are only added at its end.
type receiptLog interface {
	io.WriterAt
	io.Closer
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
	Sync() error
}

// receiptSink prints and then records one accepted delivery. Output is at least
// once: a delivery that was printed but not recorded is printed again.
type receiptSink struct {
	mu       sync.Mutex
	path     string
	log      receiptLog
	out      io.Writer
	diag     *diagnostics
	receipts map[string]bool
	limit    int64
	now      func() time.Time
	legacyAt int64 // time assumed for records that carry none
	broken   bool
	failed   chan struct{}
}

func newReceiptSink(path string, log receiptLog, out io.Writer, diag *diagnostics, receipts map[string]bool, written time.Time) *receiptSink {
	return &receiptSink{path: path, log: log, out: out, diag: diag, receipts: receipts, limit: stateLimit, now: time.Now, legacyAt: written.Unix(), failed: make(chan struct{})}
}

func (s *receiptSink) record(m webhook.ReceivedMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	refused := errors.New("enqueue failed")
	key := receiptKey(m.SubscriptionID, m.WebhookID)
	if s.broken {
		return refused
	}
	if s.receipts[key] {
		return nil
	}
	line, err := json.Marshal(receipt{SubscriptionID: m.SubscriptionID, WebhookID: m.WebhookID, Kind: m.Kind, AcceptedAt: s.now().Unix(), Message: m.Raw})
	if err != nil {
		return refused
	}
	line = append(line, '\n')
	var output []byte
	if m.Kind == "event" {
		output, err = json.Marshal(struct {
			SubscriptionID string          `json:"subscription_id"`
			Event          json.RawMessage `json:"event"`
		}{m.SubscriptionID, m.Raw})
		if err != nil {
			return refused
		}
		output = append(output, '\n')
	}
	// Room is made before printing: a full log must not print on every retry.
	size, ok := s.room(int64(len(line)))
	if !ok {
		return refused
	}
	if len(output) != 0 {
		if n, err := s.out.Write(output); err != nil || n != len(output) {
			s.fail()
			return refused
		}
		if f, ok := s.out.(interface{ Flush() }); ok {
			f.Flush()
		}
	}
	if n, err := s.log.WriteAt(line, size); err != nil || n != len(line) || s.log.Sync() != nil {
		if !s.rollback(size) {
			s.diag.line(diagRollback)
			s.fail()
		}
		return refused
	}
	s.receipts[key] = true
	return nil
}

// room returns the end of a log that can take need more bytes, compacting it
// first when necessary. The caller holds the lock.
func (s *receiptSink) room(need int64) (int64, bool) {
	info, err := s.log.Stat()
	if err != nil {
		return 0, false
	}
	if info.Size()+need <= s.limit {
		return info.Size(), true
	}
	data, err := storage.ReadPrivate(s.path, stateLimit)
	if err != nil {
		return 0, false
	}
	kept, dropped, err := compactReceipts(data, s.now().Unix(), s.legacyAt)
	if err != nil || int64(len(kept))+need > s.limit {
		return 0, false
	}
	// Windows cannot rename over an open file.
	_ = s.log.Close()
	replaced, replaceErr := storage.Replace(s.path, kept)
	log, err := openReceiptLog(s.path)
	if err != nil {
		s.fail()
		return 0, false
	}
	s.log = log
	if replaced {
		for _, key := range dropped {
			delete(s.receipts, key)
		}
	}
	if replaceErr != nil {
		if replaced {
			s.fail()
		}
		return 0, false
	}
	return int64(len(kept)), true
}

// compactReceipts keeps the IDs accepted within the retention window and one
// record of each terminated subscription, without message bodies.
func compactReceipts(data []byte, now, legacyAt int64) (kept []byte, dropped []string, err error) {
	terminated := make(map[string]bool)
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var item receipt
		if err := json.Unmarshal(line, &item); err != nil {
			return nil, nil, err
		}
		if item.AcceptedAt == 0 {
			item.AcceptedAt = legacyAt
		}
		tombstone := item.Kind == "terminated" && !terminated[item.SubscriptionID]
		if !tombstone && now-item.AcceptedAt > webhook.DedupRetention {
			dropped = append(dropped, receiptKey(item.SubscriptionID, item.WebhookID))
			continue
		}
		if tombstone {
			terminated[item.SubscriptionID] = true
		}
		item.Message = json.RawMessage("null")
		encoded, err := json.Marshal(item)
		if err != nil {
			return nil, nil, err
		}
		kept = append(append(kept, encoded...), '\n')
	}
	return kept, dropped, nil
}

// rollback removes a record that was not completed.
func (s *receiptSink) rollback(size int64) bool {
	return s.log.Truncate(size) == nil && s.log.Sync() == nil
}

// fail stops the command; the caller holds the lock.
func (s *receiptSink) fail() {
	if !s.broken {
		s.broken = true
		close(s.failed)
	}
}

// close ends all writes before the state lock is released.
func (s *receiptSink) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.broken = true
	_ = s.log.Close()
}

// recordStart begins every record the receiver writes.
const recordStart = `{"subscription_id":"`

// completeRecords leaves out the unfinished record a crash can leave at the end
// of the log. It was never acknowledged, so its sender delivers it again. Any
// other unterminated tail stays and is refused: the file may not be a log.
func completeRecords(data []byte) []byte {
	end := bytes.LastIndexByte(data, '\n') + 1
	tail := data[end:]
	if bytes.HasPrefix(tail, []byte(recordStart)) || bytes.HasPrefix([]byte(recordStart), tail) || len(bytes.Trim(tail, "\x00")) == 0 {
		return data[:end]
	}
	return data
}

func loadReceipts(data []byte) (map[string]bool, error) {
	loaded := make(map[string]bool)
	if len(data) > stateLimit {
		return nil, command.ErrConfig
	}
	if len(data) == 0 {
		return loaded, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, command.ErrConfig
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), stateLimit)
	for scanner.Scan() {
		line := scanner.Bytes()
		if _, err := wire.Object(line); err != nil {
			return nil, command.ErrConfig
		}
		var r receipt
		decoder := json.NewDecoder(strings.NewReader(string(line)))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&r) != nil || decoder.Decode(new(any)) != io.EOF || r.WebhookID == "" || !knownKind(r.Kind) || len(r.Message) == 0 || !json.Valid(r.Message) {
			return nil, command.ErrConfig
		}
		key := receiptKey(r.SubscriptionID, r.WebhookID)
		if loaded[key] {
			return nil, command.ErrConfig
		}
		loaded[key] = true
	}
	if scanner.Err() != nil {
		return nil, command.ErrConfig
	}
	return loaded, nil
}

func restoreReceiverState(data []byte) (accepted, terminated []string) {
	var records []receipt
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var item receipt
		_ = json.Unmarshal([]byte(line), &item) // loadReceipts has already validated every record.
		records = append(records, item)
	}
	seenIDs, seenTerminated := make(map[string]bool), make(map[string]bool)
	for _, item := range records {
		if !seenIDs[item.WebhookID] {
			accepted = append(accepted, item.WebhookID)
			seenIDs[item.WebhookID] = true
		}
		if item.Kind == "terminated" && !seenTerminated[item.SubscriptionID] {
			terminated = append(terminated, item.SubscriptionID)
			seenTerminated[item.SubscriptionID] = true
		}
	}
	return accepted, terminated
}

func receiptKey(_, webhookID string) string {
	return webhookID
}

// knownKind lists every kind the SDK receiver hands to Enqueue.
func knownKind(kind string) bool {
	return kind == "event" || kind == "gap" || kind == "terminated" || kind == "verification"
}
