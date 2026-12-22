package eventsreceiver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/wire"
	"github.com/PHPCraftdream/mcp-jack/webhook"
)

const stateLimit = 1 << 24

// A record is stamped before it is synced. One whose sync takes longer than
// syncAllowance seconds is refused, so keeping records that much longer keeps
// every ID for the full window after it was accepted.
const (
	syncAllowance = 60
	diskRetention = webhook.DedupRetention + syncAllowance
)

type receipt struct {
	SubscriptionID string          `json:"subscription_id"`
	WebhookID      string          `json:"webhook_id"`
	Kind           string          `json:"kind"`
	AcceptedAt     int64           `json:"accepted_at,omitempty"`
	Message        json.RawMessage `json:"message"`
}

// ErrOutput ends the command: an event could not be handed over, or the
// receipt log could not be restored or replaced safely.
var ErrOutput = errors.New("event output or receipt log failed")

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
	mu       sync.Mutex // one delivery at a time
	io       sync.Mutex // the log and the fields below; never held while printing
	path     string
	log      receiptLog
	out      io.Writer
	diag     *diagnostics
	receipts map[string]bool
	limit    int64
	now      func() time.Time
	legacyAt int64 // time assumed for records that carry none
	printing bool
	stopped  bool // no more writes: the state lock is about to be released
	broken   bool
	failed   chan struct{}
}

func newReceiptSink(path string, log receiptLog, out io.Writer, diag *diagnostics, receipts map[string]bool, written time.Time) *receiptSink {
	return &receiptSink{path: path, log: log, out: out, diag: diag, receipts: receipts, limit: stateLimit, now: time.Now, legacyAt: written.Unix(), failed: make(chan struct{})}
}

var errRefused = errors.New("enqueue failed")

func (s *receiptSink) record(m webhook.ReceivedMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := receiptKey(m.SubscriptionID, m.WebhookID)
	item := receipt{SubscriptionID: m.SubscriptionID, WebhookID: m.WebhookID, Kind: m.Kind, AcceptedAt: s.now().Unix(), Message: m.Raw}
	draft, err := json.Marshal(item)
	if err != nil {
		return errRefused
	}
	var output []byte
	if m.Kind == "event" {
		output, err = json.Marshal(struct {
			SubscriptionID string          `json:"subscription_id"`
			Event          json.RawMessage `json:"event"`
		}{m.SubscriptionID, m.Raw})
		if err != nil {
			return errRefused
		}
		output = append(output, '\n')
	}
	// Room is made before printing: a full log must not print on every retry.
	size, recorded, err := s.reserve(key, int64(len(draft))+1)
	if err != nil || recorded {
		return err
	}
	if len(output) != 0 && !s.print(output) {
		return errRefused
	}
	return s.append(key, item, size)
}

// reserve reports a recorded delivery, or returns where its record goes.
func (s *receiptSink) reserve(key string, need int64) (size int64, recorded bool, err error) {
	s.io.Lock()
	defer s.io.Unlock()
	if s.stopped || s.broken {
		return 0, false, errRefused
	}
	if s.receipts[key] {
		return 0, true, nil
	}
	size, ok := s.room(need)
	if !ok {
		return 0, false, errRefused
	}
	return size, false, nil
}

// print hands one event over. It can block for as long as the consumer does not
// read, so it does not hold the log.
func (s *receiptSink) print(output []byte) bool {
	s.io.Lock()
	stopped := s.stopped || s.broken
	s.printing = !stopped
	s.io.Unlock()
	if stopped {
		return false
	}
	n, err := s.out.Write(output)
	written := err == nil && n == len(output)
	if written {
		if f, ok := s.out.(interface{ Flush() }); ok {
			f.Flush()
		}
	}
	s.io.Lock()
	defer s.io.Unlock()
	s.printing = false
	if !written {
		s.fail()
	}
	return written
}

// append writes and syncs the record at the end of the log.
func (s *receiptSink) append(key string, item receipt, size int64) error {
	s.io.Lock()
	defer s.io.Unlock()
	if s.stopped || s.broken {
		return errRefused
	}
	// Retention counts from here, not from before the output.
	item.AcceptedAt = s.now().Unix()
	line, err := json.Marshal(item)
	if err != nil {
		return errRefused
	}
	line = append(line, '\n')
	if n, err := s.log.WriteAt(line, size); err != nil || n != len(line) || s.log.Sync() != nil || s.now().Unix()-item.AcceptedAt > syncAllowance {
		if !s.rollback(size) {
			s.diag.line(diagRollback)
			s.fail()
		}
		return errRefused
	}
	s.receipts[key] = true
	return nil
}

// room returns the end of a log that can take need more bytes, compacting it
// first when necessary. The caller holds io.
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
		item, err := parseRecord(line)
		if err != nil {
			return nil, nil, err
		}
		if item.AcceptedAt == 0 {
			item.AcceptedAt = legacyAt
		}
		tombstone := item.Kind == "terminated" && !terminated[item.SubscriptionID]
		if !tombstone && now-item.AcceptedAt > diskRetention {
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

// fail stops the command; the caller holds io.
func (s *receiptSink) fail() {
	if !s.broken {
		s.broken = true
		close(s.failed)
	}
}

// stop ends all log writes, waiting for one in progress but not for output. It
// fails when the output or the log failed, or an event is still being printed.
func (s *receiptSink) stop() error {
	s.io.Lock()
	defer s.io.Unlock()
	s.stopped = true
	if s.broken || s.printing {
		return ErrOutput
	}
	return nil
}

// close ends all writes before the state lock is released.
func (s *receiptSink) close() {
	_ = s.stop()
	s.io.Lock()
	defer s.io.Unlock()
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

// parseRecord reads one log line. The record's own members are checked
// strictly. The message is the sender's body and only has to be JSON syntax:
// whatever the SDK accepted (repeated names, any bytes in strings, full nesting
// depth) must load again.
func parseRecord(line []byte) (receipt, error) {
	var r receipt
	start, end, err := messageSpan(line)
	if err != nil {
		return r, err
	}
	members := slices.Concat(line[:start], []byte("null"), line[end:])
	if _, err := wire.Object(members); err != nil {
		return r, command.ErrConfig
	}
	decoder := json.NewDecoder(bytes.NewReader(members))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil || decoder.Decode(new(any)) != io.EOF {
		return r, command.ErrConfig
	}
	r.Message = line[start:end]
	return r, nil
}

// messageSpan locates the value of "message". Each value is scanned on its own,
// so the record adds nothing to the nesting depth of the body.
func messageSpan(line []byte) (start, end int, err error) {
	decoder := json.NewDecoder(bytes.NewReader(line))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return 0, 0, command.ErrConfig
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || decoder.Decode(&value) != nil {
			break
		}
		if strings.EqualFold(name, "message") {
			end = int(decoder.InputOffset())
			return end - len(value), end, nil
		}
	}
	return 0, 0, command.ErrConfig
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
	for _, line := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		r, err := parseRecord(line)
		if err != nil || r.WebhookID == "" || !knownKind(r.Kind) {
			return nil, command.ErrConfig
		}
		key := receiptKey(r.SubscriptionID, r.WebhookID)
		if loaded[key] {
			return nil, command.ErrConfig
		}
		loaded[key] = true
	}
	return loaded, nil
}

func restoreReceiverState(data []byte) (accepted, terminated []string) {
	var records []receipt
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		item, _ := parseRecord(line) // loadReceipts has already validated every record.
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
