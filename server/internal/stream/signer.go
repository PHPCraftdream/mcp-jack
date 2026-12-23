package stream

import (
	"errors"
	"io"
	"sync"
	"time"
	"unicode/utf8"

	jack "github.com/PHPCraftdream/mcp-jack"
)

var (
	// ErrClosed is returned by Write once the stream ended.
	ErrClosed = errors.New("stream: the signed stream is already closed")
	// ErrKeyRetired reports a key at or past its successor activation (5.1).
	ErrKeyRetired = errors.New("stream: the signing key is at or past its successor activation")
	// ErrHandlerData reports a handler data value a signed frame cannot carry.
	ErrHandlerData = errors.New("stream: handler data value is not valid UTF-8")
)

// cutoffGuardSeconds is the lead the stream keeps before the successor
// activation, so the end frame still carries a legal timestamp (5.1).
const cutoffGuardSeconds int64 = 1

// SessionConfig gathers everything one signed stream needs.
type SessionConfig struct {
	Options    Options
	Key        Key
	RequestSig string
	SID        string
	// Now samples the wall clock in Unix seconds; nil means time.Now.
	Now func() int64
	// Cutoff returns the successor activation known for the key right now
	// (5.1). It is consulted before every frame, so a successor announced
	// while the stream is open is honoured. Nil means only Key.Cutoff applies.
	Cutoff func() (int64, bool)
	// Flush, when set, is called after every frame.
	Flush func()
	// Seal, when set, turns the data value of every message frame into its
	// wire value before it is signed (encrypted streams).
	Seal func(seq uint64, data string) string
	Stop func()
	// Interrupt asks the transport to unblock a writer when Timeout wins.
	Interrupt func()
	// Final authorizes the key immediately before the end frame.
	Final func() error
	// Deadline, when set, bounds the opening and the terminal writes: it calls
	// expire once the transport's budget is spent, unless stop is called first.
	Deadline func(expire func()) (stop func())
	// Done, when set, runs once when Session.Done resolves. It may run with the
	// session's writer held, so it must not call back into the Session.
	Done func()
}

// Session is one signed response stream: the open header of 2.1-2.5 and the
// frame chain of 2.6-2.16, written as the handler produces events. All methods
// are safe for concurrent use: the duration timer may end a stream while the
// handler goroutine writes it.
type Session struct {
	// mu guards the chain state; parserMu serializes parser access and end-of-stream
	// against handler writes; writeMu serializes writes to w.
	mu       sync.Mutex
	parserMu sync.Mutex
	writeMu  sync.Mutex

	w         io.Writer
	flush     func()
	seal      func(uint64, string) string
	stop      func()
	interrupt func()
	stopOnce  sync.Once
	key       Key
	opts      Options

	requestSig string
	sid        string
	openSig    string
	openTS     int64
	now        func() int64
	cutoffFn   func() (int64, bool)
	final      func() error
	finalOnce  sync.Once
	finalErr   error

	parser splitter
	seq    uint64
	prev   string
	lastTS int64
	haveTS bool

	lastMessage string
	frames      int
	closed      bool
	stopping    bool
	done        chan struct{}
	doneOnce    sync.Once
	onDone      func()

	// deadlineMu guards the write deadlines and keeps expire from touching the
	// writer once done is closed.
	deadlineMu   sync.Mutex
	deadline     func(func()) func()
	stopDeadline func()
}

// OpenSession signs the open header and returns the session. The caller writes
// the 200 status, Content-Type, X-Accel-Buffering and exactly one Jack-Auth
// header carrying HeaderValue before handing body bytes to Write.
func OpenSession(w io.Writer, cfg SessionConfig) (*Session, error) {
	key := cfg.Key
	if w == nil {
		return nil, errors.New("stream: writer is nil")
	}
	if len(key.PublicKey) != 32 {
		return nil, errors.New("stream: key public key must be 32 bytes")
	}
	if key.Sign == nil {
		return nil, errors.New("stream: key signer is nil")
	}
	if key.Kid == "" {
		return nil, errors.New("stream: key id is empty")
	}
	if cfg.RequestSig == "" {
		return nil, errors.New("stream: request signature is empty")
	}
	if _, err := jack.DecodeBase64URLFixed(cfg.SID, 16); err != nil { // 2.4
		return nil, errors.New("stream: sid is not a canonical 16-byte base64url value")
	}
	now := cfg.Now
	if now == nil {
		now = func() int64 { return time.Now().Unix() }
	}
	// The transport passes normalized options; this only fills gaps.
	opts := cfg.Options.Normalize(0)

	openTS := now()
	if cutoff, known := lowestCutoff(key.Cutoff, cfg.Cutoff); known && openTS >= cutoff {
		return nil, ErrKeyRetired // 5.1
	}
	signing := OpenSigningString(200, cfg.RequestSig, key.Kid, openTS, cfg.SID) // 2.5
	raw, err := key.Sign([]byte(signing))
	if err != nil {
		return nil, err
	}
	if len(raw) != 64 {
		return nil, errors.New("stream: key did not return a 64-byte signature")
	}
	// 3.1: never sign with a key whose public identity disagrees.
	if !jack.Verify(key.PublicKey, []byte(signing), raw) {
		return nil, errors.New("stream: open signature does not verify under the key")
	}
	s := &Session{
		w:          w,
		flush:      cfg.Flush,
		seal:       cfg.Seal,
		stop:       cfg.Stop,
		interrupt:  cfg.Interrupt,
		key:        key,
		opts:       opts,
		requestSig: cfg.RequestSig,
		sid:        cfg.SID,
		openSig:    jack.EncodeBase64URL(raw),
		openTS:     openTS,
		now:        now,
		cutoffFn:   cfg.Cutoff,
		final:      cfg.Final,
		done:       make(chan struct{}),
		onDone:     cfg.Done,
		deadline:   cfg.Deadline,
	}
	s.prev = s.openSig
	s.seq = 0
	return s, nil
}

// lowestCutoff returns the lowest successor activation known from the key and
// from the live source (5.1).
func lowestCutoff(keyCutoff *int64, live func() (int64, bool)) (int64, bool) {
	cutoff, known := int64(0), false
	if keyCutoff != nil {
		cutoff, known = *keyCutoff, true
	}
	if live != nil {
		if a, ok := live(); ok && (!known || a < cutoff) {
			cutoff, known = a, true
		}
	}
	return cutoff, known
}

// HeaderValue is the 2.1 Jack-Auth value of the open header.
func (s *Session) HeaderValue() string {
	return FormatOpenValue(s.key.Kid, s.openTS, s.sid, s.openSig)
}

// OpenTimestamp is the ts of the open header, in Unix seconds.
func (s *Session) OpenTimestamp() int64 { return s.openTS }

// Write forwards handler bytes: every completed event becomes one signed
// message frame. The returned error tells the handler to stop; the stream has
// then been closed with its end frame.
func (s *Session) Write(p []byte) (int, error) {
	s.mu.Lock()
	if s.closed || s.stopping {
		s.mu.Unlock()
		return 0, ErrClosed
	}
	if cutoff, known := s.cutoffLocked(); known && s.now() >= cutoff-cutoffGuardSeconds {
		s.stopping = true
		s.mu.Unlock()
		s.armDeadline()
		s.stopLocked()
		s.writeMu.Lock()
		s.endHeld()
		s.writeMu.Unlock()
		return 0, ErrClosed
	}
	s.mu.Unlock()
	s.parserMu.Lock()
	defer s.parserMu.Unlock()
	s.mu.Lock()
	if s.closed || s.stopping {
		s.mu.Unlock()
		return 0, ErrClosed
	}
	if cutoff, known := s.cutoffLocked(); known && s.now() >= cutoff-cutoffGuardSeconds {
		s.stopping = true
		s.mu.Unlock()
		s.armDeadline()
		s.stopLocked()
		s.writeMu.Lock()
		s.endHeld()
		s.writeMu.Unlock()
		return 0, ErrClosed
	}
	s.mu.Unlock()
	if err := s.parser.feed(p, s.opts.FrameMaxBytes, s.emit); errors.Is(err, errEventTooLarge) {
		// 2.17, 2.18 and 3.2: the splitter already discarded the event. Mark
		// stopping before waiting for the wire, then emit only the signal/end.
		s.mu.Lock()
		if s.closed || s.stopping {
			s.mu.Unlock()
			return 0, ErrClosed
		}
		s.stopping = true
		s.mu.Unlock()
		s.armDeadline()
		s.stopLocked()
		s.writeMu.Lock()
		signalErr := s.writeFrameHeld(MessageEvent, SignalValue(SignalFrameTooLarge, s.opts.FrameMaxBytes))
		if signalErr == nil {
			_ = s.endHeld()
		}
		s.writeMu.Unlock()
		if signalErr != nil {
			return 0, signalErr
		}
		return 0, ErrClosed
	} else if err != nil {
		return 0, err
	}
	return len(p), nil
}

// emit signs one completed handler event as one message frame.
func (s *Session) emit(data string) error {
	s.mu.Lock()
	if s.closed || s.stopping {
		s.mu.Unlock()
		return ErrClosed
	}
	if data == "" {
		s.mu.Unlock()
		return nil
	}
	if int64(len(data)) > s.opts.FrameMaxBytes {
		s.mu.Unlock()
		s.mu.Lock()
		s.stopping = true
		s.mu.Unlock()
		s.armDeadline()
		s.stopLocked()
		s.writeMu.Lock()
		err := s.writeFrameHeld(MessageEvent, SignalValue(SignalFrameTooLarge, s.opts.FrameMaxBytes))
		if err == nil {
			_ = s.endHeld()
		}
		s.writeMu.Unlock()
		if err != nil {
			return err
		}
		return ErrClosed
	}
	if !utf8.ValidString(data) {
		s.mu.Unlock()
		s.mu.Lock()
		s.stopping = true
		s.mu.Unlock()
		s.armDeadline()
		s.stopLocked()
		s.writeMu.Lock()
		s.endHeld()
		s.writeMu.Unlock()
		return ErrHandlerData
	}
	s.mu.Unlock()
	if err := s.writeFrame(MessageEvent, data); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastMessage = data
	s.mu.Unlock()
	return nil
}

// writeFrame signs and writes one frame with the write lock taken here.
func (s *Session) writeFrame(kind, data string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.writeFrameHeld(kind, data)
}

// writeFrameHeld signs and writes one frame of the chain (2.15); the caller
// holds writeMu. The chain state is committed only once the frame reached the
// writer, so a blocking write never holds mu.
func (s *Session) writeFrameHeld(kind, data string) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	ts, ok := s.frameTSLocked(kind == EndEvent)
	s.mu.Unlock()
	if !ok {
		return s.failFrame(ErrKeyRetired)
	}
	seq, prev := s.seq, s.prev
	if s.seal != nil && kind == MessageEvent {
		data = s.seal(seq, data)
	}

	signing := FrameSigningString(s.sid, seq, ts, prev, DataHash([]byte(data)))
	raw, err := s.key.Sign([]byte(signing))
	if err != nil {
		return s.failFrame(err)
	}
	if len(raw) != 64 {
		return s.failFrame(errors.New("stream: key did not return a 64-byte signature"))
	}
	if !jack.Verify(s.key.PublicKey, []byte(signing), raw) {
		return s.failFrame(errors.New("stream: frame signature does not verify under the key"))
	}
	sig := jack.EncodeBase64URL(raw)
	if _, err := s.w.Write(EncodeFrame(kind, data, seq, ts, sig)); err != nil {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.stopLocked()
		s.runFinal()
		s.complete()
		return err
	}
	if s.flush != nil {
		s.flush()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.prev = sig
	s.lastTS = ts
	s.haveTS = true
	s.seq++
	s.frames++
	return nil
}

func (s *Session) failFrame(err error) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stopLocked()
	s.runFinal()
	s.complete()
	return err
}

// frameTSLocked returns the timestamp of the next frame: fresh, never below
// the previous frame (2.16), never at or past the cutoff (5.1) and never close
// enough to it that the end frame could miss its own legal timestamp.
func (s *Session) frameTSLocked(end bool) (int64, bool) {
	now := s.now()
	cutoff, known := s.cutoffLocked()
	if known && !end && now >= cutoff-cutoffGuardSeconds {
		return 0, false
	}
	ts := now
	if ts < s.openTS {
		ts = s.openTS
	}
	if s.haveTS && ts < s.lastTS {
		ts = s.lastTS
	}
	if known && ts >= cutoff {
		if end {
			ts = cutoff - 1
		}
		if ts >= cutoff || ts < s.openTS || (s.haveTS && ts < s.lastTS) {
			return 0, false
		}
	}
	if s.haveTS && ts < s.lastTS {
		return 0, false
	}
	return ts, true
}

// cutoffLocked returns the lowest successor activation known right now (5.1).
func (s *Session) cutoffLocked() (int64, bool) {
	return lowestCutoff(s.key.Cutoff, s.cutoffFn)
}

// endHeld writes the end frame once and closes the stream (2.16); the caller
// holds writeMu. The end frame is always attempted, even before any message
// frame, so the stream carries the close 5.1 requires.
func (s *Session) endHeld() (result error) {
	defer s.complete()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	s.mu.Unlock()
	if err := s.runFinal(); err != nil {
		s.Abort()
		return err
	}
	if err := s.writeFrameHeld(EndEvent, ""); err != nil {
		s.Abort()
		return err
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stopLocked()
	return nil
}

func (s *Session) runFinal() error {
	s.finalOnce.Do(func() {
		if s.final != nil {
			s.finalErr = callFinal(s.final)
		}
	})
	return s.finalErr
}

func callFinal(final func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("stream: final authorization panicked")
		}
	}()
	return final()
}

func (s *Session) complete() {
	// The lease may only be released after the final gate ran (runFinal waits
	// for a run already in progress).
	s.runFinal()
	s.doneOnce.Do(func() {
		s.deadlineMu.Lock()
		close(s.done)
		stop := s.stopDeadline
		s.deadlineMu.Unlock()
		if stop != nil {
			stop()
		}
		if s.onDone != nil {
			s.onDone()
		}
	})
}

// armDeadline starts the terminal-write budget, once.
func (s *Session) armDeadline() {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	if s.deadline == nil || s.stopDeadline != nil {
		return
	}
	select {
	case <-s.done:
	default:
		s.stopDeadline = s.deadline(s.expire)
	}
}

// WriteOpen runs the transport's write of the open header under the write
// budget. It is called once, before the first frame.
func (s *Session) WriteOpen(write func()) {
	if s.deadline == nil {
		write()
		return
	}
	written := false // guarded by deadlineMu: a late expiry must not fire
	stop := s.deadline(func() { s.resolve(&written) })
	defer func() {
		s.deadlineMu.Lock()
		written = true
		s.deadlineMu.Unlock()
		stop()
	}()
	write()
}

// Disconnect resolves the session of a client that went away, interrupting a
// write still in progress.
func (s *Session) Disconnect() { s.expire() }

// expire interrupts a write that outlived its budget and resolves the session,
// so its resources are released even if the write never returns.
func (s *Session) expire() { s.resolve(new(bool)) }

// resolve interrupts the writer and aborts, unless the session is done or
// *settled says the guarded write already returned.
func (s *Session) resolve(settled *bool) {
	s.deadlineMu.Lock()
	if *settled {
		s.deadlineMu.Unlock()
		return
	}
	select {
	case <-s.done:
		s.deadlineMu.Unlock()
		return
	default:
	}
	if s.interrupt != nil {
		s.interrupt()
	}
	s.deadlineMu.Unlock()
	s.Abort()
}

// WaitWriter returns once no frame write or deadline interrupt is using the
// writer. Call it after Done, before giving the writer back to its owner.
func (s *Session) WaitWriter() {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
}

// stopLocked cancels the handler request context at most once.
func (s *Session) stopLocked() {
	s.stopOnce.Do(func() {
		if s.stop != nil {
			s.stop()
		}
	})
}

// Abort closes the session without writing more frames, for a failed final
// authorization gate or an unusable connection.
func (s *Session) Abort() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stopLocked()
	s.runFinal()
	s.complete()
}

// Close ends the stream the handler finished: it writes the end frame unless
// the stream already ended.
func (s *Session) Close() (result error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.Abort()
			result = errors.New("stream: close panicked")
		}
	}()
	s.mu.Lock()
	if s.closed {
		done := s.done
		s.mu.Unlock()
		<-done
		return nil
	}
	if s.stopping {
		done := s.done
		s.mu.Unlock()
		<-done
		return nil
	}
	s.stopping = true
	s.mu.Unlock()
	s.armDeadline()
	s.parserMu.Lock()
	defer s.parserMu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.endHeld()
}

// Timeout ends a stream that reached its maximum duration or its key cutoff:
// it writes the final response of the opening request when final returns a
// non-empty data value, then the end frame. final may be nil.
func (s *Session) Timeout(final func(lastMessage string) string) (result error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	if s.stopping {
		// Close may be waiting for a handler write while holding the terminal
		// transition. A timeout must still interrupt that write; otherwise the
		// timer cannot release the identity lease. Abort is idempotent and
		// runFinal is guarded, so it is safe alongside Close's eventual end.
		s.mu.Unlock()
		s.stopLocked()
		s.expire()
		return nil
	}
	s.stopping = true
	s.mu.Unlock()
	s.armDeadline()
	defer func() {
		if recovered := recover(); recovered != nil {
			s.Abort()
			result = errors.New("stream: timeout panicked")
		}
	}()
	s.stopLocked()
	if !s.parserMu.TryLock() {
		if s.interrupt != nil {
			s.interrupt()
		}
		s.Abort()
		return nil
	}
	defer s.parserMu.Unlock()
	s.mu.Lock()
	last := s.lastMessage
	guardBlocked := false
	if cutoff, known := s.cutoffLocked(); known && s.now() >= cutoff-cutoffGuardSeconds {
		guardBlocked = true
	}
	s.mu.Unlock()
	if !s.writeMu.TryLock() {
		if s.interrupt != nil {
			s.interrupt()
		}
		s.Abort()
		return nil
	}
	defer s.writeMu.Unlock()
	if final != nil && !guardBlocked {
		if data := final(last); data != "" && data != last {
			if err := s.writeFrameHeld(MessageEvent, data); err != nil {
				s.Abort()
				return err
			}
		}
	}
	return s.endHeld()
}

// Done returns a channel closed when terminal frame writing or an interrupted
// terminal attempt has resolved.
func (s *Session) Done() <-chan struct{} { return s.done }

// Terminating reports whether a terminal action is underway or complete.
func (s *Session) Terminating() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed || s.stopping
}

// Closed reports whether the stream already ended.
func (s *Session) Closed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Frames returns the number of frames written, the end frame included.
func (s *Session) Frames() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frames
}
