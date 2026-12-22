package streamtest

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PHPCraftdream/mcp-jack/server/internal/modern"
	"github.com/PHPCraftdream/mcp-jack/server/internal/testfixture"
	"github.com/PHPCraftdream/mcp-jack/server/internal/transport"
)

// Only the end-of-stream budget uses this duration; the poll timer is shorter.
const endWriteBudget = 30 * time.Second

// hangGuard bounds waits that end on a condition.
const hangGuard = 2 * time.Minute

type budgetTimers struct {
	mu     sync.Mutex
	expire []func()
}

func (b *budgetTimers) after(d time.Duration, f func()) transport.StreamTimer {
	if d == endWriteBudget {
		b.mu.Lock()
		b.expire = append(b.expire, f)
		b.mu.Unlock()
	}
	return &controlledStreamTimer{callback: f}
}

func (b *budgetTimers) first(t *testing.T) func() {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.expire) == 0 {
		t.Fatal("the end write has no time limit")
	}
	return b.expire[0]
}

// endBlockingWriter blocks only the physical write of the end frame.
type endBlockingWriter struct {
	header      http.Header
	entered     chan struct{}
	unblocked   chan struct{}
	unblockOnce sync.Once
	// deaf ignores write deadlines, so nothing can interrupt the write.
	deaf bool
}

func newEndBlockingWriter(deaf bool) *endBlockingWriter {
	return &endBlockingWriter{header: http.Header{}, entered: make(chan struct{}), unblocked: make(chan struct{}), deaf: deaf}
}

func (w *endBlockingWriter) Header() http.Header { return w.header }
func (w *endBlockingWriter) WriteHeader(int)     {}
func (w *endBlockingWriter) Write(p []byte) (int, error) {
	if !bytes.Contains(p, []byte("event: jack-end")) {
		return len(p), nil
	}
	close(w.entered)
	<-w.unblocked
	return 0, io.ErrClosedPipe
}
func (w *endBlockingWriter) SetWriteDeadline(time.Time) error {
	if !w.deaf {
		w.unblock()
	}
	return nil
}
func (w *endBlockingWriter) unblock() { w.unblockOnce.Do(func() { close(w.unblocked) }) }

func releaseHandlerUnderTest(t *testing.T, streams *transport.StreamOptions, timers *budgetTimers, releases *atomic.Int32, next http.HandlerFunc) (http.Handler, func(id int, nonce byte) *http.Request) {
	t.Helper()
	key := testfixture.PrivateKey(t, "svc")
	clk := &clock{ts: testfixture.Now}
	config := transport.HandlerConfig{
		Verifier: fixtureVerifier(t, clk),
		ResponseKeys: responseKeysFunc(func(transport.ResponseKeyRequest) (transport.ResponseKeyAuthorization, error) {
			return transport.ResponseKeyAuthorization{Signer: fixedSigner{key: key}, Timestamp: testfixture.Now,
				Final: func() error { return nil }, Release: func() { releases.Add(1) }}, nil
		}),
		Profile: modern.ProfileModern,
		Streams: streams,
	}
	transport.SetStreamTimers(&config, timers.after)
	handler, err := transport.NewHandler(config, next)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return handler, func(id int, nonce byte) *http.Request {
		req, _ := signedPost(t, clk, testfixture.PrivateKey(t, "alice"), "/mcp", modernStreamBody(id), nonce, "s1")
		modernMirrors(req, "email.received")
		return req
	}
}

func awaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(hangGuard):
		t.Fatal("timed out waiting for " + what)
	}
}

func TestStreamBlockedEndWriteIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name string
		deaf bool
	}{{"interruptible writer", false}, {"writer ignoring deadlines", true}} {
		t.Run(tc.name, func(t *testing.T) {
			timers := &budgetTimers{}
			var releases atomic.Int32
			var requests atomic.Int32
			handler, request := releaseHandlerUnderTest(t, &transport.StreamOptions{MaxConcurrentStreams: 1}, timers, &releases,
				func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte(progressFrame))
				})
			writer := newEndBlockingWriter(tc.deaf)
			t.Cleanup(writer.unblock)
			first, done := request(31, 81), make(chan struct{})
			go func() { defer close(done); handler.ServeHTTP(writer, first) }()
			awaitSignal(t, writer.entered, "the end frame write")
			if releases.Load() != 0 {
				t.Fatal("the lease was released before the end frame resolved")
			}
			timers.first(t)()
			if got := releases.Load(); got != 1 {
				t.Fatalf("lease releases after the budget = %d, want 1", got)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, request(32, 82))
			if rec.Code != http.StatusOK || requests.Load() != 2 || !strings.Contains(rec.Body.String(), "jack-end") {
				t.Fatalf("second stream = %d %q, want an admitted stream", rec.Code, rec.Body.String())
			}
			writer.unblock()
			awaitSignal(t, done, "the first request")
			if got := releases.Load(); got != 2 {
				t.Fatalf("lease releases = %d, want one per stream", got)
			}
		})
	}
}

func TestStreamOversizeReleasesBeforeHandlerReturns(t *testing.T) {
	var releases, requests atomic.Int32
	written := make(chan struct{})
	cleanup := make(chan struct{})
	handler, request := releaseHandlerUnderTest(t, &transport.StreamOptions{MaxConcurrentStreams: 1, FrameMaxBytes: 1024},
		&budgetTimers{}, &releases, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			if requests.Add(1) == 1 {
				_, _ = w.Write([]byte("data: " + strings.Repeat("x", 2048) + "\n\n"))
				close(written)
				<-cleanup // still cleaning up after the stream ended
			}
		})
	finish := sync.OnceFunc(func() { close(cleanup) })
	t.Cleanup(finish)
	rec := httptest.NewRecorder()
	first, done := request(33, 83), make(chan struct{})
	go func() { defer close(done); handler.ServeHTTP(rec, first) }()
	awaitSignal(t, written, "the oversize write")
	if body := rec.Body.String(); !strings.Contains(body, "stream_frame_too_large") || !strings.Contains(body, "jack-end") {
		t.Fatalf("body = %q, want the signal and the end frame", body)
	}
	if got := releases.Load(); got != 1 {
		t.Fatalf("lease releases while the handler runs = %d, want 1", got)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, request(34, 84))
	if second.Code != http.StatusOK {
		t.Fatalf("second stream status = %d, want 200", second.Code)
	}
	finish()
	awaitSignal(t, done, "the first request")
	if got := releases.Load(); got != 2 {
		t.Fatalf("lease releases = %d, want one per stream", got)
	}
}
