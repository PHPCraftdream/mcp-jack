package rotationserver_test

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	clientstream "github.com/PHPCraftdream/mcp-jack/client/stream"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/rotation"
	"github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/server/internal/modern"
	rotationserver "github.com/PHPCraftdream/mcp-jack/server/rotation"
)

type testSigner struct{ key ed25519.PrivateKey }

func makeSigner(seed byte) testSigner {
	return testSigner{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))}
}
func (key testSigner) PublicKey() []byte { return key.key.Public().(ed25519.PublicKey) }
func (key testSigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(key.key, message), nil
}

type fixture struct {
	store     *durable.ServerStore
	now       *atomic.Int64
	keys      []testSigner
	inventory []rotationserver.Key
}

func setup(t *testing.T) fixture {
	t.Helper()
	return setupWithClock(t, nil)
}

func setupWithClock(t *testing.T, wrap func(func() int64) func() int64) fixture {
	t.Helper()
	return setupWithEndpoint(t, "https://public.invalid/mcp", wrap)
}

func setupWithEndpoint(t *testing.T, endpoint string, wrap func(func() int64) func() int64) fixture {
	t.Helper()
	keys := []testSigner{makeSigner(31), makeSigner(32), makeSigner(33)}
	checkpoint := rotation.Checkpoint{Hash: "-", KID: jack.KeyID(keys[0].PublicKey())}
	copy(checkpoint.PublicKey[:], keys[0].PublicKey())
	now := &atomic.Int64{}
	now.Store(1000)
	source := now.Load
	if wrap != nil {
		source = wrap(source)
	}
	directory := privateDirectory(t)
	options := durable.ServerOptions{TrustOptions: durable.TrustOptions{Binding: rotation.Binding{Endpoint: endpoint, Audience: "provider-test"}, Window: 30, Checkpoint: checkpoint, Now: source}, AnchorReference: "anchor"}
	path := filepath.Join(directory, "server.db")
	if err := durable.InitializeServerUnused(path, options); err != nil {
		t.Fatal(err)
	}
	store, err := durable.OpenServer(path, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return fixture{store: store, now: now, keys: keys, inventory: []rotationserver.Key{{Reference: "anchor", Signer: keys[0]}, {Reference: "next", Signer: keys[1]}, {Reference: "tail", Signer: keys[2]}}}
}

func publish(t *testing.T, f fixture, index int) rotation.Record {
	t.Helper()
	previous, _, err := f.store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	clock, err := f.store.CheckSnapshotClock(previous)
	if err != nil {
		// Context for the next occurrence: which state the snapshot and the clock were in.
		t.Fatalf("publish %d: CheckSnapshotClock: %v (now=%d, revision=%d, records=%d, clock=%+v)", index, err, f.now.Load(), previous.Public.Revision, len(previous.Public.Records), previous.Public.Clock)
	}
	checkpoint := previous.Public.Checkpoint
	if len(previous.Public.Records) != 0 {
		last, err := rotation.VerifyChain([][]byte{[]byte(previous.Public.Records[0])}, previous.Public.Binding, checkpoint, nil)
		if err != nil || len(previous.Public.Records) != 1 {
			t.Fatal("fixture supports two publications")
		}
		value := last[0]
		checkpoint = rotation.Checkpoint{Ordinal: value.Ordinal, Hash: value.Hash, KID: value.NewKID, PublicKey: value.PublicKey, PublishedAt: value.PublishedAt}
	}
	record, err := rotation.CreateRecord(previous.Public.Binding, checkpoint, f.keys[index-1], f.keys[index], clock.HighWater)
	if err != nil {
		t.Fatal(err)
	}
	desired := previous
	desired.Public.Records = append(append([]string{}, previous.Public.Records...), record.Wire)
	desired.Public.Keys = append([]rotation.TrustKey{}, previous.Public.Keys...)
	cutoff := record.ActivatesAt
	desired.Public.Keys[len(desired.Public.Keys)-1].KnownCutoff = &cutoff
	desired.Public.Keys = append(desired.Public.Keys, rotation.TrustKey{Ordinal: record.Ordinal, KID: record.NewKID, PublicKey: record.PublicKey, NotBefore: record.ActivatesAt})
	desired.Public.Revision++
	desired.Public.Clock = clock
	desired.Public.Head = rotation.ResultCursor{Ordinal: record.Ordinal, Hash: record.Hash}
	desired.SignerReferences = append(append([]rotation.SignerReference{}, previous.SignerReferences...), rotation.SignerReference{KID: record.NewKID, Reference: f.inventory[index].Reference})
	if err := f.store.CompareAndSwap(previous, desired, clock); err != nil {
		t.Fatal(err)
	}
	return record
}

type signingHook struct {
	testSigner
	onSign func()
}

func (key signingHook) Sign(message []byte) ([]byte, error) {
	if key.onSign != nil {
		key.onSign()
	}
	return key.testSigner.Sign(message)
}

// privateDirectory returns a fresh temporary directory. Linux enforces its
// private-file profile; other targets use the temporary directory directly.
func privateDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if runtime.GOOS != "linux" {
		return directory
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(resolved, 0700); err != nil {
		t.Fatal(err)
	}
	return resolved
}

const streamRequestBody = `{"jsonrpc":"2.0","id":1,"method":"events/stream","params":{"name":"email.received","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`

func rotationStreamHandler(t *testing.T, f fixture, provider *rotationserver.Provider, inner http.Handler) http.Handler {
	t.Helper()
	caller := makeSigner(35)
	kid := jack.KeyID(caller.PublicKey())
	state := server.NewMemoryState()
	if err := state.Update(func(edit *server.StateEdit) error {
		edit.PutKey(server.RegistryEntry{Kid: kid, PublicKey: jack.EncodeBase64URL(caller.PublicKey()), Name: "caller"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	verifier, err := server.NewVerifier(server.Config{Aud: "provider-test", State: state, Nonces: server.NewNonceStore(), Now: f.now.Load})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := server.NewHandler(server.HandlerConfig{Verifier: verifier, ResponseKeys: provider, Profile: modern.ProfileModern}, inner)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func rotationStreamRequest(t *testing.T, nonceByte byte) (*http.Request, string) {
	t.Helper()
	caller := makeSigner(35)
	kid := jack.KeyID(caller.PublicKey())
	nonce := jack.EncodeBase64URL(bytes.Repeat([]byte{nonceByte}, 16))
	auth := jack.RequestAuth{Kid: kid, TS: 1000, Nonce: nonce}
	auth.Sig = jack.EncodeBase64URL(ed25519.Sign(caller.key, []byte(jack.RequestSigningString("POST", "/mcp", "provider-test", kid, 1000, nonce, []byte(streamRequestBody)))))
	request := httptest.NewRequest("POST", "/mcp", strings.NewReader(streamRequestBody))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Jack-Auth", jack.FormatRequestAuth(auth))
	request.Header.Set("Jack-Accept", "s1")
	request.Header.Set("MCP-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "events/stream")
	request.Header.Set("Mcp-Name", "email.received")
	return request, auth.Sig
}

func rotationStreamTimestamps(body []byte) []int64 {
	matches := regexp.MustCompile(`,ts=([0-9]+)`).FindAllStringSubmatch(string(body), -1)
	timestamps := make([]int64, 0, len(matches))
	for _, match := range matches {
		var timestamp int64
		for _, digit := range match[1] {
			timestamp = timestamp*10 + int64(digit-'0')
		}
		timestamps = append(timestamps, timestamp)
	}
	return timestamps
}

func assertRotationStreamTimestamps(t *testing.T, body []byte, min, max int64) {
	t.Helper()
	timestamps := rotationStreamTimestamps(body)
	if len(timestamps) == 0 {
		t.Fatal("stream has no timestamps")
	}
	for index, timestamp := range timestamps {
		if timestamp < min || timestamp > max {
			t.Fatalf("stream timestamp[%d]=%d outside [%d,%d]", index, timestamp, min, max)
		}
		if index > 0 && timestamp < timestamps[index-1] {
			t.Fatalf("stream timestamps decreased: %v", timestamps)
		}
	}
}

func rotationStreamHeaders(header http.Header) []clientstream.Header {
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	sort.Strings(names)
	var headers []clientstream.Header
	for _, name := range names {
		for _, value := range header[name] {
			headers = append(headers, clientstream.Header{Name: name, Value: value})
		}
	}
	return headers
}

// releaseOnCleanup returns an idempotent release of a held stream handler and
// also runs it on cleanup, so a failed test never leaves the handler holding
// the serving lease that the store Close waits for.
func releaseOnCleanup(t *testing.T, held chan struct{}) func() {
	t.Helper()
	var once sync.Once
	release := func() { once.Do(func() { close(held) }) }
	t.Cleanup(release)
	return release
}

type requestSigner struct{ testSigner }

func (key requestSigner) KID() string { return jack.KeyID(key.PublicKey()) }

type handlerSlot struct{ handler http.Handler }
type capturedRequest struct {
	body   []byte
	auth   []string
	target string
}

func integrationDirectory(t *testing.T) string {
	t.Helper()
	return privateDirectory(t)
}
