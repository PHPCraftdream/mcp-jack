// Package receiver verifies and dispatches webhook deliveries in profile order.
package receiver

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PHPCraftdream/mcp-jack/webhook/internal/card"
	"github.com/PHPCraftdream/mcp-jack/webhook/internal/dsig"
	"github.com/PHPCraftdream/mcp-jack/webhook/internal/secret"
	"github.com/PHPCraftdream/mcp-jack/webhook/internal/wire"
)

// Secret is a raw HMAC key and its binding. An empty SubscriptionID is pending.
type Secret struct {
	Key            []byte
	SubscriptionID string
	CallbackURL    string
}

// JackConfig enables w1 verification with the given audience and callback URLs.
// A zero Window uses the profile default.
type JackConfig struct {
	Aud          string
	Window       int64
	CallbackURLs map[string]string
}

// WebhookKeyCheck optionally requires agreement between the card and the tool.
type WebhookKeyCheck struct {
	Required   bool
	ToolResult json.RawMessage
}

// EnqueueFunc must durably store a message before returning nil. It runs for
// verification envelopes too, with no receiver lock held: calls for different
// webhook ids may run at once, so it must be safe for concurrent use. It never
// runs twice at once for one id. It must not call back into that receiver.
type EnqueueFunc func(Message) error

// Config configures the receiver. Zero limits use the profile defaults, a nil
// Jack disables w1, and a nil Keys provides no verification keys. Enqueue is required.
//
// New refuses limits weaker than spec 06: Window is 1 to 300 seconds, MaxBody
// 1 to 262144 bytes, DedupRetention at least 1200 seconds. A Window under 300 is
// local policy: it can refuse deliveries the profile allows.
type Config struct {
	Window, MaxBody, DedupRetention  int64
	EnforceServerIdentity            bool
	MCPServerKID, MCPServerPublicKey string
	Keys                             card.Source
	Secrets                          []Secret
	Routed                           []string
	Jack                             *JackConfig
	WebhookKey                       WebhookKeyCheck
	Enqueue                          EnqueueFunc
	// Clock measures the time from the start of Handle to the successful
	// enqueue, waiting included, so retention counts from acceptance:
	// Delivery.Now plus that duration. Sample Delivery.Now right before Handle.
	// Nil means time.Now.
	Clock func() time.Time
	// PreviouslyAccepted seeds authenticated duplicate detection from durable
	// receipts. These IDs are acknowledged as duplicates after verification.
	PreviouslyAccepted []string
	// PreviouslyTerminated restores subscriptions terminated by durable receipts.
	PreviouslyTerminated []string
}

// Delivery holds the raw request and the current time in Unix seconds. Each
// header pair contributes one value, even when that value is the empty string.
type Delivery struct {
	Now     int64
	Headers [][2]string
	Body    []byte
}

// Message is the verified message passed to Enqueue.
type Message struct {
	SubscriptionID, WebhookID, Kind, Type, Challenge string
	Cursor                                           *string
	Raw                                              json.RawMessage
}

// Result holds the response and any forwarded message. Recorded reports
// whether this call recorded a webhook id, not whether it was seen previously.
type Result struct {
	Status    int
	Code      string
	Body      []byte
	Delivered []json.RawMessage
	Recorded  bool
}

// Receiver holds the in-memory state of one receiver. Construct it with New.
type Receiver struct {
	mu         sync.Mutex
	cfg        Config
	serverKID  string
	routed     map[string]struct{}
	terminated map[string]struct{}
	accepted   map[string]int64
	sweptAt    int64
	persisted  map[string]struct{}
	// The ids being enqueued, and whether one of them may bind a pending
	// secret. settled is signalled when an enqueue ends.
	inFlight map[string]struct{}
	binding  bool
	settled  sync.Cond
}

// maxJackWindow is the longest w1 window of R4.4, in seconds.
const maxJackWindow = 120

// sweepSeconds is the least time between two sweeps of expired accepted IDs, so
// the table follows one retention window and not the process lifetime.
const sweepSeconds = 60

// New initializes a receiver and copies mutable configuration, retaining the
// live key source. Secrets must supply raw key bytes, not a whsec_ string or a
// nil key.
func New(cfg Config) (*Receiver, error) {
	if cfg.Enqueue == nil {
		return nil, errors.New("receiver: Config.Enqueue is required")
	}
	if cfg.Keys == nil {
		cfg.Keys = card.Static{}
	}
	cfg.Window = defaultIfZero(cfg.Window, wire.DefaultWindowSeconds)
	cfg.MaxBody = defaultIfZero(cfg.MaxBody, wire.MaxBodyBytes)
	cfg.DedupRetention = defaultIfZero(cfg.DedupRetention, wire.DedupRetentionSeconds)
	if cfg.Window < 1 || cfg.Window > wire.DefaultWindowSeconds {
		return nil, errors.New("receiver: the window must be 1 to 300 seconds")
	}
	if cfg.MaxBody < 1 || cfg.MaxBody > wire.MaxBodyBytes {
		return nil, errors.New("receiver: the body limit must be 1 to 262144 bytes")
	}
	if cfg.DedupRetention < wire.DedupRetentionSeconds {
		return nil, errors.New("receiver: the dedup retention must be at least 1200 seconds")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Jack != nil {
		jack := *cfg.Jack
		jack.Window = defaultIfZero(jack.Window, wire.DefaultJackWindowSeconds)
		if jack.Window < 1 || jack.Window > maxJackWindow {
			return nil, errors.New("receiver: the jack window must be 1 to 120 seconds")
		}
		jack.CallbackURLs = maps.Clone(jack.CallbackURLs)
		cfg.Jack = &jack
	}
	cfg.WebhookKey.ToolResult = bytes.Clone(cfg.WebhookKey.ToolResult)
	secrets := make([]Secret, len(cfg.Secrets))
	for i, entry := range cfg.Secrets {
		if entry.Key == nil {
			return nil, errors.New("receiver: secret must supply raw key bytes")
		}
		if !secret.LengthOK(entry.Key) {
			return nil, errors.New("receiver: secret must be 24 to 64 bytes long")
		}
		entry.Key = bytes.Clone(entry.Key)
		secrets[i] = entry
	}
	cfg.Secrets = secrets

	serverKID := cfg.MCPServerKID
	if serverKID == "" {
		serverKID = serverKidOf(cfg.MCPServerPublicKey)
	}
	routed := make(map[string]struct{}, len(cfg.Routed))
	for _, id := range cfg.Routed {
		routed[id] = struct{}{}
	}
	cfg.Routed = nil
	accepted := make(map[string]int64)
	persisted := make(map[string]struct{}, len(cfg.PreviouslyAccepted))
	for _, id := range cfg.PreviouslyAccepted {
		if id != "" {
			persisted[id] = struct{}{}
		}
	}
	terminated := make(map[string]struct{}, len(cfg.PreviouslyTerminated))
	for _, id := range cfg.PreviouslyTerminated {
		if id != "" {
			terminated[id] = struct{}{}
			delete(routed, id)
		}
	}
	cfg.PreviouslyAccepted = nil
	cfg.PreviouslyTerminated = nil
	r := &Receiver{
		cfg: cfg, serverKID: serverKID, routed: routed,
		terminated: terminated, accepted: accepted, persisted: persisted,
		inFlight: make(map[string]struct{}),
	}
	r.settled.L = &r.mu
	return r, nil
}

func defaultIfZero(value, fallback int64) int64 {
	if value == 0 {
		return fallback
	}
	return value
}

func serverKidOf(publicKey string) string {
	if publicKey != "" {
		if raw, ok := secret.DecodeURL(publicKey); ok {
			digest := sha256.Sum256(raw)
			return secret.EncodeURL(digest[:])
		}
	}
	return ""
}

// asymmetricKeys preserves input order, excludes the MCP response key and drops
// a key whose KID, X, PublicKey and Raw disagree: the verifying bytes must be
// the published ones, or the R7.6 check compares another key.
func asymmetricKeys(keys []card.Key, serverKID, serverPublicKey string) []dsig.AsymKey {
	accepted := make([]dsig.AsymKey, 0, len(keys))
	for _, key := range keys {
		if serverKID != "" && key.KID == serverKID {
			continue
		}
		if key.Raw == nil {
			encoded := key.X
			if encoded == "" {
				encoded = key.PublicKey
			}
			key.Raw, _ = secret.DecodeURL(encoded)
		}
		if serverPublicKey != "" && (key.PublicKey == serverPublicKey || secret.EncodeURL(key.Raw) == serverPublicKey) {
			continue
		}
		if !consistentKey(key) {
			continue
		}
		accepted = append(accepted, dsig.AsymKey{KID: key.KID, Raw: key.Raw})
	}
	return accepted
}

func consistentKey(key card.Key) bool {
	digest := sha256.Sum256(key.Raw)
	encoded := secret.EncodeURL(key.Raw)
	return key.KID == secret.EncodeURL(digest[:]) &&
		(key.X == "" || key.X == encoded) &&
		(key.PublicKey == "" || key.PublicKey == encoded)
}

const (
	headerID           = "webhook-id"
	headerTimestamp    = "webhook-timestamp"
	headerSignature    = "webhook-signature"
	headerSubscription = "x-mcp-subscription-id"
	headerJack         = "jack-webhook-auth"
	headerLength       = "content-length"
)

var requiredHeaders = [...]string{headerID, headerTimestamp, headerSignature, headerSubscription}

func collectHeaders(pairs [][2]string) map[string][]string {
	values := make(map[string][]string)
	for _, pair := range pairs {
		name := strings.ToLower(pair[0])
		values[name] = append(values[name], pair[1])
	}
	return values
}

func validDeclaredLength(value string, maxBody int64) bool {
	if value == "" {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	length, err := strconv.ParseInt(value, 10, 64)
	return err == nil && length <= maxBody
}

// acceptedAt adds the time spent until acceptance to now, rounded up to whole
// seconds so retention is never short, saturating instead of overflowing.
func acceptedAt(now int64, took time.Duration) int64 {
	if took <= 0 {
		return now
	}
	seconds := int64(took / time.Second)
	if took%time.Second != 0 {
		seconds++
	}
	if now > math.MaxInt64-seconds {
		return math.MaxInt64
	}
	return now + seconds
}

// differenceExceeds compares a-b to a signed limit without int64 overflow.
func differenceExceeds(a, b, limit int64) bool {
	if b > 0 && a < math.MinInt64+b {
		return false
	}
	if b < 0 && a > math.MaxInt64+b {
		return true
	}
	return a-b > limit
}

// Handle authenticates and processes a delivery, stopping at the first failure.
func (r *Receiver) Handle(d Delivery) Result {
	start := r.cfg.Clock() // before any waiting, for retention
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		if result := r.handle(d, start); result.Status != 0 {
			return result
		}
		// Judged again from the start, on the state the other delivery left.
		r.settled.Wait()
	}
}

// handle runs one pass under r.mu. The zero Result asks the caller to wait for
// an enqueue to end and to try again.
func (r *Receiver) handle(d Delivery, start time.Time) Result {
	snapshot := r.cfg.Keys.KeySet()
	all := collectHeaders(d.Headers)
	for _, name := range requiredHeaders { // R3.1: absence before duplication.
		if len(all[name]) == 0 {
			return reject("missing_webhook_header")
		}
	}
	for _, name := range requiredHeaders {
		if len(all[name]) > 1 {
			return reject("duplicate_webhook_header")
		}
	}
	id, timestamp, sub := all[headerID][0], all[headerTimestamp][0], all[headerSubscription][0]
	if !wire.ValidWebhookID(id) {
		return reject("malformed_webhook_id")
	}
	if !wire.ValidTimestamp(timestamp) {
		return reject("malformed_webhook_timestamp")
	}
	if !wire.ValidSubscriptionID(sub) {
		return reject("malformed_subscription_id")
	}
	if int64(len(d.Body)) > r.cfg.MaxBody {
		return reject("body_too_large")
	}
	if values := all[headerLength]; len(values) > 0 && !validDeclaredLength(values[0], r.cfg.MaxBody) {
		return reject("body_too_large")
	}

	candidates, deferred := r.candidates(sub)
	if len(candidates) == 0 {
		return reject("unknown_subscription")
	}
	_, routed := r.routed[sub]
	_, terminated := r.terminated[sub]
	if !deferred && !routed && !terminated {
		return reject("subscription_not_routed")
	}

	entries, code := dsig.ParseHeader(all[headerSignature][0])
	if code != "" {
		return reject(code)
	}
	if code := dsig.CheckSchemes(entries); code != "" {
		return reject(code)
	}
	entries, code = dsig.DecodeValues(entries)
	if code != "" {
		return reject(code)
	}
	keys := make([][]byte, len(candidates))
	for i, candidate := range candidates {
		keys[i] = candidate.Key
	}
	matched, ok := dsig.VerifyV1(entries, keys, id, timestamp, d.Body)
	if !ok {
		return reject("bad_signature")
	}
	seconds, _ := wire.ParseTimestamp(timestamp) // Grammar already checked.
	if differenceExceeds(d.Now, seconds, r.cfg.Window) {
		return reject("stale_timestamp")
	}
	if differenceExceeds(seconds, d.Now, r.cfg.Window) {
		return reject("future_timestamp")
	}
	asymKeys := asymmetricKeys(snapshot.Accepted, r.cfg.MCPServerKID, r.cfg.MCPServerPublicKey)
	if r.cfg.EnforceServerIdentity {
		if len(asymKeys) == 0 {
			return reject("no_server_keys")
		}
		if _, code := dsig.VerifyAsym(entries, asymKeys, sub, id, timestamp, d.Body); code != "" {
			return reject(code)
		}
	}
	if jack := r.cfg.Jack; jack != nil {
		values := all[headerJack]
		if len(values) == 0 {
			return reject("missing_jack_auth")
		}
		// w1 binds the callback URL. A pending secret is registered together
		// with the URL the tool signed for its challenge (R5.6), so that entry
		// is the only possible value there. Once the secret is bound to the
		// subscription, the configured URL wins when present and the entry's
		// URL is the fallback, so a challenge-bound secret still verifies the
		// first event even without a configured URL.
		callback := candidates[matched].CallbackURL
		if candidates[matched].SubscriptionID == sub {
			if override := jack.CallbackURLs[sub]; override != "" {
				callback = override
			}
		}
		parts := dsig.W1Parts{
			Aud: jack.Aud, SubscriptionID: sub, WebhookID: id, Timestamp: timestamp,
			CallbackURL: callback, Body: d.Body,
		}
		keys := dsig.W1Keys{Keys: asymKeys, Now: d.Now, Window: jack.Window, MCPServerKID: r.serverKID}
		if _, code := dsig.W1Verify(values[0], parts, keys); code != "" {
			return reject(code)
		}
		if callback == "" {
			return reject("bad_jack_signature")
		}
	}
	if check := r.cfg.WebhookKey; check.Required {
		if code := card.CrossCheckWebhookKey(snapshot.Raw, check.ToolResult, true); code != "" {
			return reject(code)
		}
	}

	if _, seen := r.persisted[id]; seen {
		return Result{Status: 200, Body: []byte(`{"status":"duplicate"}`)}
	}
	if at, seen := r.accepted[id]; seen && !differenceExceeds(d.Now, at, r.cfg.DedupRetention) {
		return Result{Status: 200, Body: []byte(`{"status":"duplicate"}`)}
	}
	if _, busy := r.inFlight[id]; busy {
		return Result{}
	}
	message, code := wire.Parse(d.Body)
	if code != "" {
		return reject(code)
	}
	if terminated {
		return reject("subscription_terminated")
	}
	queued := Message{
		SubscriptionID: sub, WebhookID: id, Kind: message.Kind, Type: message.Type,
		Challenge: message.Challenge, Cursor: message.Cursor, Raw: bytes.Clone(message.Raw),
	}
	if deferred && message.Kind != wire.KindVerification {
		// Refuse before the durable enqueue: the application must never persist
		// a message that this answer reports as unrouted.
		return reject("subscription_not_routed")
	}
	// Two envelopes must not bind one pending secret at the same time.
	if deferred && r.binding {
		return Result{}
	}
	if err := r.enqueue(queued, deferred); err != nil {
		return reject("enqueue_failed")
	}
	now := acceptedAt(d.Now, r.cfg.Clock().Sub(start))

	if differenceExceeds(now, r.sweptAt, sweepSeconds) || differenceExceeds(r.sweptAt, now, sweepSeconds) {
		r.sweptAt = now
		for id, at := range r.accepted {
			if differenceExceeds(now, at, r.cfg.DedupRetention) {
				delete(r.accepted, id)
			}
		}
	}
	r.accepted[id] = now
	if message.Kind == wire.KindVerification {
		if deferred {
			candidates[matched].SubscriptionID = sub
			r.routed[sub] = struct{}{}
		}
		// wire.Parse restricts the challenge to the base64url alphabet.
		return Result{Status: 200, Body: []byte(`{"challenge":"` + message.Challenge + `"}`), Recorded: true}
	}
	if message.Kind == wire.KindTerminated {
		r.terminated[sub] = struct{}{}
		delete(r.routed, sub)
	}
	return Result{
		Status: 200, Body: []byte(`{"status":"accepted"}`), Recorded: true,
		Delivered: []json.RawMessage{message.Raw},
	}
}

// enqueue releases r.mu around the application's callback, with the id
// reserved. The deferred relock keeps a panic from leaving either behind.
func (r *Receiver) enqueue(m Message, binding bool) error {
	id := m.WebhookID
	r.inFlight[id] = struct{}{}
	r.binding = r.binding || binding
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.inFlight, id)
		if binding {
			r.binding = false
		}
		r.settled.Broadcast()
	}()
	return r.cfg.Enqueue(m)
}

// candidates returns the first registered secret, or every pending secret in
// configuration order. Its pointers also allow a challenge to bind the match.
func (r *Receiver) candidates(sub string) (entries []*Secret, deferred bool) {
	for i := range r.cfg.Secrets {
		entry := &r.cfg.Secrets[i]
		if entry.SubscriptionID == sub {
			return []*Secret{entry}, false
		}
		if entry.SubscriptionID == "" {
			entries = append(entries, entry)
		}
	}
	return entries, true
}
