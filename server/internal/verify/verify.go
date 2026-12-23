package verify

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	auditimpl "github.com/PHPCraftdream/mcp-jack/server/internal/audit"
	"github.com/PHPCraftdream/mcp-jack/server/internal/invite"
	"github.com/PHPCraftdream/mcp-jack/server/internal/jsonvalue"
	nonceimpl "github.com/PHPCraftdream/mcp-jack/server/internal/nonce"
	"github.com/PHPCraftdream/mcp-jack/server/internal/rpcbody"
	stateimpl "github.com/PHPCraftdream/mcp-jack/server/internal/state"
)

// Local aliases of the internal state and audit types; this is a file-layout
// move only, the concrete definitions live in the internal packages.
type (
	RegistryEntry = stateimpl.RegistryEntry
	StateStore    = stateimpl.StateStore
	AuditEvent    = auditimpl.AuditEvent
	AuditSink     = auditimpl.AuditSink
)

// Audit outcome values.
const (
	AuditSuccess = auditimpl.AuditSuccess
	AuditFailure = auditimpl.AuditFailure
)

// DefaultWindow is the timestamp acceptance window in seconds (spec 01
// section 4 step 6).
const DefaultWindow = 30

// Names of the protocol-native tools (spec 03). Tools with the "jack." prefix
// never reach the wrapped handler.
const (
	ToolServerKey         = "jack.server.key"
	ToolWebhookKey        = "jack.server.webhook_key"
	ToolEnroll            = "jack.enroll"
	ToolWhoAmI            = "jack.whoami"
	ToolRotateKey         = "jack.key.rotate"
	ToolAdminUserList     = "jack.admin.user.list"
	ToolAdminUserGet      = "jack.admin.user.get"
	ToolAdminUserCreate   = "jack.admin.user.create"
	ToolAdminUserSetAdmin = "jack.admin.user.set_admin"
	ToolAdminUserRevoke   = "jack.admin.user.revoke"
	ToolAdminInviteCreate = "jack.admin.invite.create"
	ToolAdminInviteList   = "jack.admin.invite.list"
	ToolAdminInviteRevoke = "jack.admin.invite.revoke"
)

var nativeTools = map[string]bool{
	ToolEnroll: true, ToolWhoAmI: true, ToolRotateKey: true,
	ToolAdminUserList: true, ToolAdminUserGet: true, ToolAdminUserCreate: true,
	ToolAdminUserSetAdmin: true, ToolAdminUserRevoke: true,
	ToolAdminInviteCreate: true, ToolAdminInviteList: true, ToolAdminInviteRevoke: true,
}

// IsNativeTool reports whether name is one of the protocol-native tools.
func IsNativeTool(name string) bool { return nativeTools[name] }

// auditedTool reports whether calls to the tool are written to the audit
// sink (spec 03 section 8).
func auditedTool(name string) bool {
	return name == ToolEnroll || name == ToolRotateKey || strings.HasPrefix(name, "jack.admin.")
}

// NativeCall is what a protocol-native tool handler receives.
type NativeCall struct {
	// Tool is the tool name, one of the Tool* constants.
	Tool string
	// Arguments is params.arguments as sent, or nil when absent.
	Arguments json.RawMessage
	// Caller is the registry entry of the authenticated key, or nil when the
	// request is an enrollment signed by a key that is not registered yet.
	Caller *RegistryEntry
	// Kid is the key id from the Jack-Auth header (for enrollment, the hash
	// of the submitted public key).
	Kid string
	// TS is the ts parameter of the Jack-Auth header (rotate proofs bind it).
	TS int64
	// Now is the verifier clock, Unix seconds.
	Now int64
	// Aud is the server audience string.
	Aud string
	// State is the registry and invite store; handlers change it only through
	// State.Update so a change is atomic.
	State StateStore
	// Target is an output: the handler sets it to what the audit event names
	// as the target (a kid, an invite id or a name), even when it fails.
	Target string
}

// NativeResult is the successful outcome of a native tool.
type NativeResult struct {
	// Structured becomes the structuredContent of the MCP CallToolResult.
	Structured any
}

// NativeTools implements the protocol-native tools of spec 03. Call returns a
// *jack.Error for every protocol rejection; the verifier writes the audit
// event and the middleware turns the outcome into an HTTP response.
type NativeTools interface {
	Call(c *NativeCall) (NativeResult, *jack.Error)
}

// Config configures a Verifier.
type Config struct {
	// Aud is the audience identifier signed into every request (spec 01
	// section 3.1). It is compared with this value, never with the Host header.
	Aud string
	// State is the registry and invite store.
	State StateStore
	// Nonces records seen (kid, nonce) pairs.
	Nonces *nonceimpl.NonceStore
	// DurableNonces is selected explicitly instead of the volatile Nonces.
	DurableNonces DurableNonceStore
	// Audit receives audit events for protocol-native admin calls; optional.
	Audit AuditSink
	// Native serves current-v1 tools; nil forbids them, ServerKeys is selected separately.
	Native NativeTools
	// ServerKeys serves only the candidate jack.server.key; the default native allowlist is unchanged.
	ServerKeys NativeTools
	// WebhookKeys serves only the read-only jack.server.webhook_key; the default native allowlist is unchanged.
	WebhookKeys NativeTools
	// Window is 0 (default 30) or an integer from 1 through 120 seconds.
	Window int64
	// Now returns the current Unix time in seconds; nil means the wall clock.
	// Tests inject a fixed clock. The Verifier never lets its request time go
	// backwards: a sample below the highest one seen is raised to it.
	// Response timestamps use the raw sample.
	Now func() int64
}

// audHasControl reports whether aud contains a byte below 0x20 or the byte
// 0x7f (spec 01 section 3.1 aud rules).
func audHasControl(aud string) bool {
	for i := 0; i < len(aud); i++ {
		if aud[i] < 0x20 || aud[i] == 0x7f {
			return true
		}
	}
	return false
}

// Verifier authenticates and authorizes requests (spec 01 section 4, spec 02
// section 4). Request decisions use max(clock sample, highest sample seen),
// preventing a backward clock step from reviving expired keys, invites or nonces.
type Verifier struct {
	cfg Config
	mu  sync.Mutex
	// high is the highest clock sample seen; it starts at the minimum so the
	// first sample is used unchanged.
	high int64
}

// RawNow returns the verifier's raw clock sample (the configured Now source,
// which the Verifier defaults to the wall clock). Response timestamps use the
// raw sample; request decisions use the effective time instead.
func RawNow(v *Verifier) int64 { return v.cfg.Now() }

// Window returns the verifier's configured response-verification window W in
// whole seconds (spec 01 section 4), after defaults are applied.
func Window(v *Verifier) int64 { return v.cfg.Window }

// Aud returns the verifier's audience string.
func Aud(v *Verifier) string { return v.cfg.Aud }

// HasServerKeys reports whether the verifier serves the candidate
// jack.server.key tool through its separate ServerKeys profile.
func HasServerKeys(v *Verifier) bool { return v.cfg.ServerKeys != nil }

// HasWebhookKeys reports whether the verifier serves jack.server.webhook_key.
func HasWebhookKeys(v *Verifier) bool { return v.cfg.WebhookKeys != nil }

// effectiveNow returns max(sample, highest sample seen) and records it.
func (v *Verifier) effectiveNow(sample int64) int64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	if sample > v.high {
		v.high = sample
	}
	return v.high
}

// NewVerifier validates cfg and returns a Verifier.
func NewVerifier(cfg Config) (*Verifier, error) {
	switch {
	case cfg.Aud == "":
		return nil, errors.New("server: Config.Aud must be non-empty")
	case audHasControl(cfg.Aud):
		return nil, errors.New("server: Config.Aud must not contain control characters")
	case cfg.State == nil:
		return nil, errors.New("server: Config.State must be set")
	case cfg.Nonces == nil && cfg.DurableNonces == nil:
		return nil, errors.New("server: Config.Nonces must be set")
	case cfg.Nonces != nil && cfg.DurableNonces != nil:
		return nil, errors.New("server: select exactly one nonce profile")
	}
	if cfg.DurableNonces != nil {
		if _, ok := cfg.State.(AdmissionStateStore); !ok {
			return nil, errors.New("server: durable admission requires coordinated state")
		}
		if cfg.Window < 0 || cfg.Window > 120 {
			return nil, errors.New("server: durable window must be between 1 and 120 seconds")
		}
	} else if cfg.Window < 0 || cfg.Window > 120 {
		return nil, errors.New("server: window must be 0 (default 30) or an integer between 1 and 120 seconds")
	}
	if cfg.Window == 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.Now == nil {
		cfg.Now = func() int64 { return time.Now().Unix() }
	}
	return &Verifier{cfg: cfg, high: math.MinInt64}, nil
}

// Request is one HTTP request reduced to what verification needs.
type Request struct {
	Method string
	// Target is the origin-form request target exactly as received.
	Target string
	// AuthValues holds the values of every Jack-Auth header, in order.
	AuthValues []string
	// Body is the exact request body.
	Body  []byte
	phase phase
	// sessionOpen lets the transport answer jack.session.open itself.
	sessionOpen bool
}

// phase selects how far Verify goes; the public Verify always runs all of it.
type phase int

const (
	phaseFull phase = iota
	// phaseAuthenticate stops after spec 01 section 4 steps 1-8.
	phaseAuthenticate
	// phaseClassify stops after body classification, before dispatch: identity,
	// request signature, RPCID, Tool and Native are set, but no native tool runs.
	phaseClassify
)

// Authenticate runs authentication and nonce recording alone, for the non-POST
// requests of a non-legacy profile, where spec 04 decides the era afterwards.
func Authenticate(v *Verifier, req Request) Result {
	req.phase = phaseAuthenticate
	return v.Verify(req)
}

// Classify stops before dispatch, so the spec 04 rules can run first. A result
// that IsPending is completed with Dispatch.
func Classify(v *Verifier, req Request) Result {
	req.phase = phaseClassify
	return v.Verify(req)
}

// IsPending reports that Classify accepted authentication and classification:
// Accepted is false and HTTPStatus zero until Dispatch.
func IsPending(res Result) bool { return res.pending != nil }

// BodyRefusalOf returns the rpcbody reason when body classification refused
// the body, and rpcbody.ReasonNone otherwise.
func BodyRefusalOf(res Result) int { return res.bodyRefusal }

// Result is the outcome of Verify.
type Result struct {
	// Accepted is true when the request is authenticated and authorized.
	Accepted bool
	// Kid is the authenticated key id (empty when authentication failed).
	Kid string
	// Identity is the verified caller identity (spec 02 section 3): exactly
	// the {kid, name, admin} of the caller's registry entry at verification
	// time. It is set whenever the caller is a registered key and is handed
	// to the wrapped handler on forwarded accepts; native jack.* calls never
	// reach the wrapped handler.
	Identity Identity
	// HTTPStatus, Code and Message describe a rejection.
	HTTPStatus int
	Code       string
	Message    string
	// NonceRecorded is true when the request consumed its nonce, which is
	// when authentication succeeded (an authorization rejection still counts).
	NonceRecorded bool
	// RequestSig is the sig of the request; the response is bound to it.
	RequestSig string
	// RPCID is the id of the JSON-RPC request, as sent (nil for notifications
	// and non-JSON-RPC requests).
	RPCID json.RawMessage
	// Tool is the tool name of a tools/call request.
	Tool string
	// Native is true when the request called a protocol-native tool.
	Native      bool
	bodyRefusal int
	// Structured is the structuredContent of a successful native tool call.
	Structured any
	// Audit is the audit event written for the call, if any.
	Audit     *AuditEvent
	admission *admissionLease
	pending   *pendingDispatch
	// authenticated is set by Authenticate for Resume.
	authenticated *pendingDispatch
}

// EffectiveNow is the monotone request time of v.
func EffectiveNow(v *Verifier) int64 { return v.effectiveNow(v.cfg.Now()) }

// Resume classifies body for a request that Authenticate accepted, without a
// second nonce or signature check: it is the plaintext of an authenticated
// envelope, or the authenticated body itself. The result is as from Classify.
// sessionOpen admits jack.session.open, which the caller then answers itself.
func Resume(v *Verifier, res Result, method string, body []byte, sessionOpen bool) Result {
	a := res.authenticated
	if a == nil || a.issuer != v || !res.Accepted {
		res.Accepted, res.authenticated = false, nil
		res.HTTPStatus, res.Code, res.Message = 500, "internal_error", "internal error"
		return res
	}
	res.Accepted, res.authenticated = false, nil
	req := Request{Method: method, Body: body, phase: phaseClassify, sessionOpen: sessionOpen}
	return v.authorize(req, a.auth, a.now, a.caller, res)
}

// SessionCall returns the arguments of a pending jack.session.open.
func SessionCall(res Result) (json.RawMessage, bool) {
	p := res.pending
	if p == nil || !p.msg.HasTool || p.msg.Tool != enc1.ToolOpen {
		return nil, false
	}
	return p.msg.Arguments, true
}

// CompleteSession ends a pending jack.session.open with its outcome.
func CompleteSession(res Result, structured any, refused *jack.Error) Result {
	res.pending = nil
	if refused != nil {
		res.HTTPStatus, res.Code, res.Message = refused.HTTPStatus, refused.Code, refused.Message
		return res
	}
	res.Accepted, res.Structured = true, structured
	return res
}

// pendingDispatch carries the authenticated, classified request to dispatch.
// It lives on the heap and every copy of a Result shares the pointer, so the
// fields below are the single copy of the pending state.
type pendingDispatch struct {
	mu       sync.Mutex
	issuer   *Verifier
	auth     jack.RequestAuth
	now      int64
	caller   *RegistryEntry
	msg      rpcbody.RPCMessage
	consumed bool
	released bool
	// finished is closed when a claimed dispatch returns. Done waits on it
	// before releasing the nonce lease, so the lease outlives the native call.
	// It is nil until a dispatch claims the state.
	finished chan struct{}
}

// claim marks the pending dispatch consumed before the deferred step runs and
// returns the channel that is closed when that step returns. It fails closed
// when another Verifier dispatches the result, when the result was already
// dispatched, and when Done already released the request.
func (p *pendingDispatch) claim(v *Verifier) (chan struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.issuer != v || p.consumed || p.released {
		return nil, &jack.Error{HTTPStatus: 500, Code: "internal_error", Message: "internal error"}
	}
	p.consumed = true
	p.finished = make(chan struct{})
	return p.finished, nil
}

// markReleased records that Done released the request and waits for a claimed
// dispatch to return before returning, so the caller's lease release happens
// after the native call. Lock ordering: p.mu is taken only here and in claim,
// and it is not held while waiting; the dispatch closes the channel after the
// native call returns and never takes p.mu again, so there is no cycle. A
// request that was never dispatched, or whose dispatch already returned, waits
// for nothing.
func (p *pendingDispatch) markReleased() {
	p.mu.Lock()
	p.released = true
	finished := p.finished
	p.mu.Unlock()
	if finished != nil {
		<-finished
	}
}

func rejection(status int, code, message string) Result {
	return Result{HTTPStatus: status, Code: code, Message: message}
}

func rejectionFrom(err error) Result {
	var je *jack.Error
	if errors.As(err, &je) {
		return Result{HTTPStatus: je.HTTPStatus, Code: je.Code, Message: je.Message}
	}
	return rejection(500, "internal_error", "internal error")
}

// EntryActive reports whether now is inside the entry's validity interval
// (spec 02 section 1: not_before <= now < not_after). It was previously the
// unexported server.entryActive; the body is unchanged. It is a package
// function, not a method, so it stays available to the native tools without
// extending the public Verifier method set.
func EntryActive(e RegistryEntry, now int64) bool {
	return (e.NotBefore == nil || *e.NotBefore <= now) && (e.NotAfter == nil || now < *e.NotAfter)
}

// Verify runs the pipeline of spec 01 section 4 and spec 02 section 4 on one
// request. It stops at the first failing step; a rejection never reveals more
// than its code.
func (v *Verifier) Verify(req Request) Result {
	now := v.cfg.Now()
	effective := v.effectiveNow(now)

	auth, err := jack.ParseRequestAuth(req.AuthValues)
	if err != nil {
		return rejectionFrom(err)
	}

	var verifyKey []byte
	caller, known := v.cfg.State.Lookup(auth.Kid)
	if known {
		if !EntryActive(caller, effective) {
			return rejection(401, jack.CodeKeyInactive, "key is not active")
		}
		key, err := jack.DecodeBase64URLFixed(caller.PublicKey, 32)
		if err != nil {
			return rejection(500, "internal_error", "registry holds an invalid public key")
		}
		verifyKey = key
	} else {
		key, rej, ok := enrollmentKey(req, auth, v.cfg.Aud, v.cfg.State, effective)
		if !ok {
			return rej
		}
		verifyKey = key
	}

	var distance uint64
	if effective < auth.TS {
		distance = uint64(auth.TS) - uint64(effective)
	} else {
		distance = uint64(effective) - uint64(auth.TS)
	}
	if distance > uint64(v.cfg.Window) {
		return rejection(401, jack.CodeTimestampOutOfWindow, "timestamp is outside the acceptance window")
	}

	sig, err := jack.DecodeBase64URLFixed(auth.Sig, 64)
	if err != nil {
		return rejection(401, jack.CodeBadSignature, "malformed signature")
	}
	signing := jack.RequestSigningString(req.Method, req.Target, v.cfg.Aud, auth.Kid, auth.TS, auth.Nonce, req.Body)
	if !jack.Verify(verifyKey, []byte(signing), sig) {
		return rejection(401, jack.CodeBadSignature, "signature does not verify")
	}

	if v.cfg.DurableNonces != nil {
		res, finalNow := v.reserveDurable(auth, signing, caller, known)
		handedOff := false
		defer func() {
			if !handedOff {
				res.Done()
			}
		}()
		if res.HTTPStatus != 0 {
			handedOff = true
			return res
		}
		var callerPtr *RegistryEntry
		if known {
			callerPtr = &caller
		}
		out := v.authorize(req, auth, finalNow, callerPtr, res)
		handedOff = true
		return out
	}

	// The nonce is recorded only after the signature verified, so
	// requests that fail verification cannot fill the cache (spec 01 section 4).
	if v.cfg.Nonces.CheckAndRecord(auth.Kid, auth.Nonce, effective, auth.TS+v.cfg.Window) {
		return rejection(401, jack.CodeReplayedNonce, "nonce was already used")
	}

	res := Result{Kid: auth.Kid, NonceRecorded: true, RequestSig: auth.Sig}
	var callerPtr *RegistryEntry
	if known {
		callerPtr = &caller
	}
	return v.authorize(req, auth, effective, callerPtr, res)
}

// authorize is step 9: body shape, protocol-native tools, the admin gate for
// jack.admin.*, and forwarding of everything else unchanged (spec 02 sections
// 2-3). Classify stops it before running the native tool and defers that step
// to dispatch.
func (v *Verifier) authorize(req Request, auth jack.RequestAuth, now int64, caller *RegistryEntry, res Result) Result {
	if caller != nil {
		res.Identity = snapshotOf(*caller)
	}
	fail := func(status int, code, message string) Result {
		res.HTTPStatus, res.Code, res.Message = status, code, message
		return res
	}
	if req.phase == phaseAuthenticate {
		res.Accepted = true
		res.authenticated = &pendingDispatch{issuer: v, auth: auth, now: now, caller: caller}
		return res
	}
	if req.Method == "GET" {
		res.Accepted = true
		return res
	}

	msg, bodyRefusal := rpcbody.ClassifyReason(req.Body)
	if bodyRefusal != rpcbody.ReasonNone {
		res.bodyRefusal = bodyRefusal
		return fail(400, jack.CodeInvalidRequest, "the body is not an acceptable JSON-RPC object")
	}
	res.RPCID = msg.ID
	if msg.Kind == rpcbody.KindResponse {
		res.Accepted = true
		return res
	}
	if msg.HasTool {
		res.Tool = msg.Tool
	}

	if msg.HasTool && strings.HasPrefix(msg.Tool, "jack.") {
		res.Native = true
		if msg.Tool == enc1.ToolOpen && req.sessionOpen && caller != nil && req.Method == "POST" {
			res.pending = &pendingDispatch{issuer: v, auth: auth, now: now, caller: caller, msg: msg}
			return res
		}
		native := v.cfg.Native
		if msg.Tool == ToolServerKey {
			native = v.cfg.ServerKeys
		} else if msg.Tool == ToolWebhookKey {
			native = v.cfg.WebhookKeys
		} else if !IsNativeTool(msg.Tool) {
			return fail(403, jack.CodeOperationDenied, "operation is not permitted")
		}
		if native == nil {
			return fail(403, jack.CodeOperationDenied, "operation is not permitted")
		}
		if req.phase == phaseClassify {
			res.pending = &pendingDispatch{issuer: v, auth: auth, now: now, caller: caller, msg: msg}
			return res
		}
		return v.runNative(res, auth, now, caller, msg)
	}

	if caller == nil {
		// Unreachable: only a jack.enroll request passes step 4 without a
		// registry entry, and it was handled above.
		return fail(401, jack.CodeUnknownKey, "unknown key")
	}
	if req.phase == phaseClassify {
		res.pending = &pendingDispatch{issuer: v, auth: auth, now: now, caller: caller, msg: msg}
		return res
	}
	res.Accepted = true
	return res
}

// runNative runs the protocol-native tool of an authenticated, classified
// request and records its audit event (spec 02 sections 2-3, spec 03 section 8).
func (v *Verifier) runNative(res Result, auth jack.RequestAuth, now int64, caller *RegistryEntry, msg rpcbody.RPCMessage) Result {
	fail := func(status int, code, message string) Result {
		res.HTTPStatus, res.Code, res.Message = status, code, message
		return res
	}
	native := v.cfg.Native
	if msg.Tool == ToolServerKey {
		native = v.cfg.ServerKeys
	} else if msg.Tool == ToolWebhookKey {
		native = v.cfg.WebhookKeys
	}
	call := &NativeCall{
		Tool: msg.Tool, Arguments: msg.Arguments, Caller: caller, Kid: auth.Kid, TS: auth.TS,
		Now: now, Aud: v.cfg.Aud, State: v.cfg.State,
	}
	out, jerr := native.Call(call)
	var event *AuditEvent
	if auditedTool(msg.Tool) {
		event = &AuditEvent{Time: now, Tool: msg.Tool, Outcome: AuditSuccess, ActorKid: auth.Kid, Target: call.Target}
		if caller != nil {
			event.ActorName = caller.Name
		}
		if jerr != nil {
			event.Outcome, event.Code = AuditFailure, jerr.Code
		}
		res.Audit = event
		if v.cfg.Audit != nil {
			_ = v.cfg.Audit.Record(*event)
		}
	}
	if jerr != nil {
		return fail(jerr.HTTPStatus, jerr.Code, jerr.Message)
	}
	res.Accepted = true
	res.Structured = out.Structured
	return res
}

// dispatch runs the deferred step of a Classify verification: the
// native tool call and its audit event, or marks an ordinary request accepted
// for forwarding. It is a no-op when the result is not pending.
//
// A pending result is single-use and bound to the Verifier that issued it: a
// second dispatch of the same pending result, a dispatch by another Verifier,
// and a dispatch after Done all fail closed with HTTP status 500, code
// internal_error, and run no native tool. The method is unexported so the
// public server API cannot start a native call from an arbitrary Result; the
// transport reaches it through Dispatch below. Done waits for a claimed
// dispatch, so the nonce lease is released only after the native call returns.
func (v *Verifier) dispatch(res Result) Result {
	p := res.pending
	if p == nil {
		return res
	}
	finished, err := p.claim(v)
	if err != nil {
		return rejectionFrom(err)
	}
	defer close(finished)
	res.pending = nil
	if p.msg.HasTool && strings.HasPrefix(p.msg.Tool, "jack.") {
		return v.runNative(res, p.auth, p.now, p.caller, p.msg)
	}
	res.Accepted = true
	return res
}

// Dispatch runs the deferred step of a Classify verification for
// the packages of this module (the HTTP wrapper in server/internal/transport).
// The Verifier method set keeps the two-phase helper unexported, so the public
// server API cannot start a native call from an arbitrary Result; the
// single-use and issuer binding of (*Verifier).dispatch apply unchanged.
func Dispatch(v *Verifier, res Result) Result {
	return v.dispatch(res)
}

// enrollmentKey implements the one exception to "unknown key is rejected"
// (spec 01 section 4, spec 03 section 3.2): an unregistered kid is accepted
// for a POST tools/call of jack.enroll whose submitted public key is valid and
// hashes to kid and whose arguments prove a live invite. The request is then
// verified against that submitted key. The invite check is read-only and runs
// before any nonce is recorded; a dead invite looks like any unknown kid.
func enrollmentKey(req Request, auth jack.RequestAuth, aud string, state StateStore, now int64) ([]byte, Result, bool) {
	unknown := rejection(401, jack.CodeUnknownKey, "unknown key")
	if req.Method != "POST" {
		return nil, unknown, false
	}
	// Without a live invite the answer is known before the body is parsed, so
	// an unauthenticated caller cannot make the server parse a large body.
	if store, ok := state.(liveInviteStore); ok && !store.HasLiveInvite(now) {
		return nil, unknown, false
	}
	msg, ok := rpcbody.Classify(req.Body)
	if !ok || msg.Kind != rpcbody.KindRequest || msg.Method != "tools/call" || !msg.HasTool || msg.Tool != ToolEnroll {
		return nil, unknown, false
	}
	var args map[string]json.RawMessage
	if err := json.Unmarshal(msg.Arguments, &args); err != nil || args == nil {
		return nil, unknown, false
	}
	if !provesLiveInvite(state, args, aud, auth, now) {
		return nil, unknown, false
	}
	submitted, ok := jsonvalue.String(args["public_key"])
	if !ok {
		return nil, unknown, false
	}
	key, err := jack.DecodeBase64URLFixed(submitted, 32)
	if err != nil || jack.ValidatePublicKey(key) != nil {
		return nil, rejection(400, jack.CodeKeyRejected, "public key is not acceptable"), false
	}
	if jack.KeyID(key) != auth.Kid {
		return nil, unknown, false
	}
	return key, Result{}, true
}

// liveInviteStore is an optional capability of a StateStore; both stores of the
// SDK have it.
type liveInviteStore interface {
	HasLiveInvite(now int64) bool
}

// provesLiveInvite reports whether the arguments prove an invite that is live
// at now. The lookup comes first, so a request that names no live invite costs
// no signature check. The jack.enroll tool checks again and uses the invite
// atomically.
func provesLiveInvite(state StateStore, args map[string]json.RawMessage, aud string, auth jack.RequestAuth, now int64) bool {
	proof, ok := invite.ParseProof(args)
	if !ok {
		return false
	}
	record, found := state.LookupInvite(proof.ID)
	return found && record.Live(now) && proof.Verify(aud, auth.Kid, auth.TS)
}
