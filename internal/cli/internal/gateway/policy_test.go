package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/gatewayconfig"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/wire"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// One request holds a nonce slot until ts+window, and ts may be up to window
// seconds in the future: occupancy rate*(2*window+1) must stay strictly below
// capacity. The test fails if any of the three constants drifts.
func TestGatewayAdmissionBudget(t *testing.T) {
	occupancy := gatewayAdmissionRate * (2*gatewayconfig.MaxDurableWindow + 1)
	if occupancy >= gatewayNonceCapacity {
		t.Fatalf("admission occupancy %d*(2*%d+1)=%d must stay below nonce capacity %d",
			gatewayAdmissionRate, gatewayconfig.MaxDurableWindow, occupancy, gatewayNonceCapacity)
	}
}

func TestGatewayNativeAdminFlagRequiresExplicitBoolean(t *testing.T) {
	for _, input := range []string{`{}`, `{"native_admin":false}`, `{"native_admin":true}`} {
		var config gatewayconfig.Config
		if json.Unmarshal([]byte(input), &config) != nil || bool(config.NativeAdmin) != (input == `{"native_admin":true}`) {
			t.Fatal("explicit opt-in or closed default changed")
		}
	}
	for _, value := range []string{`null`, `0`, `1`, `"true"`, `[]`, `{}`} {
		var config gatewayconfig.Config
		if json.Unmarshal([]byte(`{"native_admin":`+value+`}`), &config) == nil {
			t.Fatal("non-boolean native admin policy accepted")
		}
	}
}

func TestGatewayWebhookKeyUsesExplicitSDKChannel(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	key := server.WebhookKey{KID: jack.KeyID(public), PublicKey: jack.EncodeBase64URL(public)}
	tool, err := server.NewWebhookKeyTool(server.WebhookKeyConfig{Keys: []server.WebhookKey{key}, EgressIPRanges: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	policy := gatewayNative{native: server.NewNativeTools(server.NativeOptions{}), serverKID: "server", webhookKeys: tool}
	call := &server.NativeCall{Tool: server.ToolWebhookKey, Kid: "caller", Caller: &server.RegistryEntry{Kid: "caller"}}
	result, refusal := policy.Call(call)
	if refusal != nil || result.Structured == nil {
		t.Fatalf("configured webhook tool refused: result=%+v error=%v", result, refusal)
	}
	if _, refusal = policy.Call(&server.NativeCall{Tool: server.ToolWebhookKey, Kid: "server", Caller: call.Caller}); refusal == nil || refusal.Code != jack.CodeOperationDenied {
		t.Fatal("server identity admitted on webhook-key route")
	}
	if _, refusal = policy.native.Call(call); refusal == nil || refusal.Code != jack.CodeOperationDenied {
		t.Fatal("webhook-key tool leaked into default native tools")
	}
	policy.webhookKeys = nil
	if _, refusal = policy.Call(call); refusal == nil || refusal.Code != jack.CodeOperationDenied {
		t.Fatal("webhook-key tool available without operator configuration")
	}
}

func TestGatewayWebhookKeyConfigIsOperatorSupplied(t *testing.T) {
	var config gatewayconfig.Config
	if err := json.Unmarshal([]byte(`{"webhook_keys":[{"kid":"kid","public_key":"key"}],"webhook_egress_ip_ranges":["192.0.2.0/24"]}`), &config); err != nil || len(config.WebhookKeys) != 1 || len(config.WebhookEgressIPRanges) != 1 {
		t.Fatalf("webhook configuration not decoded: %+v, %v", config, err)
	}
}

func TestGatewayNativeAdminPolicyKeepsFixedAllowlist(t *testing.T) {
	native := server.NewNativeTools(server.NativeOptions{})
	for _, enabled := range []bool{false, true} {
		policy := gatewayNative{native: native, serverKID: "server", adminEnabled: enabled}
		for _, tool := range []string{
			server.ToolAdminUserList, server.ToolAdminUserGet, server.ToolAdminUserCreate,
			server.ToolAdminUserSetAdmin, server.ToolAdminUserRevoke,
			server.ToolAdminInviteCreate, server.ToolAdminInviteList, server.ToolAdminInviteRevoke,
		} {
			_, refusal := policy.Call(&server.NativeCall{Tool: tool, Kid: "caller"})
			want := jack.CodeOperationDenied
			if enabled {
				want = jack.CodeUnknownKey
			}
			if refusal == nil || refusal.Code != want {
				t.Fatalf("tool %s bypassed opt-in or native authorization: %v", tool, refusal)
			}
			_, refusal = policy.Call(&server.NativeCall{Tool: tool, Kid: "server"})
			if refusal == nil || refusal.Code != jack.CodeOperationDenied {
				t.Fatal("server response identity admitted as native client")
			}
		}
		for _, tool := range []string{server.ToolWhoAmI, server.ToolRotateKey} {
			_, refusal := policy.Call(&server.NativeCall{Tool: tool, Kid: "caller"})
			if refusal == nil || refusal.Code != jack.CodeUnknownKey {
				t.Fatalf("%s did not reach native authorization: %v", tool, refusal)
			}
			_, refusal = policy.Call(&server.NativeCall{Tool: tool, Kid: "server"})
			if refusal == nil || refusal.Code != jack.CodeOperationDenied {
				t.Fatal("server response identity admitted as native client")
			}
		}
		for _, tool := range []string{"jack.server.key", "jack.admin.unknown", "external.tool"} {
			_, refusal := policy.Call(&server.NativeCall{Tool: tool, Kid: "caller"})
			if refusal == nil || refusal.Code != jack.CodeOperationDenied {
				t.Fatal("opt-in expanded beyond fixed admin allowlist")
			}
		}
	}
}

func TestGatewayRefusesRotationToServerKeys(t *testing.T) {
	encoded := func(seed byte) (string, string) {
		public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		return jack.EncodeBase64URL(public), jack.KeyID(public)
	}
	anchorKey, anchor := encoded(1)
	nextKey, next := encoded(2)
	otherKey, _ := encoded(3)
	policy := gatewayNative{native: server.NewNativeTools(server.NativeOptions{}), serverKID: anchor, serverKIDs: map[string]bool{next: true}}
	for key, code := range map[string]string{anchorKey: jack.CodeOperationDenied, nextKey: jack.CodeOperationDenied, otherKey: jack.CodeUnknownKey} {
		arguments, err := json.Marshal(map[string]string{"public_key": key, "proof": "x"})
		if err != nil {
			t.Fatal(err)
		}
		_, refusal := policy.Call(&server.NativeCall{Tool: server.ToolRotateKey, Kid: "caller", Arguments: arguments})
		if refusal == nil || refusal.Code != code {
			t.Fatalf("rotation target: %v, want %s", refusal, code)
		}
	}
}

func TestGatewayNonceProfileIsExplicitAndValidated(t *testing.T) {
	legacy := server.Config{}
	closeLegacy, err := selectGatewayNonces(gatewayconfig.Config{}, &legacy)
	if err != nil || closeLegacy == nil || legacy.Nonces == nil || legacy.DurableNonces != nil {
		t.Fatalf("legacy profile changed: %v", err)
	}
	if err := closeLegacy(); err != nil {
		t.Fatal(err)
	}
	valid := gatewayconfig.DurableConfig{Path: filepath.Join(t.TempDir(), "nonces.db"), DeploymentID: "test-deployment", Window: 30}
	if err := valid.Validate(32); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*gatewayconfig.DurableConfig){
		"relative-path":        func(c *gatewayconfig.DurableConfig) { c.Path = "nonces.db" },
		"empty-deployment":     func(c *gatewayconfig.DurableConfig) { c.DeploymentID = "" },
		"invalid-utf8":         func(c *gatewayconfig.DurableConfig) { c.DeploymentID = string([]byte{0xff}) },
		"oversized-deployment": func(c *gatewayconfig.DurableConfig) { c.DeploymentID = string(make([]byte, 1025)) },
		"zero-window":          func(c *gatewayconfig.DurableConfig) { c.Window = 0 },
		"oversized-window":     func(c *gatewayconfig.DurableConfig) { c.Window = 121 },
		"window-above-cap":     func(c *gatewayconfig.DurableConfig) { c.Window = 31 },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := valid
			mutate(&invalid)
			verification := server.Config{}
			closeStore, err := selectGatewayNonces(gatewayconfig.Config{DurableNonces: &invalid, MaxConcurrent: 32}, &verification)
			if !errors.Is(err, command.ErrConfig) || closeStore != nil || verification.Nonces != nil || verification.DurableNonces != nil {
				t.Fatalf("invalid profile silently fell back: %v", err)
			}
		})
	}
	if valid.Validate(33) == nil || valid.Validate(0) == nil {
		t.Fatal("durable concurrency bound not enforced")
	}
	if _, err := selectGatewayNonces(gatewayconfig.Config{}, &legacy); !errors.Is(err, command.ErrConfig) {
		t.Fatal("existing nonce profile was replaced")
	}
}

func TestBoundedGatewayStatePreservesAdmissionGate(t *testing.T) {
	state := server.NewMemoryState()
	expires := int64(130)
	if err := state.Update(func(edit *server.StateEdit) error {
		edit.PutKey(server.RegistryEntry{Kid: "test-kid", Name: "caller", NotAfter: &expires})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bounded := boundedState{state}
	rejected := errors.New("public admission refusal")
	calls := 0
	err := bounded.WithAdmission("test-kid", func(entry server.RegistryEntry, known bool) error {
		calls++
		if !known || entry.Kid != "test-kid" || entry.Name != "caller" || entry.NotAfter == nil || *entry.NotAfter != 130 {
			t.Fatal("gateway lost coordinated registry snapshot")
		}
		*entry.NotAfter = 1
		return rejected
	})
	if !errors.Is(err, rejected) || calls != 1 {
		t.Fatalf("admission result was replaced: %v calls=%d", err, calls)
	}
	entry, known := state.Lookup("test-kid")
	if !known || entry.NotAfter == nil || *entry.NotAfter != 130 {
		t.Fatal("admission snapshot aliased registry")
	}
}

func TestBoundedGatewayStateKeepsAtomicInviteLimit(t *testing.T) {
	state := server.NewMemoryState()
	bounded := boundedState{state}
	if err := bounded.Update(func(edit *server.StateEdit) error {
		for index := 0; index < 1024; index++ {
			edit.PutInvite(server.InviteRecord{InviteID: strconv.Itoa(index)})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := bounded.Update(func(edit *server.StateEdit) error {
		edit.PutKey(server.RegistryEntry{Kid: "must-not-commit"})
		edit.PutInvite(server.InviteRecord{InviteID: "overflow"})
		return nil
	}); !errors.Is(err, command.ErrConfig) {
		t.Fatalf("invite capacity not enforced: %v", err)
	}
	if len(state.View().Invites) != 1024 || len(state.View().Keys) != 0 {
		t.Fatal("overflow partially committed registry edits")
	}
}

func TestBoundedGatewayStateKeepsAtomicKeyLimit(t *testing.T) {
	state := server.NewMemoryState()
	bounded := boundedState{state}
	if err := bounded.Update(func(edit *server.StateEdit) error {
		for index := 0; index < 1024; index++ {
			edit.PutKey(server.RegistryEntry{Kid: strconv.Itoa(index)})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := bounded.Update(func(edit *server.StateEdit) error {
		edit.PutKey(server.RegistryEntry{Kid: "overflow"})
		return nil
	}); !errors.Is(err, command.ErrConfig) {
		t.Fatalf("key capacity not enforced: %v", err)
	}
	if len(state.View().Keys) != 1024 {
		t.Fatal("failed bounded update partially committed")
	}
	if err := bounded.WithAdmission("overflow", func(_ server.RegistryEntry, known bool) error {
		if known {
			t.Fatal("rejected key became visible to admission")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedGatewayStateCountsInvitesAfterPurge(t *testing.T) {
	state := server.NewMemoryState()
	if err := state.Update(func(edit *server.StateEdit) error {
		edit.PutKey(server.RegistryEntry{Kid: "admin-kid", Name: "admin", Admin: true})
		for index := 0; index < 1024; index++ {
			edit.PutInvite(server.InviteRecord{InviteID: strconv.Itoa(index), CreatedBy: "old", ExpiresAt: 1})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bounded := boundedState{state}
	n := server.NewNativeTools(server.NativeOptions{})
	caller := server.RegistryEntry{Kid: "admin-kid", Name: "admin", Admin: true}
	if _, jerr := n.Call(&server.NativeCall{
		Tool: server.ToolAdminInviteCreate, Arguments: json.RawMessage("{}"),
		Caller: &caller, Kid: caller.Kid, Now: 1767225600, State: bounded,
	}); jerr != nil {
		t.Fatalf("invite.create at the cap with only expired invites: %v", jerr)
	}
	if got := len(state.View().Invites); got != 1 {
		t.Fatalf("stored invites = %d, want 1: the expired invites must be purged before the cap counts", got)
	}
}

func TestGatewayLegacyProtocolValidationRemainsExact(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"", true},
		{wire.ProtocolVersion, true},
		{"2025-06-18", false},
		{"2026-07-28", false},
		{wire.ProtocolVersion + ", " + wire.ProtocolVersion, false},
	} {
		h := make(http.Header)
		if tc.value != "" {
			h.Add("MCP-Protocol-Version", tc.value)
		}
		if got := validGatewayProtocolVersion(h, ""); got != tc.want {
			t.Errorf("legacy protocol %q = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func TestGatewayStreamProfileConfigurationValidation(t *testing.T) {
	valid := &gatewayconfig.StreamConfig{FrameMaxBytes: 1024, MaxConcurrentStreams: 4, MaxStreamDurationMS: int64(time.Hour / time.Millisecond), HeartbeatMS: 15000}
	if err := validateGatewayStreams(valid); err != nil {
		t.Fatalf("valid stream config rejected: %v", err)
	}
	for _, invalid := range []*gatewayconfig.StreamConfig{
		{FrameMaxBytes: -1}, {FrameMaxBytes: wire.MaxBody + 1}, {FrameMaxBytes: 1023},
		{MaxConcurrentStreams: -1}, {MaxConcurrentStreams: 65},
		{MaxStreamDurationMS: int64(^uint64(0) >> 1)}, {HeartbeatMS: int64(^uint64(0) >> 1)},
	} {
		if err := validateGatewayStreams(invalid); err == nil {
			t.Errorf("invalid stream config accepted: %#v", invalid)
		}
	}
}

func TestGatewayStreamsLeaveSlotsForOrdinaryRequests(t *testing.T) {
	for _, tc := range []struct{ slots, streams int }{{1, 1}, {2, 1}, {4, 3}, {8, 6}, {64, 48}} {
		if got := gatewayStreamSlots(tc.slots); got != tc.streams {
			t.Fatalf("gatewayStreamSlots(%d) = %d, want %d", tc.slots, got, tc.streams)
		}
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	config := gatewayconfig.Config{Profile: "modern", MaxConcurrent: 4}
	handler := gatewayAdmissionHandler(config, time.Second, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Jack-Accept")) != 0 {
			entered <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))
	call := func(stream bool) int {
		request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		if stream {
			request.Header.Set("Jack-Accept", "s1")
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder.Code
	}
	var open sync.WaitGroup
	for range 3 {
		open.Go(func() { call(true) })
		<-entered
	}
	if got := call(true); got != http.StatusServiceUnavailable {
		t.Errorf("a stream beyond the stream share = %d, want 503", got)
	}
	if got := call(false); got != http.StatusOK {
		t.Errorf("an ordinary request beside open streams = %d, want 200", got)
	}
	close(release)
	open.Wait()
}

func TestBoundedGatewayStateKeepsTheLiveInviteCheck(t *testing.T) {
	memory := server.NewMemoryState()
	if (boundedState{memory}).HasLiveInvite(100) {
		t.Fatal("an empty store reports a live invite")
	}
	if err := memory.Update(func(edit *server.StateEdit) error {
		edit.PutInvite(server.InviteRecord{InviteID: "one", CreatedBy: "bootstrap", ExpiresAt: 101})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !(boundedState{memory}).HasLiveInvite(100) || (boundedState{memory}).HasLiveInvite(101) {
		t.Fatal("the wrapper does not follow the expiry of the stored invite")
	}
}

// TestBoundedGatewayStateDropsOldestUsedInvites: records of used invites are
// history and must not stop an administrator from creating new ones.
func TestBoundedGatewayStateDropsOldestUsedInvites(t *testing.T) {
	state := server.NewMemoryState()
	bounded := boundedState{state}
	if err := bounded.Update(func(edit *server.StateEdit) error {
		for index := range maxInvites {
			usedAt := int64(5000 - index)
			edit.PutInvite(server.InviteRecord{InviteID: strconv.Itoa(index), UsedBy: "someone", UsedAt: &usedAt})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := bounded.Update(func(edit *server.StateEdit) error {
		edit.PutInvite(server.InviteRecord{InviteID: "open"})
		return nil
	}); err != nil {
		t.Fatalf("used invites block a new one: %v", err)
	}
	if _, ok := state.LookupInvite("open"); !ok || len(state.View().Invites) != maxInvites {
		t.Fatalf("stored invites = %d, open one found = %v", len(state.View().Invites), ok)
	}
	if _, ok := state.LookupInvite(strconv.Itoa(maxInvites - 1)); ok {
		t.Fatal("a newer used invite was dropped instead of the oldest")
	}
}

// One host must not shut the others out of a port on the network.
func TestGatewayLimitsOneSource(t *testing.T) {
	for listen, want := range map[string]int{"127.0.0.1:1": 0, "[::1]:1": 0, "0.0.0.0:1": 2, "203.0.113.7:1": 2} {
		if got := perSourceConnections(listen, 4); got != want {
			t.Errorf("perSourceConnections(%s) = %d, want %d", listen, got, want)
		}
	}
	for address, want := range map[string]string{"203.0.113.7:5": "203.0.113.7", "[::ffff:203.0.113.7]:5": "203.0.113.7", "[2001:db8:1:2:3::4]:5": "2001:db8:1:2::/64"} {
		if got := source(address); got != want {
			t.Errorf("source(%s) = %s, want %s", address, got, want)
		}
	}

	inner := &scriptedListener{}
	for _, from := range []string{"203.0.113.7:1", "203.0.113.7:2", "203.0.113.7:3", "198.51.100.1:1"} {
		inner.conns = append(inner.conns, &scriptedConn{from: from})
	}
	limited := &boundedListener{Listener: inner, slots: make(chan struct{}, 8), timeout: time.Second, perSource: 2}
	var accepted []net.Conn
	for range 3 {
		c, err := limited.Accept()
		if err != nil {
			t.Fatal(err)
		}
		accepted = append(accepted, c)
	}
	if got := accepted[2].RemoteAddr().String(); got != "198.51.100.1:1" {
		t.Errorf("third connection from %s, want the other host", got)
	}
	_ = accepted[0].Close()
	inner.conns = append(inner.conns, &scriptedConn{from: "203.0.113.7:4"})
	if c, err := limited.Accept(); err != nil || c.RemoteAddr().String() != "203.0.113.7:4" {
		t.Error("a released connection does not free its place:", err)
	}

	handler := gatewayAdmissionHandler(gatewayconfig.Config{Listen: "0.0.0.0:1", MaxConcurrent: 4}, time.Second, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	call := func(from string) int {
		request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		request.RemoteAddr = from
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder.Code
	}
	refused := 0
	for range 3 * gatewayAdmissionRate {
		if call("203.0.113.7:9") == http.StatusServiceUnavailable {
			refused++
		}
	}
	// A new second may start on the way, which only admits more of the flood.
	if refused == 0 || call("198.51.100.1:9") != http.StatusOK {
		t.Errorf("refused %d of the flood; the other host must be served", refused)
	}
}

type scriptedListener struct {
	net.Listener
	conns []net.Conn
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, net.ErrClosed
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}

type scriptedConn struct {
	net.Conn
	from string
}

func (c *scriptedConn) RemoteAddr() net.Addr      { return scriptedAddr(c.from) }
func (*scriptedConn) SetDeadline(time.Time) error { return nil }
func (*scriptedConn) Close() error                { return nil }

type scriptedAddr string

func (scriptedAddr) Network() string  { return "tcp" }
func (a scriptedAddr) String() string { return string(a) }
