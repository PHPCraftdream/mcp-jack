package eventsreceiver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/webhook"
)

const configLimit = 16384

// listening is told the bound address; tests replace it.
var listening = func(net.Addr) {}

// shuttingDown is called once the listener is closed; tests replace it.
var shuttingDown = func() {}

// shutdownGrace bounds the wait for deliveries in flight after cancellation.
var shutdownGrace = 5 * time.Second

type subscription struct {
	ID          string `json:"id"`
	Secret      string `json:"secret"`
	CallbackURL string `json:"callback_url"`
}
type config struct {
	Version               int               `json:"version"`
	Listen                string            `json:"listen"`
	TLSCertFile           string            `json:"tls_cert_file"`
	TLSKeyFile            string            `json:"tls_key_file"`
	CallbackPath          string            `json:"callback_path"`
	StateFile             string            `json:"state_file"`
	Subscriptions         []subscription    `json:"subscriptions"`
	EnforceServerIdentity bool              `json:"enforce_server_identity"`
	MCPServerKID          string            `json:"mcp_server_kid"`
	MCPServerPublicKey    string            `json:"mcp_server_public_key"`
	ServerKeys            []json.RawMessage `json:"server_keys"`
	MCPURL                string            `json:"mcp_url"`
	CardURL               string            `json:"card_url"`
	WebhookKeyCheck       json.RawMessage   `json:"webhook_key_check,omitempty"`
	JackAudience          string            `json:"jack_audience"`
	AllowPendingSecret    bool              `json:"allow_pending_secret"`
}

type stringList []string

func (values *stringList) String() string { return strings.Join(*values, ",") }
func (values *stringList) Set(value string) error {
	*values = append(*values, value)
	return nil
}

// Run receives until ctx ends. Events go to out; diag gets fixed lines only.
// After ctx ends it waits at most shutdownGrace for deliveries in flight and
// returns an error if the output failed or is still blocked. A blocked write to
// out is then abandoned: it may outlive Run, but never writes the receipt log.
func Run(ctx context.Context, args []string, out, diag io.Writer) error {
	return eventsReceive(ctx, args, out, &diagnostics{out: diag})
}

func eventsReceive(ctx context.Context, args []string, out io.Writer, diag *diagnostics) error {
	fs := flag.NewFlagSet("events receive", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "")
	listen := fs.String("listen", "", "")
	cert := fs.String("tls-cert", "", "")
	key := fs.String("tls-key", "", "")
	callback := fs.String("callback-path", "", "")
	var subscriptionIDs stringList
	fs.Var(&subscriptionIDs, "subscription", "")
	jackAudience := fs.String("jack-audience", "", "")
	mcpServerKID := fs.String("mcp-server-kid", "", "")
	mcpServerPublicKey := fs.String("mcp-server-public-key", "", "")
	serverKeysFile := fs.String("server-keys", "", "")
	mcpURL := fs.String("mcp-url", "", "")
	cardURL := fs.String("card-url", "", "")
	webhookKeyCheckFile := fs.String("webhook-key-check", "", "")
	httpTest := fs.Bool("loopback-http-test", false, "")
	allowPendingSecret := fs.Bool("allow-pending-secret", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *cfgPath == "" {
		return command.ErrConfig
	}
	var c config
	e := storage.DecodeConfig(*cfgPath, &c)
	if e != nil || c.Version != 1 {
		return command.ErrConfig
	}
	if bytes.Equal(bytes.TrimSpace(c.WebhookKeyCheck), []byte("null")) {
		c.WebhookKeyCheck = nil
	}
	if *allowPendingSecret {
		c.AllowPendingSecret = true
	}
	if *listen != "" {
		c.Listen = *listen
	}
	if *cert != "" {
		c.TLSCertFile = *cert
	}
	if *key != "" {
		c.TLSKeyFile = *key
	}
	if *callback != "" {
		c.CallbackPath = *callback
	}
	if len(subscriptionIDs) != 0 {
		selected := make(map[string]bool, len(subscriptionIDs))
		for _, id := range subscriptionIDs {
			if id == "" || selected[id] {
				return command.ErrConfig
			}
			selected[id] = true
		}
		filtered := make([]subscription, 0, len(selected))
		for _, item := range c.Subscriptions {
			if selected[item.ID] {
				filtered = append(filtered, item)
				delete(selected, item.ID)
			}
		}
		if len(selected) != 0 || len(filtered) == 0 {
			return command.ErrConfig
		}
		c.Subscriptions = filtered
	}
	if *jackAudience != "" {
		c.JackAudience = *jackAudience
	}
	if *mcpServerKID != "" {
		c.MCPServerKID = *mcpServerKID
	}
	if *mcpServerPublicKey != "" {
		c.MCPServerPublicKey = *mcpServerPublicKey
	}
	if *mcpURL != "" {
		c.MCPURL = *mcpURL
	}
	if *cardURL != "" {
		c.CardURL = *cardURL
	}
	if *serverKeysFile != "" {
		data, er := storage.ReadPrivate(*serverKeysFile, configLimit)
		if er != nil || json.Unmarshal(data, &c.ServerKeys) != nil {
			return command.ErrConfig
		}
	}
	if *webhookKeyCheckFile != "" {
		data, er := storage.ReadPrivate(*webhookKeyCheckFile, configLimit)
		if er != nil {
			return command.ErrConfig
		}
		c.WebhookKeyCheck = json.RawMessage(data)
	}
	if e = validate(&c, *httpTest); e != nil {
		return e
	}
	if !*httpTest {
		if _, e = tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile); e != nil {
			return command.ErrConfig
		}
		if _, e = storage.ReadPrivate(c.TLSKeyFile, 1<<20); e != nil {
			return command.ErrConfig
		}
	}
	unlock, e := storage.LockState(c.StateFile)
	if e != nil {
		return e
	}
	defer unlock()
	// A compaction cut off by a crash leaves its unused copy behind.
	_ = os.Remove(c.StateFile + storage.ReplaceSuffix)
	stateInfo, stateErr := os.Lstat(c.StateFile)
	if os.IsNotExist(stateErr) {
		if e = storage.Exclusive(c.StateFile, nil); e != nil {
			return command.ErrConfig
		}
	} else if stateErr != nil || !stateInfo.Mode().IsRegular() {
		return command.ErrConfig
	}
	stateData, e := storage.ReadPrivate(c.StateFile, stateLimit)
	if e != nil {
		return command.ErrConfig
	}
	records := completeRecords(stateData)
	receipts, e := loadReceipts(records)
	if e != nil {
		return command.ErrConfig
	}
	previouslyAccepted, previouslyTerminated := restoreReceiverState(records)
	// Records without a time are no younger than the last write.
	written, e := os.Stat(c.StateFile)
	if e != nil {
		return command.ErrConfig
	}
	f, e := openReceiptLog(c.StateFile)
	if e != nil {
		return command.ErrConfig
	}
	// New records go at the end of the log, so the cut comes first.
	if len(records) != len(stateData) {
		if f.Truncate(int64(len(records))) != nil || f.Sync() != nil {
			_ = f.Close()
			return command.ErrConfig
		}
		diag.line(diagTorn)
	}
	sink := newReceiptSink(c.StateFile, f, out, diag, receipts, written.ModTime())
	defer sink.close()
	secrets := make([]webhook.Secret, 0, len(c.Subscriptions))
	routed := make([]string, 0, len(c.Subscriptions))
	callbacks := make(map[string]string)
	for _, s := range c.Subscriptions {
		if s.ID == "" {
			if !c.AllowPendingSecret || s.Secret == "" || s.CallbackURL == "" {
				return command.ErrConfig
			}
			raw, er := webhook.SecretKey(s.Secret)
			if er != nil {
				return command.ErrConfig
			}
			secrets = append(secrets, webhook.Secret{SubscriptionID: "", Key: raw, CallbackURL: s.CallbackURL})
			continue
		}
		raw, er := webhook.SecretKey(s.Secret)
		if er != nil {
			return command.ErrConfig
		}
		secrets = append(secrets, webhook.Secret{SubscriptionID: s.ID, Key: raw})
		routed = append(routed, s.ID)
		if s.CallbackURL != "" {
			callbacks[s.ID] = s.CallbackURL
		}
	}
	var keys webhook.KeySource = webhook.StaticKeySource(nil)
	if len(c.ServerKeys) > 0 {
		parsed, _ := webhook.AcceptJWKSet(c.ServerKeys, webhook.CardOptions{MCPServerKID: c.MCPServerKID, MCPServerPublicKey: c.MCPServerPublicKey})
		keys = webhook.StaticKeySource(parsed)
	}
	var cardSource *webhook.CardSource
	if c.CardURL != "" || c.MCPURL != "" {
		client := webhook.NewDeliveryClient(webhook.DeliveryConfig{})
		src, er := webhook.NewCardSource(webhook.CardSourceConfig{Client: client, MCPURL: c.MCPURL, CardURL: c.CardURL, Options: webhook.CardOptions{MCPServerKID: c.MCPServerKID, MCPServerPublicKey: c.MCPServerPublicKey}})
		if er != nil {
			return command.ErrConfig
		}
		if cardErr := src.Refresh(ctx); cardErr != nil {
			return command.ErrConfig
		}
		cardSource = src
		keys = src
	}
	jackCfg := (*webhook.JackConfig)(nil)
	if c.JackAudience != "" {
		jackCfg = &webhook.JackConfig{Aud: c.JackAudience, CallbackURLs: callbacks}
	}
	r, e := webhook.NewReceiver(webhook.ReceiverConfig{Secrets: secrets, Routed: routed, PreviouslyAccepted: previouslyAccepted, PreviouslyTerminated: previouslyTerminated, Keys: keys, EnforceServerIdentity: c.EnforceServerIdentity, MCPServerKID: c.MCPServerKID, MCPServerPublicKey: c.MCPServerPublicKey, Jack: jackCfg, WebhookKey: webhook.WebhookKeyCheck{Required: len(c.WebhookKeyCheck) > 0, ToolResult: c.WebhookKeyCheck}, Enqueue: func(m webhook.ReceivedMessage) error {
		// The SDK has authenticated and validated this receipt before Enqueue.
		return sink.record(m)
	}})
	if e != nil {
		return command.ErrConfig
	}
	if f, ok := out.(interface{ Flush() }); ok {
		f.Flush()
	}
	var refreshCtx context.Context
	var stopRefresh context.CancelFunc
	refreshDone := make(chan struct{})
	close(refreshDone)
	if cardSource != nil {
		refreshCtx, stopRefresh = context.WithCancel(ctx)
		refreshDone = make(chan struct{})
		go refreshServerCard(refreshCtx, cardSource, refreshDone)
		defer func() {
			stopRefresh()
			<-refreshDone
		}()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != c.CallbackPath {
			http.NotFound(w, req)
			return
		}
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		webhook.NewHTTPHandler(r).ServeHTTP(w, req)
	})
	listener, listenErr := net.Listen("tcp", c.Listen)
	if listenErr != nil {
		return command.ErrConfig
	}
	listening(listener.Addr())
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, ErrorLog: log.New(serverErrors{diag}, "", 0)}
	server.RegisterOnShutdown(shuttingDown)
	serveErr := make(chan error, 1)
	go func() {
		if *httpTest {
			serveErr <- server.Serve(listener)
		} else {
			serveErr <- server.ServeTLS(listener, c.TLSCertFile, c.TLSKeyFile)
		}
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if server.Shutdown(shutdownCtx) != nil {
			_ = server.Close()
		}
		return sink.stop()
	case <-sink.failed:
		_ = server.Close()
		return ErrOutput
	case serveErr := <-serveErr:
		if errors.Is(serveErr, http.ErrServerClosed) {
			return sink.stop()
		}
		return command.ErrConfig
	}
}

func refreshServerCard(ctx context.Context, source *webhook.CardSource, done chan<- struct{}) {
	defer close(done)
	interval := source.TTL() / 2
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	if interval > time.Hour {
		interval = time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_ = source.Refresh(refreshCtx)
			cancel()
		}
	}
}

func validate(c *config, httpTest bool) error {
	if c.Listen == "" || c.CallbackPath == "" || c.StateFile == "" || !filepath.IsAbs(c.StateFile) || !strings.HasPrefix(c.CallbackPath, "/") || c.CallbackPath == "/" || strings.ContainsAny(c.CallbackPath, "?#") {
		return command.ErrConfig
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil {
		return command.ErrConfig
	}
	ip := net.ParseIP(host)
	if httpTest {
		if ip == nil || !ip.IsLoopback() || c.TLSCertFile != "" || c.TLSKeyFile != "" {
			return command.ErrConfig
		}
	} else if c.TLSCertFile == "" || c.TLSKeyFile == "" || !filepath.IsAbs(c.TLSCertFile) || !filepath.IsAbs(c.TLSKeyFile) {
		return command.ErrConfig
	}
	if c.EnforceServerIdentity && len(c.ServerKeys) == 0 && c.CardURL == "" {
		return command.ErrConfig
	}
	if c.CardURL != "" && c.MCPURL == "" {
		return command.ErrConfig
	}
	if len(c.Subscriptions) == 0 {
		return command.ErrConfig
	}
	seen := map[string]bool{}
	seenPending := false
	for _, s := range c.Subscriptions {
		if s.ID == "" {
			if !c.AllowPendingSecret || s.Secret == "" || s.CallbackURL == "" || seenPending {
				return command.ErrConfig
			}
			seenPending = true
			continue
		}
		if s.Secret == "" || seen[s.ID] {
			return command.ErrConfig
		}
		seen[s.ID] = true
	}
	return nil
}
