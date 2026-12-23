// Command encryptionserver is the server program of interop/encryption/contract.md.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/server"
)

func fail(err error) {
	fmt.Fprintf(os.Stderr, "encryptionserver: %v\n", err)
	os.Exit(1)
}

var output sync.Mutex

func emit(value any) {
	line, err := json.Marshal(value)
	if err != nil {
		fail(err)
	}
	output.Lock()
	defer output.Unlock()
	fmt.Println(string(line))
}

type message struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string `json:"name"`
		Arguments struct {
			Text string `json:"text"`
		} `json:"arguments"`
	} `json:"params"`
}

func headerOrNull(r *http.Request, name string) any {
	if values := r.Header.Values(name); len(values) > 0 {
		return values[0]
	}
	return nil
}

func handle(w http.ResponseWriter, r *http.Request) {
	var in message
	if r.Method != http.MethodGet {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	executed := in.Params.Name
	if executed == "" {
		executed = in.Method
	}
	if r.Method == http.MethodGet {
		executed = "GET"
	}
	emit(map[string]any{"executed": executed, "encrypted": server.EncryptedFromContext(r.Context())})

	text := in.Params.Arguments.Text
	reply := func(status int, value any) {
		body, _ := json.Marshal(value)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
	switch {
	case r.Method == http.MethodGet:
		reply(http.StatusOK, struct{}{})
	case in.ID == nil:
		w.WriteHeader(http.StatusAccepted)
	case executed == "app.fail":
		reply(http.StatusForbidden, map[string]any{"error": map[string]any{"code": "application_denied", "message": text}})
	case executed == "app.unknown-session":
		reply(http.StatusConflict, map[string]any{"error": map[string]any{"code": "encryption_session_unknown", "message": ""}})
	case executed == "app.stream":
		w.Header().Set("Content-Type", "text/event-stream")
		for _, event := range []map[string]any{
			{"jsonrpc": "2.0", "method": "notifications/progress", "params": map[string]any{"message": text}},
			{"jsonrpc": "2.0", "id": in.ID, "result": map[string]any{"text": text}},
		} {
			data, _ := json.Marshal(event)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
		}
	default:
		w.Header().Set("Mcp-Session-Id", text)
		reply(http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": in.ID, "result": map[string]any{
			"content": []any{},
			"structuredContent": map[string]any{
				"text": text, "version": headerOrNull(r, "MCP-Protocol-Version"), "session": headerOrNull(r, "Mcp-Session-Id"),
				"method": headerOrNull(r, "Mcp-Method"), "name": headerOrNull(r, "Mcp-Name"),
			},
		}})
	}
}

func main() {
	aud := flag.String("aud", "", "audience")
	statePath := flag.String("state", "", "registry file")
	seedHex := flag.String("server-seed-hex", "", "server seed")
	mode := flag.String("encryption", "off", "off, optional or required")
	perKey := flag.Int("sessions-per-key", 0, "sessions of one key")
	seconds := flag.Int("session-seconds", 0, "session lifetime")
	durableFile := flag.String("durable-file", "", "durable nonce store")
	flag.Parse()

	seed, err := hex.DecodeString(*seedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		fail(fmt.Errorf("--server-seed-hex must be 32 bytes"))
	}
	state, err := server.OpenFileState(*statePath)
	if err != nil {
		fail(err)
	}
	config := server.Config{Aud: *aud, State: state, Native: server.NewNativeTools(server.NativeOptions{})}
	var store *durable.Store
	if *durableFile == "" {
		config.Nonces = server.NewNonceStore()
	} else {
		store = openStore(*durableFile, *aud)
		config.DurableNonces, config.Window = store, durableWindow
	}
	verifier, err := server.NewVerifier(config)
	if err != nil {
		fail(err)
	}
	modes := map[string]server.Encryption{
		"off": server.EncryptionOff, "optional": server.EncryptionOptional, "required": server.EncryptionRequired,
	}
	encryption, known := modes[*mode]
	if !known {
		fail(fmt.Errorf("unknown --encryption %q", *mode))
	}
	handler, err := server.NewHandler(server.HandlerConfig{
		Verifier: verifier, ServerKey: ed25519.NewKeyFromSeed(seed), Profile: server.Profile("both"), Encryption: encryption,
		Sessions: server.SessionLimits{PerKey: *perKey, Lifetime: time.Duration(*seconds) * time.Second},
	}, http.HandlerFunc(handle))
	if err != nil {
		fail(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail(err)
	}
	emit(map[string]any{"ready": true, "port": listener.Addr().(*net.TCPAddr).Port})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = srv.Close()
	}()
	if err := srv.Serve(listener); err != http.ErrServerClosed {
		fail(err)
	}
	if store != nil {
		if err := store.Close(); err != nil {
			fail(err)
		}
	}
}

const durableWindow = 30

// openStore opens the store at path and creates it on the first start.
func openStore(path, aud string) *durable.Store {
	options := durable.Options{DeploymentID: aud, Window: durableWindow}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := durable.InitializeUnused(path, options); err != nil {
			fail(err)
		}
	}
	store, err := durable.Open(path, options)
	if err != nil {
		fail(err)
	}
	return store
}
