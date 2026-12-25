//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/clitest"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/gateway"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/gatewayconfig"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/cmdrun"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// A gateway with encryption hands the upstream the decrypted request, and keeps
// its legacy header policy for what arrived inside the envelope.
func TestGatewayEncryption(t *testing.T) {
	t.Run("loopback", func(t *testing.T) { gatewayEncryption(t, modernFreeLoopbackAddress(t)) })
	// The gateway's own port on the network: plain HTTP and no certificate.
	t.Run("network", func(t *testing.T) { gatewayEncryption(t, freeNetworkAddress(t)) })
}

// freeNetworkAddress is a free port on an address other hosts could dial.
func freeNetworkAddress(t *testing.T) string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addresses {
		network, ok := a.(*net.IPNet)
		if !ok || network.IP.IsLoopback() || network.IP.To4() == nil {
			continue
		}
		listener, err := net.Listen("tcp", net.JoinHostPort(network.IP.String(), "0"))
		if err != nil {
			continue
		}
		defer listener.Close()
		return listener.Addr().String()
	}
	if os.Getenv("CI") != "" {
		t.Fatal("no network address besides loopback")
	}
	t.Skip("no network address besides loopback")
	return ""
}

func gatewayEncryption(t *testing.T, listen string) {
	dir := clitest.PrivateDir(t)
	const requestBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
	socket := clitest.UnixUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) != requestBody || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Jack-Name") != "alice" {
			t.Errorf("upstream got %q %v", body, r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	gatewayPublic, gatewayPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state, invite := filepath.Join(dir, "state.json"), filepath.Join(dir, "invite")
	if err := cmdrun.Bootstrap(state, invite); err != nil {
		t.Fatal(err)
	}
	signer, err := client.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	store, err := server.OpenFileState(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(e *server.StateEdit) error {
		e.PutKey(server.RegistryEntry{Kid: signer.KID(), PublicKey: jack.EncodeBase64URL(signer.PublicKey()), Name: "alice"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	path := clitest.SaveJSON(t, dir, "gateway.json", gatewayconfig.Config{Version: 1, Aud: "svc", ServerSeedFile: clitest.Save(t, dir, "gateway.seed", gatewayPrivate.Seed()), StateFile: state, Listen: listen, UpstreamSocket: socket, UpstreamURL: "http://upstream/mcp", CallTimeoutMS: clitest.CallTimeoutMS, MaxConcurrent: 4, Encryption: command.Encryption(jack.EncryptionRequired)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gateway.Run(ctx, path, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(clitest.Patience):
			t.Error("gateway did not stop")
		}
	})
	waitForModernGateway(t, listen)

	tr := client.NewTransport(nil, "svc", signer, gatewayPublic)
	tr.Encryption = jack.EncryptionRequired
	send := func(headers map[string]string) int {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+listen+"/mcp", strings.NewReader(requestBody))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		response, err := tr.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode
	}
	if status := send(nil); status != 200 {
		t.Fatal(status)
	}
	if status := send(map[string]string{"Mcp-Session-Id": "x"}); status != 400 {
		t.Fatal("unsupported metadata inside the envelope", status)
	}
}
