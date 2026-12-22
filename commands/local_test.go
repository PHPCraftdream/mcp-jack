package commands_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/commands"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/cmdtest"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/serverkey"
	"github.com/PHPCraftdream/mcp-jack/rotation"
	"github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
)

type outputFunc func([]byte) (int, error)

func (write outputFunc) Write(data []byte) (int, error) { return write(data) }

// runWithFailingOutput expects a single write attempt and the local diagnostic.
func runWithFailingOutput(t *testing.T, args []string) {
	t.Helper()
	writes := 0
	out := outputFunc(func([]byte) (int, error) {
		writes++
		return 0, errors.New("broken output")
	})
	var diagnostics bytes.Buffer
	if commands.Run(context.Background(), args, commands.Options{Stdout: out, Stderr: &diagnostics}) != 1 || diagnostics.String() != configLine || writes != 1 {
		t.Fatalf("%q after %d writes", diagnostics.String(), writes)
	}
}

func publicEnvelope(t *testing.T) []byte {
	t.Helper()
	_, public, err := userkey.IssueLocalPair()
	if err != nil {
		t.Fatal(err)
	}
	document, err := userkey.ExportPublicEnvelope(public)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists: %v", filepath.Base(path), err)
	}
}

func TestKeygen(t *testing.T) {
	dir := cmdtest.PrivateDir(t)
	for _, role := range []string{"server", "user"} {
		secret, public := filepath.Join(dir, role+".seed"), filepath.Join(dir, role+".public")
		args := []string{"keygen", role, "--secret", secret, "--public", public}
		if succeed(t, args...) != "" {
			t.Fatal("keygen wrote to the output")
		}
		seed, document := read(t, secret), read(t, public)
		if len(seed) != ed25519.SeedSize || bytes.HasSuffix(document, []byte("\n")) {
			t.Fatal("file contents")
		}
		key := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if role == "server" {
			if string(document) != `{"server_public_key":"`+jack.EncodeBase64URL(key)+`","server_kid":"`+jack.KeyID(key)+`"}` {
				t.Fatalf("server public file = %s", document)
			}
		} else if retained, err := userkey.ImportServerPublicEnvelope(document); err != nil || retained.KID() != jack.KeyID(key) {
			t.Fatal("public envelope", err)
		}
		refuse(t, configLine, args...)
		second := filepath.Join(dir, role+".second")
		refuse(t, configLine, "keygen", role, "--secret", secret, "--public", second)
		absent(t, second)
		refuse(t, configLine, "keygen", role, "--secret", second, "--public", public)
		absent(t, second)
		refuse(t, configLine, "keygen", role, "--secret", second, "--public", second)
		absent(t, second)
		missing := filepath.Join(dir, "missing", "file")
		refuse(t, configLine, "keygen", role, "--secret", second, "--public", missing)
		absent(t, second)
		if !bytes.Equal(read(t, secret), seed) || !bytes.Equal(read(t, public), document) {
			t.Fatal("an existing file changed")
		}
	}
}

func TestBootstrap(t *testing.T) {
	dir := cmdtest.PrivateDir(t)
	state, invite := filepath.Join(dir, "state.json"), filepath.Join(dir, "invite")
	if succeed(t, "bootstrap", "--state", state, "--invite-file", invite) != "" {
		t.Fatal("bootstrap wrote to the output")
	}
	code, document := read(t, invite), read(t, state)
	key, err := jack.InviteKey(string(code))
	if err != nil {
		t.Fatal(err)
	}
	shape := regexp.MustCompile(`^\{"version":1,"keys":\[\],"invites":\[\{"invite_id":"` + jack.KeyID(key.Public().(ed25519.PublicKey)) + `","admin":true,"created_by":"bootstrap","created_at":(\d+),"expires_at":(\d+)\}\]\}$`)
	if len(code) != 43 || !shape.Match(document) {
		t.Fatalf("state = %s", document)
	}
	loaded, err := server.OpenFileState(state)
	if err != nil || len(loaded.View().Invites) != 1 || loaded.View().Invites[0].ExpiresAt-loaded.View().Invites[0].CreatedAt != 900 {
		t.Fatal("state does not load", err)
	}
	absent(t, state+".owner")
	other := filepath.Join(dir, "other")
	refuse(t, configLine, "bootstrap", "--state", state, "--invite-file", other)
	absent(t, other)
	absent(t, state+".owner")
	refuse(t, configLine, "bootstrap", "--state", other, "--invite-file", invite)
	absent(t, other)
	refuse(t, configLine, "bootstrap", "--state", other, "--invite-file", other)
	locked := filepath.Join(dir, "locked")
	cmdtest.Save(t, dir, "locked.owner", []byte("jack owner\n"))
	refuse(t, configLine, "bootstrap", "--state", locked, "--invite-file", other)
	absent(t, locked)
	absent(t, other)
	if !bytes.Equal(read(t, state), document) || !bytes.Equal(read(t, invite), code) || string(read(t, locked+".owner")) != "jack owner\n" {
		t.Fatal("an existing file changed")
	}
}

func TestPOSIXFileRules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissions are not checked on Windows")
	}
	dir := cmdtest.PrivateDir(t)
	config := cmdtest.NonceConfig(t, dir, filepath.Join(dir, "nonces.db"), "d", 30)
	initialize := []string{"nonce-init-unused", "--config", config, "--confirm-unused-deployment", "d"}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(config, link); err != nil {
		t.Fatal(err)
	}
	refuse(t, configLine, "nonce-init-unused", "--config", link, "--confirm-unused-deployment", "d")
	for _, mode := range []os.FileMode{0640, 0400, 0700} {
		if err := os.Chmod(config, mode); err != nil {
			t.Fatal(err)
		}
		refuse(t, configLine, initialize...)
	}
	if err := os.Chmod(config, 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0750, 0755} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		refuse(t, configLine, initialize...)
		refuse(t, configLine, "keygen", "user", "--secret", filepath.Join(dir, "s"), "--public", filepath.Join(dir, "p"))
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	succeed(t, initialize...)
	secret := filepath.Join(dir, "s")
	succeed(t, "keygen", "user", "--secret", secret, "--public", filepath.Join(dir, "p"))
	for _, path := range []string{secret, filepath.Join(dir, "p")} {
		if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("created file mode", err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, "nonces.db"), 0644); err != nil {
		t.Fatal(err)
	}
	refuse(t, configLine, "nonce-inspect", "--config", config)
}

func TestNonceInitAndInspect(t *testing.T) {
	dir := cmdtest.PrivateDir(t)
	store := filepath.Join(dir, "nonces.db")
	config := cmdtest.NonceConfig(t, dir, store, "deploy<&>", 120)
	refuse(t, configLine, "nonce-init-unused", "--config", config, "--confirm-unused-deployment", "wrong")
	refuse(t, configLine, "nonce-inspect", "--config", config)
	absent(t, store)
	initialize := []string{"nonce-init-unused", "--config", config, "--confirm-unused-deployment", "deploy<&>"}
	if succeed(t, initialize...) != "" {
		t.Fatal("init wrote to the output")
	}
	before := read(t, store)
	refuse(t, configLine, initialize...)
	out := succeed(t, "nonce-inspect", "--config", config)
	shape := regexp.MustCompile(`^\{"version":1,"deployment_id":"deploy<&>","store_id":"[A-Za-z0-9_-]{22}","store_generation":1,"owner_generation":1,"window":120,"high_water":\d+,"dirty":false,"unsafe":false,"hash":"[A-Za-z0-9_-]{43}","live":\[\],"intents":\[\],"tombstones":\[\]\}` + "\n$")
	if !shape.MatchString(out) {
		t.Fatalf("report = %q", out)
	}
	runWithFailingOutput(t, []string{"nonce-inspect", "--config", config})
	if !bytes.Equal(before, read(t, store)) {
		t.Fatal("repeat init or inspection rewrote the store")
	}
	options := durable.Options{DeploymentID: "deploy<&>", Window: 120}
	owner, err := durable.Open(store, options)
	if err != nil {
		t.Fatal(err)
	}
	owner.Fence()
	_ = owner.Close()
	if !strings.Contains(succeed(t, "nonce-inspect", "--config", config), `"dirty":true`) {
		t.Fatal("dirty flag hidden")
	}
	if reopened, err := durable.Open(store, options); !errors.Is(err, durable.ErrRecoveryRequired) {
		if reopened != nil {
			reopened.Fence()
			_ = reopened.Close()
		}
		t.Fatal("inspection permitted a start", err)
	}
}

func TestNonceReconcileTerminal(t *testing.T) {
	config, receiptPath, store, options, before := cmdtest.RecoveryFixture(t)
	receipt := before.Live[0]
	dir := filepath.Dir(config)
	invoke := func(want, hash, path, intent string) {
		t.Helper()
		args := []string{"nonce-reconcile-terminal", "--config", config, "--expected-hash", hash, "--receipt-file", path, "--confirm-no-redelivery", intent}
		r := run(t, context.Background(), args...)
		if r.stderr != want || r.stdout != "" {
			t.Fatalf("reconcile: %q %q", r.stderr, r.stdout)
		}
	}
	unchanged := func() {
		t.Helper()
		if after, err := durable.InspectRecovery(store, options); err != nil || after.Hash != before.Hash {
			t.Fatal("a refused command changed the store", err)
		}
	}
	invoke(configLine, before.Hash, receiptPath, "wrong")
	invoke(configLine, jack.EncodeBase64URL(make([]byte, 32)), receiptPath, receipt.IntentID)
	unchanged()

	// The receipt is read exactly as nonce-inspect wrote it.
	out := succeed(t, "nonce-inspect", "--config", config)
	var report struct {
		Live []json.RawMessage `json:"live"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Live) != 1 {
		t.Fatal("report", err)
	}
	printed := cmdtest.Save(t, dir, "printed.json", report.Live[0])
	for name, mutate := range map[string]func(map[string]any){
		"missing":   func(m map[string]any) { delete(m, "high_water") },
		"null":      func(m map[string]any) { m["high_water"] = nil },
		"unknown":   func(m map[string]any) { m["extra"] = 0 },
		"case":      func(m map[string]any) { m["HighWater"] = m["high_water"]; delete(m, "high_water") },
		"fraction":  func(m map[string]any) { m["high_water"] = json.RawMessage("100.0") },
		"operation": func(m map[string]any) { m["operation_id"] = "AAAA" },
		"array":     func(m map[string]any) { m["operation_id"] = make([]int, 16) },
		"negative":  func(m map[string]any) { m["store_generation"] = -1 },
		"version":   func(m map[string]any) { m["version"] = uint64(1<<32 + 1) },
		"different": func(m map[string]any) { m["signature"] = "x" },
	} {
		changed := cmdtest.Receipt(receipt)
		mutate(changed)
		invoke(configLine, before.Hash, cmdtest.SaveJSON(t, dir, name+".json", changed), receipt.IntentID)
		unchanged()
	}
	invoke("", before.Hash, printed, receipt.IntentID)
	after, err := durable.InspectRecovery(store, options)
	if err != nil || !after.Dirty || after.Unsafe != before.Unsafe || after.HighWater != before.HighWater || len(after.Live) != 0 || len(after.Tombstones) != 1 || after.Tombstones[0] != receipt {
		t.Fatal("reconciliation changed a gate or the receipt", err)
	}
	invoke(configLine, before.Hash, receiptPath, receipt.IntentID)
	if reopened, err := durable.Open(store, options); err == nil || reopened != nil {
		t.Fatal("reconciliation permitted a start")
	}
}

func TestServerKeyInitAndStatus(t *testing.T) {
	path, config := cmdtest.CLIProfile(t)
	status := []string{"server-key-status", "--config", path}
	refuse(t, configLine, status...)
	for _, confirmed := range [][2]string{{"wrong", config.Aud}, {config.Endpoint, "wrong"}} {
		refuse(t, configLine, "server-key-init-unused", "--config", path, "--confirm-unused-endpoint", confirmed[0], "--confirm-unused-aud", confirmed[1])
	}
	absent(t, config.StoreFile)
	if succeed(t, cmdtest.InitArgs(path, config)...) != "" {
		t.Fatal("init wrote to the output")
	}
	before := read(t, config.StoreFile)
	refuse(t, configLine, cmdtest.InitArgs(path, config)...)
	out := succeed(t, status...)
	shape := regexp.MustCompile(`^\{"store_id":"[A-Za-z0-9_-]+","owner_generation":\d+,"window":30,"high_water":\d+,"clock_revision":\d+,"unsafe":false,"dirty":false,"fenced":false,"state_revision":1,"head_ordinal":0,"head_hash":"-","retained_keys":1,"publication_present":false\}` + "\n$")
	if !shape.MatchString(out) || strings.Contains(out, config.AnchorReference) {
		t.Fatalf("status = %q", out)
	}
	if !bytes.Equal(before, read(t, config.StoreFile)) {
		t.Fatal("status or a repeated init rewrote the store")
	}
	_, options, err := serverkey.OfflineServerKeyProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := durable.OpenServer(config.StoreFile, options)
	if err != nil {
		t.Fatal(err)
	}
	refuse(t, configLine, status...)
	owner.Fence()
	if owner.Close() == nil {
		t.Fatal("fixture did not keep the dirty epoch")
	}
	dirty := read(t, config.StoreFile)
	if !strings.Contains(succeed(t, status...), `"dirty":true`) || !bytes.Equal(dirty, read(t, config.StoreFile)) {
		t.Fatal("status repaired or hid the dirty flag")
	}
	if reopened, err := durable.OpenServer(config.StoreFile, options); err == nil || reopened != nil {
		t.Fatal("status permitted serving")
	}
}

func TestServerKeyAnnounce(t *testing.T) {
	path, config := cmdtest.SigningProfile(t)
	seed := read(t, config.Signers[3].SeedFile)
	if err := os.Remove(config.Signers[3].SeedFile); err != nil {
		t.Fatal(err)
	}
	// Init and status read no seed file.
	succeed(t, cmdtest.InitArgs(path, config)...)
	succeed(t, "server-key-status", "--config", path)
	before := read(t, config.StoreFile)
	announce := func(i int) []string { return cmdtest.AnnounceArgs(path, config.Signers[i]) }
	refuse(t, configLine, announce(1)...)
	cmdtest.Save(t, filepath.Dir(path), filepath.Base(config.Signers[3].SeedFile), bytes.Repeat([]byte{99}, 32))
	refuse(t, configLine, announce(1)...)
	unknown := config.Signers[1]
	unknown.Reference = "other"
	refuse(t, configLine, cmdtest.AnnounceArgs(path, unknown)...)
	if err := os.WriteFile(config.Signers[3].SeedFile, seed, 0600); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, read(t, config.StoreFile)) {
		t.Fatal("a refused announcement changed the store")
	}
	shape := regexp.MustCompile(`^\{"ordinal":\d+,"hash":"[A-Za-z0-9_-]+","published_at":\d+,"activates_at":\d+,"state_revision":\d+,"record":"[^"]+"\}` + "\n$")
	var records [][]byte
	for _, i := range []int{1, 2} {
		out := succeed(t, announce(i)...)
		var publication serverkey.ServerKeyPublication
		if !shape.MatchString(out) || json.Unmarshal([]byte(out), &publication) != nil {
			t.Fatalf("publication = %q", out)
		}
		for _, signer := range config.Signers {
			if strings.Contains(out, signer.SeedFile) || strings.Contains(out, signer.Reference) {
				t.Fatal("publication exposes custody")
			}
		}
		noSecrets(t, out, read(t, config.Signers[i].SeedFile))
		records = append(records, []byte(publication.Record))
	}
	_, options, err := serverkey.OfflineServerKeyProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotation.VerifyChain(records, options.Binding, options.Checkpoint, nil); err != nil {
		t.Fatal(err)
	}
	refuse(t, configLine, announce(2)...)
	owner, err := durable.OpenServer(config.StoreFile, options)
	if err != nil {
		t.Fatal(err)
	}
	refuse(t, configLine, announce(3)...)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	// An output failure does not undo the publication.
	runWithFailingOutput(t, announce(3))
	report, err := durable.InspectServer(config.StoreFile, options)
	if err != nil || report.HeadOrdinal != 3 || report.Dirty {
		t.Fatal("publication was rolled back", err)
	}
}
