package commands_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/commands"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/cmdtest"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
	"github.com/PHPCraftdream/mcp-jack/server"
	"github.com/PHPCraftdream/mcp-jack/userkey"
)

// checkRequest pins the exact body; fresh values are matched and relabelled.
func checkRequest(t *testing.T, got request, era, tool, arguments string) {
	t.Helper()
	body := regexp.MustCompile(`"(invite_proof|proof)":"[A-Za-z0-9_-]+"`).ReplaceAllString(got.body, `"$1":"*"`)
	prefix := `{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{`
	suffix := `"arguments":` + arguments + `,"name":"` + tool + `"}}`
	version := "2025-11-25"
	if era == "modern" {
		version = "2026-07-28"
		if !strings.HasPrefix(body, prefix+`"_meta":{`) || !strings.HasSuffix(body, "},"+suffix) || got.header.Get("Mcp-Method") != "tools/call" || got.header.Get("Mcp-Name") != tool {
			t.Fatalf("modern request = %s", body)
		}
		var sorted any
		if err := json.Unmarshal([]byte(got.body), &sorted); err != nil {
			t.Fatal(err)
		}
		if canonical, err := json.Marshal(sorted); err != nil || string(canonical) != got.body {
			t.Fatalf("members are not sorted: %s", got.body)
		}
	} else if body != prefix+suffix || got.header.Get("Mcp-Method") != "" {
		t.Fatalf("request = %s\nwant %s", body, prefix+suffix)
	}
	if got.method != "POST" || got.header.Get("Content-Type") != "application/json" || got.header.Get("Accept") != "application/json, text/event-stream" ||
		got.header.Get("MCP-Protocol-Version") != version || len(got.header.Values("Jack-Auth")) != 1 {
		t.Fatalf("request headers = %v", got.header)
	}
}

func TestEveryRemoteCommandAgainstTheSDKServer(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		t.Run(era, func(t *testing.T) { testRemoteLifecycle(t, era) })
	}
}

func testRemoteLifecycle(t *testing.T, era string) {
	f := newFixture(t, era, true)
	calls := 0
	sent := func(tool, arguments string) {
		t.Helper()
		calls++
		if f.recorder.count() != calls {
			t.Fatalf("%s sent %d requests in total, want %d", tool, f.recorder.count(), calls)
		}
		checkRequest(t, f.recorder.last(t), era, tool, arguments)
	}
	want := func(got, expected string) {
		t.Helper()
		if got != expected {
			t.Fatalf("output = %q\nwant     %q", got, expected)
		}
		noSecrets(t, got, f.seed)
	}
	quote := strconv.Quote
	alice, _ := f.state.Lookup(f.kid)

	want(succeed(t, "whoami", "--config", f.config), `{"kid":"`+f.kid+`","name":"alice","admin":true,"not_before":null,"not_after":null}`+"\n")
	sent("jack.whoami", `{}`)

	_, public, err := userkey.IssueLocalPair()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := userkey.ExportPublicEnvelope(public)
	if err != nil {
		t.Fatal(err)
	}
	publicFile := cmdtest.Save(t, f.dir, "bob.public", envelope)
	bob, bobKey := public.KID(), jack.EncodeBase64URL(public.PublicKey())
	create := []string{"user-create", "--config", f.config, "--public", publicFile, "--name", "bob", "--admin", "false", "--not-after", "999999999999", "--not-before", "0"}
	want(succeed(t, create...), `{"kid":"`+bob+`"}`+"\n")
	sent("jack.admin.user.create", `{"admin":false,"name":"bob","not_after":999999999999,"not_before":0,"public_key":`+quote(bobKey)+`}`)
	refuse(t, statusLine("409"), create...)
	calls++
	bobEntry := func(admin string) string {
		return `{"kid":"` + bob + `","public_key":"` + bobKey + `","name":"bob","admin":` + admin + `,"not_before":0,"not_after":999999999999}`
	}
	want(succeed(t, "user-get", "--config", f.config, "--kid", bob), bobEntry("false")+"\n")
	sent("jack.admin.user.get", `{"kid":"`+bob+`"}`)
	for _, value := range []string{"true", "false"} {
		want(succeed(t, "user-set-admin", "--config", f.config, "--kid", bob, "--admin", value), `{"kid":"`+bob+`","admin":`+value+"}\n")
		sent("jack.admin.user.set_admin", `{"admin":`+value+`,"kid":"`+bob+`"}`)
	}
	want(succeed(t, "user-list", "--config", f.config),
		`[{"kid":"`+f.kid+`","public_key":"`+alice.PublicKey+`","name":"alice","admin":true,"not_before":null,"not_after":null},`+bobEntry("false")+"]\n")
	sent("jack.admin.user.list", `{}`)

	invitePath := filepath.Join(f.dir, "carol.invite")
	created := succeed(t, "invite-create", "--config", f.config, "--invite-file", invitePath, "--admin", "false", "--key-ttl-seconds", "60")
	sent("jack.admin.invite.create", `{"admin":false,"key_ttl_seconds":60,"ttl_seconds":3600}`)
	code, err := os.ReadFile(invitePath)
	if err != nil || len(code) != 43 || strings.Contains(created, string(code)) {
		t.Fatal("invite file", err)
	}
	stored := f.state.View().Invites[0]
	want(created, `{"invite_id":"`+stored.InviteID+`","expires_at":`+strconv.FormatInt(stored.ExpiresAt, 10)+"}\n")
	if stored.ExpiresAt-stored.CreatedAt != 3600 || stored.KeyTTLSeconds == nil || *stored.KeyTTLSeconds != 60 {
		t.Fatalf("invite policy = %+v", stored)
	}
	refuse(t, configLine, "invite-create", "--config", f.config, "--invite-file", invitePath, "--admin", "false")
	if again, _ := os.ReadFile(invitePath); !bytes.Equal(again, code) || f.recorder.count() != calls {
		t.Fatal("an existing invite file was touched or a request was sent")
	}
	second := filepath.Join(f.dir, "second.invite")
	succeed(t, "invite-create", "--config", f.config, "--invite-file", second, "--admin", "true", "--ttl-seconds", "120")
	sent("jack.admin.invite.create", `{"admin":true,"ttl_seconds":120}`)

	line := func(i server.InviteRecord) string {
		return `{"invite_id":"` + i.InviteID + `","admin":` + strconv.FormatBool(i.Admin) + `,"created_by":"` + f.kid + `","created_at":` + strconv.FormatInt(i.CreatedAt, 10) + `,"expires_at":` + strconv.FormatInt(i.ExpiresAt, 10)
	}
	byID := map[bool]server.InviteRecord{}
	for _, invite := range f.state.View().Invites {
		byID[invite.Admin] = invite
	}
	list := succeed(t, "invite-list", "--config", f.config)
	sent("jack.admin.invite.list", `{}`)
	forward := "[" + line(byID[false]) + "}," + line(byID[true]) + "}]\n"
	backward := "[" + line(byID[true]) + "}," + line(byID[false]) + "}]\n"
	if list != forward && list != backward {
		t.Fatalf("invite list = %q", list)
	}
	noSecrets(t, list, code)
	want(succeed(t, "invite-list-used", "--config", f.config), "[]\n")
	sent("jack.admin.invite.list", `{}`)
	want(succeed(t, "invite-revoke", "--config", f.config, "--invite-id", byID[true].InviteID), `{"invite_id":"`+byID[true].InviteID+`"}`+"\n")
	sent("jack.admin.invite.revoke", `{"invite_id":"`+byID[true].InviteID+`"}`)

	carol, carolKey, err := userkey.IssueLocalPair()
	if err != nil {
		t.Fatal(err)
	}
	carolConfig := f.configFor(t, "carol.json", func(c *transport.Config) { c.KeyFile = cmdtest.Save(t, f.dir, "carol.seed", carol.Secret()) })
	enroll := succeed(t, "enroll", "--config", carolConfig, "--invite-file", invitePath, "--name", "carol")
	want(enroll, "")
	entry, found := f.state.Lookup(carolKey.KID())
	if !found || entry.Name != "carol" || entry.Admin {
		t.Fatalf("enrolled entry = %+v", entry)
	}
	inviteKey, err := jack.InviteKey(string(code))
	if err != nil {
		t.Fatal(err)
	}
	sent("jack.enroll", `{"invite_key":"`+jack.EncodeBase64URL(inviteKey.Public().(ed25519.PublicKey))+`","invite_proof":"*","name":"carol","public_key":"`+entry.PublicKey+`"}`)
	noSecrets(t, f.recorder.last(t).body, code, carol.Secret())
	used := succeed(t, "invite-list-used", "--config", f.config)
	calls++
	record := f.state.View().Invites[0]
	want(used, "["+line(record)+`,"used_by":"`+carolKey.KID()+`","used_at":`+strconv.FormatInt(*record.UsedAt, 10)+"}]\n")
	want(succeed(t, "invite-list", "--config", f.config), "[]\n")
	calls++

	// A consumed invite: the SDK server answers an unknown key with an unsigned 401.
	stranger, _, err := userkey.IssueLocalPair()
	if err != nil {
		t.Fatal(err)
	}
	strangerConfig := f.configFor(t, "stranger.json", func(c *transport.Config) { c.KeyFile = cmdtest.Save(t, f.dir, "stranger.seed", stranger.Secret()) })
	refuse(t, enrollLine, "enroll", "--config", strangerConfig, "--invite-file", invitePath, "--name", "dave")
	refuse(t, remoteLine, "whoami", "--config", strangerConfig)
	refuse(t, statusLine("409"), "enroll", "--config", carolConfig, "--invite-file", invitePath, "--name", "carol-again")
	calls += 3

	want(succeed(t, "user-revoke", "--config", f.config, "--kid", bob), `{"kid":"`+bob+`"}`+"\n")
	sent("jack.admin.user.revoke", `{"kid":"`+bob+`"}`)
	refuse(t, statusLine("404"), "user-get", "--config", f.config, "--kid", bob)
	refuse(t, statusLine("409"), "user-revoke", "--config", f.config, "--kid", f.kid)
	refuse(t, statusLine("409"), "user-set-admin", "--config", f.config, "--kid", f.kid, "--admin", "false")
	refuse(t, statusLine("403"), "user-list", "--config", carolConfig)
	calls += 4

	newKey := filepath.Join(f.dir, "alice.next")
	rotated := succeed(t, "key-rotate", "--config", f.config, "--new-key-file", newKey)
	seed, err := os.ReadFile(newKey)
	if err != nil || len(seed) != 32 {
		t.Fatal("new key file", err)
	}
	next, err := userkey.ImportClientKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	want(rotated, `{"kid":"`+next.KID()+`"}`+"\n")
	sent("jack.key.rotate", `{"proof":"*","public_key":"`+jack.EncodeBase64URL(next.PublicKey())+`"}`)
	noSecrets(t, rotated+f.recorder.last(t).body, seed)
	if after, _ := os.ReadFile(f.config); !bytes.Contains(after, []byte("user.seed")) {
		t.Fatal("key-rotate changed the config")
	}
	refuse(t, remoteLine, "whoami", "--config", f.config)
	rotatedConfig := f.configFor(t, "rotated.json", func(c *transport.Config) { c.KeyFile = newKey })
	want(succeed(t, "whoami", "--config", rotatedConfig), `{"kid":"`+next.KID()+`","name":"alice","admin":true,"not_before":null,"not_after":null}`+"\n")
	calls += 2
	refuse(t, configLine, "key-rotate", "--config", rotatedConfig, "--new-key-file", newKey)
	if after, _ := os.ReadFile(newKey); !bytes.Equal(after, seed) || f.recorder.count() != calls {
		t.Fatal("an existing key file was touched or a request was sent")
	}
}

func TestKeyRotateKeepsTheKeyWhenTheAnswerIsLost(t *testing.T) {
	f := newFixture(t, "legacy", false)
	newKey := filepath.Join(f.dir, "next.seed")
	lost := httptest.NewServer(f.recorder.wrap(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if seed, err := os.ReadFile(newKey); err != nil || len(seed) != 32 {
			t.Error("the new key was not on disk before the request")
		}
		f.handler.ServeHTTP(httptest.NewRecorder(), q)
		panic(http.ErrAbortHandler)
	})))
	defer lost.Close()
	lostConfig := f.configFor(t, "lost.json", func(c *transport.Config) { c.Endpoint = lost.URL + "/mcp" })
	refuse(t, remoteLine, "key-rotate", "--config", lostConfig, "--new-key-file", newKey)
	if f.recorder.count() != 1 {
		t.Fatal("the request was repeated")
	}
	refuse(t, remoteLine, "whoami", "--config", f.config)
	succeed(t, "whoami", "--config", f.configFor(t, "next.json", func(c *transport.Config) { c.KeyFile = newKey }))
}

func TestClientKeyFormatsAndLocalRefusalsSendNothing(t *testing.T) {
	f := newFixture(t, "legacy", true)
	code := cmdtest.Save(t, f.dir, "code", []byte(jack.EncodeBase64URL(make([]byte, 32))))
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := userkey.IssueUserKey(userkey.ExpectedIdentity{URL: f.cfg.Endpoint, Aud: f.cfg.Aud, ServerPublicKey: f.serverKey.Public().(ed25519.PublicKey), ServerKID: f.cfg.ServerKID}, bytes.NewReader(bytes.Repeat([]byte{37}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	credential := cmdtest.Save(t, f.dir, "credential", issued.CredentialBytes())
	for i, mutate := range []func(*transport.Config){
		func(c *transport.Config) { c.Endpoint += "/different" },
		func(c *transport.Config) { c.Aud += "-different" },
		func(c *transport.Config) {
			c.ServerPublicKey, c.ServerKID = jack.EncodeBase64URL(other), jack.KeyID(other)
		},
		func(c *transport.Config) { c.KeyFormat = "private-envelope" },
		func(c *transport.Config) {
			c.KeyFile = cmdtest.Save(t, f.dir, "server.seed", f.serverKey.Seed())
			c.KeyFormat = "raw-seed"
		},
		func(c *transport.Config) { c.KeyFile = filepath.Join(f.dir, "absent") },
	} {
		config := f.configFor(t, "bad-"+strconv.Itoa(i)+".json", func(c *transport.Config) {
			c.KeyFile, c.KeyFormat = credential, "credential"
			mutate(c)
		})
		r := run(t, context.Background(), "enroll", "--config", config, "--invite-file", code, "--name", "new")
		if r.stderr != configLine {
			t.Fatalf("case %d: %q", i, r.stderr)
		}
	}
	for _, invite := range []string{filepath.Join(f.dir, "absent"), cmdtest.Save(t, f.dir, "short", []byte("not-base64")), cmdtest.Save(t, f.dir, "long", bytes.Repeat([]byte("A"), 44))} {
		refuse(t, configLine, "enroll", "--config", f.config, "--invite-file", invite, "--name", "new")
	}
	private := cmdtest.Save(t, f.dir, "not-public", f.seed)
	refuse(t, configLine, "user-create", "--config", f.config, "--public", private, "--name", "new", "--admin", "false")
	var diagnostics bytes.Buffer
	if commands.Run(context.Background(), []string{"invite-create", "--config", f.config, "--invite-file", filepath.Join(f.dir, "unmade"), "--admin", "false"}, commands.Options{Stderr: &diagnostics}) != 1 || diagnostics.String() != configLine {
		t.Fatal("a missing output was not refused")
	}
	if _, err := os.Lstat(filepath.Join(f.dir, "unmade")); !os.IsNotExist(err) || f.recorder.count() != 0 {
		t.Fatal("a local refusal reserved a file or sent a request")
	}
	// The matching credential loads: the unregistered key reaches the server.
	refuse(t, remoteLine, "whoami", "--config", f.configFor(t, "credential.json", func(c *transport.Config) {
		c.KeyFile, c.KeyFormat = credential, "credential"
	}))
	if f.recorder.count() != 1 {
		t.Fatal("a matching credential was refused locally")
	}
}

func TestCallTimeoutAndHostCancellation(t *testing.T) {
	f := newFixture(t, "legacy", true)
	for name, want := range map[string]string{"timeout": remoteLine, "cancel": cancelLine} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var seen recorder
			stalled := httptest.NewServer(seen.wrap(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				if name == "cancel" {
					cancel()
				}
				select {
				case <-q.Context().Done():
				case <-release:
				}
			})))
			defer stalled.Close()
			defer close(release)
			config := f.configFor(t, name+".json", func(c *transport.Config) {
				c.Endpoint = stalled.URL + "/mcp"
				if name == "timeout" {
					c.CallTimeoutMS = 100
				}
			})
			r := run(t, ctx, "whoami", "--config", config)
			if r.stderr != want || seen.count() > 1 {
				t.Fatalf("%q after %d requests", r.stderr, seen.count())
			}
		})
	}
}

// Spec 07 section 6: with encryption on, one opening precedes the one request.
func TestRemoteCommandsWithEncryption(t *testing.T) {
	modes := []jack.Encryption{jack.EncryptionOff, jack.EncryptionOptional, jack.EncryptionRequired}
	for _, era := range []string{"legacy", "modern"} {
		for _, serverMode := range modes {
			for _, clientMode := range modes {
				t.Run(era+"/server-"+string(serverMode)+"/client-"+string(clientMode), func(t *testing.T) {
					testRemoteEncryption(t, era, serverMode, clientMode)
				})
			}
		}
	}
}

// encrypting serves the fixture with a server mode; forget answers every
// envelope with a server that has no session.
func (f *fixture) encrypting(t *testing.T, era string, serverMode, clientMode jack.Encryption, forget bool) string {
	t.Helper()
	profile := server.ProfileLegacy
	if era == "modern" {
		profile = server.ProfileModern
	}
	build := func() http.Handler {
		h, err := server.NewHandler(server.HandlerConfig{Verifier: f.verifier, ServerKey: f.serverKey, Profile: profile, Encryption: serverMode}, http.NotFoundHandler())
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	opened, other := build(), build()
	s := httptest.NewServer(f.recorder.wrap(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if forget && q.Header.Get("Content-Type") == "application/jack-encrypted" {
			other.ServeHTTP(w, q)
			return
		}
		opened.ServeHTTP(w, q)
	})))
	t.Cleanup(s.Close)
	return f.configFor(t, "encrypting.json", func(c *transport.Config) {
		c.Endpoint, c.Encryption = s.URL+"/mcp", command.Encryption(clientMode)
	})
}

func testRemoteEncryption(t *testing.T, era string, serverMode, clientMode jack.Encryption) {
	f := newFixture(t, era, false)
	config := f.encrypting(t, era, serverMode, clientMode, false)
	got := run(t, context.Background(), "whoami", "--config", config)
	whoami := `{"kid":"` + f.kid + `","name":"alice","admin":false,"not_before":null,"not_after":null}` + "\n"
	sent := 1
	if clientMode.Enabled() {
		sent = 2
	}
	switch {
	case clientMode == jack.EncryptionOff && serverMode == jack.EncryptionRequired:
		if got.stderr != statusLine("403") {
			t.Fatal(got.stderr)
		}
	case clientMode == jack.EncryptionRequired && serverMode == jack.EncryptionOff:
		sent = 1
		if got.stderr != remoteLine {
			t.Fatal(got.stderr)
		}
	default:
		if got.stdout != whoami {
			t.Fatal(got.stdout, got.stderr)
		}
	}
	if f.recorder.count() != sent {
		t.Fatalf("%d requests, want %d", f.recorder.count(), sent)
	}
	if !clientMode.Enabled() {
		return
	}
	first := f.recorder.requests[0]
	first.body = regexp.MustCompile(`"public_key":"[A-Za-z0-9_-]{43}"`).ReplaceAllString(first.body, `"public_key":"*"`)
	checkRequest(t, first, era, "jack.session.open", `{"public_key":"*","suite":"enc1"}`)
	if serverMode.Enabled() {
		last := f.recorder.last(t)
		if last.header.Get("Content-Type") != "application/jack-encrypted" || strings.Contains(last.body, "jack.whoami") {
			t.Fatal("the request went out in the clear", last.header)
		}
		for name := range last.header {
			if strings.HasPrefix(strings.ToLower(name), "mcp-") {
				t.Fatal("an Mcp header outside", name)
			}
		}
	}
}

func TestEncryptedCommandIsNotRepeated(t *testing.T) {
	f := newFixture(t, "legacy", false)
	config := f.encrypting(t, "legacy", jack.EncryptionRequired, jack.EncryptionRequired, true)
	refuse(t, statusLine("409"), "whoami", "--config", config)
	if f.recorder.count() != 2 {
		t.Fatal("requests", f.recorder.count())
	}
}
