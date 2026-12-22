package commands_test

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/cmdtest"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
)

// answer is one scripted response; the zero value of a field means "as a
// correct server sends it".
type answer struct {
	status    int
	body      string
	header    map[string][]string
	unsigned  bool
	signature ed25519.PrivateKey
}

func success(structured string) string {
	return `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":` + structured + `}}`
}

// scripted serves one answer and returns a config that reaches it.
func scripted(t *testing.T, f *fixture, a answer, calls *int) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		*calls++
		_, _ = io.Copy(io.Discard, q.Body)
		auth, err := jack.ParseRequestAuth(q.Header.Values("Jack-Auth"))
		if err != nil {
			t.Error("unsigned request")
			return
		}
		status := a.status
		if status == 0 {
			status = 200
		}
		// A nil value keeps net/http from guessing a content type.
		w.Header()["Content-Type"] = []string{"application/json"}
		for name, values := range a.header {
			w.Header()[http.CanonicalHeaderKey(name)] = values
		}
		if !a.unsigned {
			key := a.signature
			if key == nil {
				key = f.serverKey
			}
			now := time.Now().Unix()
			signature := ed25519.Sign(key, []byte(jack.ResponseSigningString(status, auth.Sig, f.cfg.ServerKID, now, []byte(a.body))))
			w.Header().Set("Jack-Auth", jack.FormatResponseAuth(jack.ResponseAuth{Kid: f.cfg.ServerKID, TS: now, Sig: jack.EncodeBase64URL(signature)}))
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, a.body)
	}))
	t.Cleanup(server.Close)
	cfg := f.cfg
	cfg.Endpoint = server.URL + "/mcp"
	return cmdtest.SaveJSON(t, cmdtest.PrivateDir(t), "client.json", cfg)
}

// nested is a valid whoami result with an ignored member of the given depth; it
// sits below the outer object, result and structuredContent.
func nested(depth int) string {
	return `{"kid":"k","name":"n","admin":true,"not_before":null,"not_after":7,"x":` + strings.Repeat("[", depth) + strings.Repeat("]", depth) + `}`
}

func TestRequestHasExactlyTheHeadersOfTheContract(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		f := newFixture(t, era, true)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		lines := make(chan []string, 1)
		go func() {
			var head []string
			defer func() { lines <- head }()
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			defer connection.Close()
			reader, length := bufio.NewReader(connection), 0
			for {
				line, err := reader.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
				head = append(head, strings.TrimSuffix(line, "\r\n"))
				if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(name, "Content-Length") {
					length, _ = strconv.Atoi(strings.TrimSpace(value))
				}
			}
			_, _ = io.CopyN(io.Discard, reader, int64(length))
			_, _ = io.WriteString(connection, "HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}()
		config := f.configFor(t, "raw.json", func(c *transport.Config) { c.Endpoint = "http://" + listener.Addr().String() + "/mcp?q=1" })
		refuse(t, remoteLine, "whoami", "--config", config)
		head := <-lines
		if len(head) == 0 || head[0] != "POST /mcp?q=1 HTTP/1.1" {
			t.Fatalf("request line = %v", head)
		}
		got := make(map[string]int)
		for _, line := range head[1:] {
			name, value, _ := strings.Cut(line, ":")
			got[strings.ToLower(name)]++
			if strings.EqualFold(name, "Connection") && strings.TrimSpace(value) != "close" {
				t.Fatalf("connection header = %q", value)
			}
		}
		want := map[string]int{"host": 1, "content-length": 1, "content-type": 1, "accept": 1, "mcp-protocol-version": 1, "jack-auth": 1, "connection": 1}
		if era == "modern" {
			want["mcp-method"], want["mcp-name"] = 1, 1
		}
		if !maps.Equal(got, want) {
			t.Fatalf("%s headers = %v", era, head)
		}
	}
}

func TestAnswerChecksInOrder(t *testing.T) {
	f := newFixture(t, "legacy", true)
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	entry := `{"kid":"k","name":"n","admin":true,"not_before":null,"not_after":7,"extra":"not printed"}`
	good := success(entry)
	header := func(name string, values ...string) map[string][]string { return map[string][]string{name: values} }
	large := good + strings.Repeat(" ", 1<<20-len(good))
	printed := `{"kid":"k","name":"n","admin":true,"not_before":null,"not_after":7}` + "\n"
	cases := []struct {
		name string
		answer
		want string // diagnostic; empty means success
	}{
		{"exact", answer{body: good}, ""},
		{"escapes", answer{body: success(`{"kid":"<&>","name":"\u2028\u0001","admin":false,"not_before":null,"not_after":null}`)}, ""},
		{"charset", answer{body: good, header: header("Content-Type", "Application/JSON; charset=utf-8")}, ""},
		{"version-header", answer{body: good, header: header("MCP-Protocol-Version", "2025-11-25")}, ""},
		{"largest", answer{body: large}, ""},
		{"is-error-false", answer{body: strings.Replace(good, `"structuredContent"`, `"isError":false,"structuredContent"`, 1)}, ""},
		{"unsigned", answer{body: good, unsigned: true}, remoteLine},
		{"unsigned-401", answer{body: good, status: 401, unsigned: true}, remoteLine},
		{"unsigned-500", answer{body: good, status: 500, unsigned: true}, remoteLine},
		{"wrong-key", answer{body: good, signature: stranger}, remoteLine},
		{"too-large", answer{body: large + " "}, remoteLine},
		{"signed-500", answer{body: good, status: 500}, statusLine("500")},
		{"signed-202", answer{body: good, status: 202}, statusLine("202")},
		{"signed-401", answer{body: good, status: 401}, statusLine("401")},
		{"signed-300", answer{body: good, status: 300}, statusLine("300")},
		{"signed-304", answer{status: 304}, statusLine("304")},
		{"signed-301", answer{status: 301, header: header("Location", "/elsewhere")}, remoteLine},
		{"signed-302", answer{status: 302, header: header("Location", "/elsewhere")}, remoteLine},
		{"signed-303", answer{body: good, status: 303}, remoteLine},
		{"signed-307", answer{body: good, status: 307, header: header("Location", "/elsewhere")}, remoteLine},
		{"unsigned-308", answer{status: 308, unsigned: true, header: header("Location", "/elsewhere")}, remoteLine},
		{"deepest", answer{body: success(nested(61))}, ""},
		{"too-deep", answer{body: success(nested(62))}, remoteLine},
		{"invalid-utf8", answer{body: success("{\"kid\":\"\xff\",\"name\":\"n\",\"admin\":true,\"not_before\":null,\"not_after\":null}")}, remoteLine},
		{"deep-surrogate", answer{body: success(`{"kid":"k","name":"n","admin":true,"not_before":null,"not_after":7,"x":[{"y":"\udc00"}]}`)}, remoteLine},
		{"status-before-headers", answer{status: 500, header: header("Content-Type", "text/plain")}, statusLine("500")},
		{"encoding", answer{body: good, header: header("Content-Encoding", "identity")}, protocolLine},
		{"two-content-types", answer{body: good, header: header("Content-Type", "application/json", "application/json")}, protocolLine},
		{"no-content-type", answer{body: good, header: map[string][]string{"Content-Type": nil}}, protocolLine},
		{"text", answer{body: good, header: header("Content-Type", "text/plain")}, protocolLine},
		{"stream", answer{body: "data: x\n\n", header: header("Content-Type", "text/event-stream")}, protocolLine},
		{"other-version", answer{body: good, header: header("MCP-Protocol-Version", "2026-07-28")}, protocolLine},
		{"repeated-version", answer{body: good, header: header("MCP-Protocol-Version", "2025-11-25", "2025-11-25")}, protocolLine},
		{"not-json", answer{body: "{"}, remoteLine},
		{"trailing", answer{body: good + "{}"}, remoteLine},
		{"negative-zero", answer{body: success(`{"kid":"k","name":"n","admin":true,"not_before":-0,"not_after":null}`)}, remoteLine},
		{"extra-method", answer{body: strings.Replace(good, `"id":1`, `"id":1,"method":"x"`, 1)}, ""},
		{"duplicate", answer{body: success(`{"kid":"k","name":"n","admin":true,"not_before":null,"not_after":7,"deep":{"a":1,"a":2}}`)}, remoteLine},
		{"surrogate", answer{body: success(`{"kid":"\ud800","name":"n","admin":true,"not_before":null,"not_after":null}`)}, remoteLine},
		{"no-jsonrpc", answer{body: strings.Replace(good, `"jsonrpc":"2.0",`, "", 1)}, remoteLine},
		{"other-id", answer{body: strings.Replace(good, `"id":1`, `"id":2`, 1)}, remoteLine},
		{"string-id", answer{body: strings.Replace(good, `"id":1`, `"id":"1"`, 1)}, remoteLine},
		{"error", answer{body: strings.Replace(good, `"id":1`, `"id":1,"error":null`, 1)}, remoteLine},
		{"is-error", answer{body: strings.Replace(good, `"structuredContent"`, `"isError":true,"structuredContent"`, 1)}, remoteLine},
		{"is-error-null", answer{body: strings.Replace(good, `"structuredContent"`, `"isError":null,"structuredContent"`, 1)}, remoteLine},
		{"no-structured", answer{body: `{"jsonrpc":"2.0","id":1,"result":{}}`}, remoteLine},
		{"null-structured", answer{body: success("null")}, remoteLine},
		{"missing-member", answer{body: success(`{"kid":"k","name":"n","admin":true,"not_before":null}`)}, remoteLine},
		{"member-case", answer{body: success(`{"Kid":"k","name":"n","admin":true,"not_before":null,"not_after":null}`)}, remoteLine},
		{"wrong-type", answer{body: success(`{"kid":"k","name":"n","admin":"true","not_before":null,"not_after":null}`)}, remoteLine},
		{"null-string", answer{body: success(`{"kid":null,"name":"n","admin":true,"not_before":null,"not_after":null}`)}, remoteLine},
		{"fraction", answer{body: success(`{"kid":"k","name":"n","admin":true,"not_before":1.0,"not_after":null}`)}, remoteLine},
		{"exponent", answer{body: success(`{"kid":"k","name":"n","admin":true,"not_before":1e3,"not_after":null}`)}, remoteLine},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			config := scripted(t, f, c.answer, &calls)
			r := run(t, t.Context(), "whoami", "--config", config)
			if r.stderr != c.want || calls != 1 {
				t.Fatalf("diagnostic %q after %d calls, want %q", r.stderr, calls, c.want)
			}
			switch {
			case c.want != "":
			case c.name == "escapes":
				if r.stdout != "{\"kid\":\"<&>\",\"name\":\"\u2028\\u0001\",\"admin\":false,\"not_before\":null,\"not_after\":null}\n" {
					t.Fatalf("output = %q", r.stdout)
				}
			case r.stdout != printed:
				t.Fatalf("output = %q", r.stdout)
			}
		})
	}
}

func TestEnrollReportsEvery401(t *testing.T) {
	f := newFixture(t, "legacy", true)
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	code := cmdtest.Save(t, f.dir, "code", []byte(jack.EncodeBase64URL(make([]byte, 32))))
	named := success(`{"kid":"` + f.kid + `","name":"new","admin":false}`)
	for name, c := range map[string]struct {
		answer
		want string
	}{
		"signed":        {answer{status: 401, body: `{}`}, enrollLine},
		"unsigned":      {answer{status: 401, unsigned: true}, enrollLine},
		"bad-signature": {answer{status: 401, signature: stranger}, enrollLine},
		"signed-403":    {answer{status: 403, body: `{}`}, statusLine("403")},
		"unsigned-403":  {answer{status: 403, unsigned: true}, remoteLine},
		"accepted":      {answer{body: named}, ""},
		"other-kid":     {answer{body: success(`{"kid":"x","name":"new","admin":false}`)}, remoteLine},
		"other-name":    {answer{body: strings.Replace(named, `"new"`, `"old"`, 1)}, remoteLine},
	} {
		calls := 0
		config := scripted(t, f, c.answer, &calls)
		r := run(t, t.Context(), "enroll", "--config", config, "--invite-file", code, "--name", "new")
		if r.stderr != c.want || r.stdout != "" || calls != 1 {
			t.Errorf("%s: %q after %d calls", name, r.stderr, calls)
		}
	}
}

// Where the request names a value, the answer must repeat it.
func TestAnswersMustRepeatTheRequest(t *testing.T) {
	f := newFixture(t, "legacy", true)
	kid := jack.EncodeBase64URL(make([]byte, 32))
	other := jack.EncodeBase64URL(append(make([]byte, 31), 1))
	public := cmdtest.Save(t, f.dir, "new.public", publicEnvelope(t))
	entry := `{"kid":"` + other + `","public_key":"p","name":"n","admin":false,"not_before":null,"not_after":null}`
	for _, c := range []struct {
		name, structured string
		args             []string
	}{
		{"user-get", entry, []string{"user-get", "--kid", kid}},
		{"user-create", `{"kid":"` + other + `"}`, []string{"user-create", "--public", public, "--name", "n", "--admin", "false"}},
		{"set-admin-kid", `{"kid":"` + other + `","admin":true}`, []string{"user-set-admin", "--kid", kid, "--admin", "true"}},
		{"set-admin-flag", `{"kid":"` + kid + `","admin":false}`, []string{"user-set-admin", "--kid", kid, "--admin", "true"}},
		{"set-admin-missing", `{"kid":"` + kid + `"}`, []string{"user-set-admin", "--kid", kid, "--admin", "false"}},
		{"user-revoke", `{"kid":"` + other + `"}`, []string{"user-revoke", "--kid", kid}},
		{"invite-revoke", `{"invite_id":"` + other + `"}`, []string{"invite-revoke", "--invite-id", kid}},
		{"key-rotate", `{"kid":"` + other + `"}`, []string{"key-rotate", "--new-key-file", filepath.Join(f.dir, "rotated.seed")}},
		{"user-list-null", `{"users":null}`, []string{"user-list"}},
		{"user-list-entry", `{"users":[{"kid":"k"}]}`, []string{"user-list"}},
		{"invite-list-used-half", `{"used_invites":[]}`, []string{"invite-list-used"}},
		{"invite-list-half", `{"invites":[]}`, []string{"invite-list"}},
		{"invite-list-other-entry", `{"invites":[],"used_invites":[7]}`, []string{"invite-list"}},
		{"invite-list-used-other-entry", `{"invites":[7],"used_invites":[]}`, []string{"invite-list-used"}},
		{"invite-list-entry", `{"invites":[7],"used_invites":[]}`, []string{"invite-list"}},
		{"invite-list-used-entry", `{"invites":[],"used_invites":[{"invite_id":"i","admin":true,"created_by":"c","created_at":1,"expires_at":2}]}`, []string{"invite-list-used"}},
	} {
		calls := 0
		config := scripted(t, f, answer{body: success(c.structured)}, &calls)
		args := append([]string{c.args[0], "--config", config}, c.args[1:]...)
		if r := run(t, t.Context(), args...); r.stderr != remoteLine || calls != 1 {
			t.Errorf("%s: %q after %d calls", c.name, r.stderr, calls)
		}
	}
}

func TestInviteCreateChecksTheCodeBeforeWriting(t *testing.T) {
	f := newFixture(t, "legacy", true)
	code := jack.EncodeBase64URL(make([]byte, 32))
	key, err := jack.InviteKey(code)
	if err != nil {
		t.Fatal(err)
	}
	id := jack.KeyID(key.Public().(ed25519.PublicKey))
	structured := func(id, code string, expires any) string {
		data, err := json.Marshal(map[string]any{"invite_id": id, "code": code, "expires_at": expires})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for name, c := range map[string]struct {
		answer
		want string
	}{
		"valid":        {answer{body: success(structured(id, code, 99))}, ""},
		"other-id":     {answer{body: success(structured(jack.EncodeBase64URL(make([]byte, 32)), code, 99))}, remoteLine},
		"bad-code":     {answer{body: success(structured(id, "short", 99))}, remoteLine},
		"no-expiry":    {answer{body: success(structured(id, code, "99"))}, remoteLine},
		"zero-expiry":  {answer{body: success(structured(id, code, 0))}, remoteLine},
		"past-expiry":  {answer{body: success(structured(id, code, -1))}, remoteLine},
		"unsigned-500": {answer{status: 500, unsigned: true}, remoteLine},
	} {
		calls := 0
		config := scripted(t, f, c.answer, &calls)
		path := filepath.Join(f.dir, name+".invite")
		args := []string{"invite-create", "--config", config, "--invite-file", path, "--admin", "false"}
		r := run(t, t.Context(), args...)
		stored, err := os.ReadFile(path)
		if r.stderr != c.want || calls != 1 || err != nil {
			t.Fatalf("%s: %q after %d calls (%v)", name, r.stderr, calls, err)
		}
		noSecrets(t, r.stdout+r.stderr, []byte(code))
		if c.want == "" && (string(stored) != code || r.stdout != `{"invite_id":"`+id+`","expires_at":99}`+"\n") || c.want != "" && len(stored) != 0 {
			t.Fatalf("%s: file has %d bytes, output %q", name, len(stored), r.stdout)
		}
		// The kept file refuses a second attempt before any request.
		refuse(t, configLine, args...)
		if calls != 1 {
			t.Fatalf("%s: the request was repeated", name)
		}
	}
}

func TestOutputFailureAfterAVerifiedAnswerIsLocal(t *testing.T) {
	f := newFixture(t, "legacy", true)
	runWithFailingOutput(t, []string{"whoami", "--config", f.config})
	if f.recorder.count() != 1 {
		t.Fatal("not exactly one request")
	}
}
