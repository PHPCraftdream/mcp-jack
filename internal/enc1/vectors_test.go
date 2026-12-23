package enc1_test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
)

type sealCase struct {
	Name       string `json:"name"`
	Method     string `json:"method"`
	Target     string `json:"target"`
	Mid        string `json:"mid"`
	Rid        string `json:"rid"`
	RequestSig string `json:"request_sig"`
	Status     int    `json:"status"`
	Plaintext  string `json:"plaintext"`
	Envelope   string `json:"envelope"`
}

type openCase struct {
	Name       string      `json:"name"`
	Method     string      `json:"method"`
	Target     string      `json:"target"`
	RequestSig string      `json:"request_sig"`
	Status     int         `json:"status"`
	Envelope   string      `json:"envelope"`
	Error      string      `json:"error"`
	Headers    [][2]string `json:"headers"`
	Body       string      `json:"body"`
}

type frameCase struct {
	Name  string `json:"name"`
	Seq   uint64 `json:"seq"`
	Data  string `json:"data"`
	Wire  string `json:"wire"`
	Error string `json:"error"`
}

type vectors struct {
	Session struct {
		Aud           string `json:"aud"`
		ClientKID     string `json:"client_kid"`
		RequestSig    string `json:"request_sig"`
		ClientPrivate string `json:"client_private"`
		ClientPublic  string `json:"client_public"`
		ServerPrivate string `json:"server_private"`
		ServerPublic  string `json:"server_public"`
		SID           string `json:"sid"`
		Transcript    string `json:"transcript"`
	} `json:"session"`
	Rejected  []string `json:"rejected_public_keys"`
	Plaintext []struct {
		Name      string `json:"name"`
		Plaintext string `json:"plaintext"`
		Request   bool   `json:"request"`
		Response  bool   `json:"response"`
	} `json:"plaintext"`
	Request struct {
		Seal []sealCase `json:"seal"`
		Open []openCase `json:"open"`
	} `json:"request"`
	Response struct {
		Seal []sealCase `json:"seal"`
		Open []openCase `json:"open"`
	} `json:"response"`
	Stream struct {
		RequestSig string      `json:"request_sig"`
		StreamSID  string      `json:"stream_sid"`
		Seal       []frameCase `json:"seal"`
		OpenErrors []frameCase `json:"open_errors"`
	} `json:"stream"`
}

func load(t testing.TB) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../spec/fixtures/candidate/session-encryption-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Rejected) == 0 || len(v.Plaintext) == 0 || len(v.Request.Open) == 0 || len(v.Response.Open) == 0 || len(v.Stream.OpenErrors) == 0 {
		t.Fatal("a vector group is empty")
	}
	return v
}

func b64(t testing.TB, s string) []byte {
	t.Helper()
	out, err := jack.DecodeBase64URL(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func private(t testing.TB, s string) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().NewPrivateKey(b64(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (v vectors) transcript(t testing.TB) enc1.Transcript {
	s := v.Session
	return enc1.Transcript{Aud: s.Aud, ClientKID: s.ClientKID, RequestSig: s.RequestSig,
		ClientPublic: b64(t, s.ClientPublic), ServerPublic: b64(t, s.ServerPublic), SID: enc1.SID(b64(t, s.SID))}
}

// keys derives the session of the client side.
func (v vectors) keys(t testing.TB) enc1.Keys {
	t.Helper()
	keys, err := enc1.Derive(private(t, v.Session.ClientPrivate), b64(t, v.Session.ServerPublic), v.transcript(t))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var refused *jack.Error
	if !errors.As(err, &refused) || refused.Code != code {
		t.Errorf("%s: error %v, want %s", name, err, code)
	}
}

func pairs(headers []enc1.Header) [][2]string {
	out := [][2]string{}
	for _, h := range headers {
		out = append(out, [2]string{h.Name, h.Value})
	}
	return out
}

func TestSessionVectors(t *testing.T) {
	v := load(t)
	if got := v.transcript(t).Text(); got != v.Session.Transcript {
		t.Fatalf("transcript = %q", got)
	}
	server, err := enc1.Derive(private(t, v.Session.ServerPrivate), b64(t, v.Session.ClientPublic), v.transcript(t))
	if err != nil || server != v.keys(t) {
		t.Fatal("the two sides derive different keys", err)
	}
	for _, encoded := range v.Rejected {
		_, err := enc1.Derive(private(t, v.Session.ClientPrivate), b64(t, encoded), v.transcript(t))
		wantCode(t, encoded, err, jack.CodeKeyRejected)
	}
}

func TestPlaintextVectors(t *testing.T) {
	for _, c := range load(t).Plaintext {
		for response, want := range map[bool]bool{false: c.Request, true: c.Response} {
			if _, _, ok := enc1.ParsePlaintext(b64(t, c.Plaintext), response); ok != want {
				t.Errorf("%s (response %v): accepted = %v", c.Name, response, ok)
			}
		}
	}
}

func TestRequestVectors(t *testing.T) {
	v := load(t)
	keys := v.keys(t)
	for _, c := range v.Request.Seal {
		plaintext := b64(t, c.Plaintext)
		envelope, err := keys.SealRequest([16]byte(b64(t, c.Mid)), c.Method, c.Target, plaintext)
		if err != nil || jack.EncodeBase64URL(envelope) != c.Envelope {
			t.Errorf("%s: envelope differs, %v", c.Name, err)
		}
		headers, body, ok := enc1.ParsePlaintext(plaintext, false)
		again, err := enc1.EncodePlaintext(headers, body)
		if !ok || err != nil || !bytes.Equal(again, plaintext) {
			t.Errorf("%s: plaintext is not re-encoded byte for byte", c.Name)
		}
	}
	for _, c := range v.Request.Open {
		headers, body, err := keys.OpenRequest(c.Method, c.Target, b64(t, c.Envelope))
		if c.Error != "" {
			wantCode(t, c.Name, err, c.Error)
		} else if err != nil || !slices.Equal(pairs(headers), c.Headers) || jack.EncodeBase64URL(body) != c.Body {
			t.Errorf("%s: %v %v", c.Name, headers, err)
		}
	}
}

func TestResponseVectors(t *testing.T) {
	v := load(t)
	keys := v.keys(t)
	for _, c := range v.Response.Seal {
		envelope, err := keys.SealResponse([16]byte(b64(t, c.Rid)), b64(t, c.RequestSig), c.Status, b64(t, c.Plaintext))
		if err != nil || jack.EncodeBase64URL(envelope) != c.Envelope {
			t.Errorf("%s: envelope differs, %v", c.Name, err)
		}
	}
	for _, c := range v.Response.Open {
		headers, body, err := keys.OpenResponse(b64(t, c.RequestSig), c.Status, b64(t, c.Envelope))
		if c.Error != "" {
			wantCode(t, c.Name, err, c.Error)
		} else if err != nil || !slices.Equal(pairs(headers), c.Headers) || jack.EncodeBase64URL(body) != c.Body {
			t.Errorf("%s: %v %v", c.Name, headers, err)
		}
	}
}

func TestStreamVectors(t *testing.T) {
	v := load(t)
	frames, err := v.keys(t).Stream(b64(t, v.Stream.RequestSig), b64(t, v.Stream.StreamSID))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Stream.Seal {
		data := string(b64(t, c.Data))
		if got := frames.Seal(c.Seq, data); got != c.Wire {
			t.Errorf("seq %d: wire = %s", c.Seq, got)
		}
		if got, err := frames.Open(c.Seq, c.Wire); err != nil || got != data {
			t.Errorf("seq %d: open = %q, %v", c.Seq, got, err)
		}
		if int64(len(c.Wire)) != enc1.WireFrameMax(int64(len(data))) {
			t.Errorf("seq %d: wire bound is not exact", c.Seq)
		}
	}
	for _, c := range v.Stream.OpenErrors {
		_, err := frames.Open(c.Seq, c.Wire)
		wantCode(t, c.Name, err, c.Error)
	}
}
