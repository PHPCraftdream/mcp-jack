package encclient

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client/modern"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/internal/strictjson"
)

const versionHeader = "MCP-Protocol-Version"

// Reply is a verified answer. Stream is set instead for a verified signed
// stream, which the caller's Send built.
type Reply struct {
	Status     int
	Header     http.Header
	Body       []byte
	RequestSig string
	Stream     any
}

// Plan is one call of a client with encryption on.
type Plan struct {
	Cache *Cache
	Mode  jack.Encryption
	Key   Key
	Now   func() time.Time

	Method string
	// Target is the signed request target.
	Target string
	// Header and Body are the request as the caller built it. Neither may
	// change while an opening runs, which can outlive Do.
	Header http.Header
	Body   []byte
	// NoResend leaves an encryption_session_unknown refusal to the caller.
	NoResend bool

	// Open signs, sends and verifies the jack.session.open call, a POST to the
	// same endpoint. The signing clock is the current one.
	Open func(ctx context.Context, header http.Header, body []byte) (Reply, error)
	// Send signs, sends and verifies the call itself. keys is nil for a plain
	// request; a stream derives its frame key from it before Send returns.
	Send func(header http.Header, body []byte, keys *enc1.Keys) (Reply, error)
}

// Exempt reports, from the bytes about to be signed, one of the two calls that
// go in the clear (section 5.3).
func Exempt(method string, body []byte) bool {
	if method != http.MethodPost {
		return false
	}
	// Scan refuses duplicate members, so no second reading of the name exists.
	value, err := strictjson.Scan(body)
	if err != nil {
		return false
	}
	message, _ := value.(map[string]any)
	params, _ := message["params"].(map[string]any)
	id, _ := message["id"].(json.Number)
	if _, err := strconv.ParseUint(string(id), 10, 53); err != nil || len(message) != 4 || message["jsonrpc"] != "2.0" || message["method"] != "tools/call" {
		return false
	}
	return isExemptCall(params)
}

// isExemptCall reports params that hold an opening (section 3.1) or an
// enrollment (03 section 3.2) and nothing else, so that no other content can
// leave under their names.
func isExemptCall(params map[string]any) bool {
	arguments, _ := params["arguments"].(map[string]any)
	for member := range params {
		if member != "name" && member != "arguments" && member != "_meta" {
			return false
		}
	}
	if _, modern := params["_meta"]; modern && !isModernMeta(params["_meta"]) {
		return false
	}
	keys := map[string]int{"public_key": 32}
	switch params["name"] {
	case enc1.ToolOpen:
		if len(arguments) != 2 || arguments["suite"] != enc1.Suite {
			return false
		}
	case enc1.ToolEnroll:
		name, _ := arguments["name"].(string)
		if len(arguments) != 4 || !jack.ValidName(name) {
			return false
		}
		keys["invite_key"], keys["invite_proof"] = 32, 64
	default:
		return false
	}
	for member, size := range keys {
		text, _ := arguments[member].(string)
		if _, err := jack.DecodeBase64URLFixed(text, size); err != nil {
			return false
		}
	}
	return true
}

// exemptHeader keeps of the Mcp-* headers only those that describe the exempt
// call itself: nothing else of the caller, an MCP session id least of all, may be
// readable.
func exemptHeader(header http.Header, body []byte) http.Header {
	tool := enc1.ToolOpen
	if bytes.Contains(body, []byte(enc1.ToolEnroll)) {
		tool = enc1.ToolEnroll
	}
	out := header.Clone()
	for name, values := range header {
		lower := strings.ToLower(name)
		own := len(values) == 1 && (lower == "mcp-method" && values[0] == "tools/call" || lower == "mcp-name" && values[0] == tool ||
			lower == "mcp-protocol-version" && isDate(values[0]))
		if strings.HasPrefix(lower, "mcp-") && !own {
			delete(out, name)
		}
	}
	return out
}

// isDate reports the form of an MCP protocol version.
func isDate(value string) bool {
	_, err := time.Parse(time.DateOnly, value)
	return err == nil
}

// isModernMeta reports the _meta object the SDK itself sends with a call.
func isModernMeta(value any) bool {
	meta, _ := value.(map[string]any)
	version, _ := meta["io.modelcontextprotocol/protocolVersion"].(string)
	capabilities, ok := meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
	return len(meta) == 2 && jack.ValidName(version) && ok && len(capabilities) == 0
}

// plain sends the request in the clear. A server that then asks for encryption
// is no longer remembered as one without it; nothing is repeated.
func (p Plan) plain(header http.Header) (Reply, error) {
	reply, err := p.Send(header, p.Body, nil)
	if err == nil && reply.Stream == nil && reply.Status == http.StatusForbidden && errorCode(reply.Body) == jack.CodeEncryptionRequired {
		p.Cache.Forget(p.Key)
	}
	return reply, err
}

func cannotEncrypt(reason string) error {
	return &jack.Error{Code: jack.CodeEncryptionRequired, Message: "the request is not sent: " + reason}
}

// methodRefused is the local answer to a method other than POST: nothing is
// sent. MCP clients open a standalone GET, take 405 for "no such stream" and end
// their session on a transport error (section 5.4).
func methodRefused() Reply {
	return Reply{
		Status: http.StatusMethodNotAllowed,
		Header: http.Header{"Allow": {http.MethodPost}, "Content-Type": {"application/json"}},
		Body:   []byte(`{"error":{"code":"` + jack.CodeEncryptionRequired + `","message":"only a POST can be encrypted"}}`),
	}
}

// Do sends the call of p, encrypted whenever its mode and the server allow it.
func (p Plan) Do(ctx context.Context) (Reply, error) {
	if Exempt(p.Method, p.Body) {
		return p.plain(exemptHeader(p.Header, p.Body))
	}
	required := p.Mode == jack.EncryptionRequired
	headers, headerErr := enc1.Collect(p.Header, false)
	// What can be refused locally is refused before anything is signed or sent.
	if required || p.Cache.Established() {
		if p.Method != http.MethodPost {
			return methodRefused(), nil
		}
		if headerErr != nil {
			return Reply{}, cannotEncrypt("an Mcp header is repeated or invalid")
		}
	}
	if p.Method != http.MethodPost {
		return p.plain(p.Header)
	}
	for attempt := 0; ; attempt++ {
		keys, err := p.Cache.get(ctx, p.Key, required, p.Now, p.open)
		if err != nil {
			return Reply{}, err
		}
		if keys == nil {
			return p.plain(p.Header)
		}
		if headerErr != nil {
			return Reply{}, cannotEncrypt("an Mcp header is repeated or invalid")
		}
		reply, unknown, err := p.sealed(headers, keys)
		if unknown {
			p.Cache.Drop(p.Key, keys.SID)
			// The request was not executed: one resend, sealed and signed anew.
			if attempt == 0 && !p.NoResend {
				keys.Erase()
				continue
			}
		}
		keys.Erase()
		return reply, err
	}
}

// sealed sends the call once inside the session and opens the answer.
func (p Plan) sealed(headers []enc1.Header, keys *enc1.Keys) (Reply, bool, error) {
	plaintext, err := enc1.EncodePlaintext(headers, p.Body)
	if err != nil {
		return Reply{}, false, cannotEncrypt("the Mcp headers are too large")
	}
	var mid [16]byte
	if _, err := rand.Read(mid[:]); err != nil {
		return Reply{}, false, cannotEncrypt("no randomness")
	}
	envelope, err := keys.SealRequest(mid, p.Method, p.Target, plaintext)
	if err != nil {
		return Reply{}, false, err
	}
	outer := p.Header.Clone()
	if outer == nil {
		outer = http.Header{}
	}
	enc1.Replace(outer, nil, false)
	outer.Set("Content-Type", enc1.ContentType)
	reply, err := p.Send(outer, envelope, keys)
	if err != nil || reply.Stream != nil {
		return reply, false, err
	}
	unknown := reply.Status == http.StatusConflict && plainRefusal(reply.Status, reply.Body)
	header, body, err := unseal(*keys, reply)
	if err != nil {
		return Reply{}, false, err
	}
	reply.Header, reply.Body = header, body
	return reply, unknown, nil
}

func errorCode(body []byte) string {
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &refusal) != nil {
		return ""
	}
	return refusal.Error.Code
}

// plainRefusal reports the answers that may stay plain: those of steps 1 to 4
// (section 6).
func plainRefusal(status int, body []byte) bool {
	code := errorCode(body)
	switch status {
	case http.StatusBadRequest:
		return code == jack.CodeInvalidRequest || code == jack.CodeDecryptionFailed
	case http.StatusConflict:
		return code == jack.CodeEncryptionSessionUnknown
	case http.StatusServiceUnavailable:
		switch code {
		case "durability_unavailable", "state_changed", "capacity_exhausted", "clock_unsafe":
			return true
		}
	}
	return false
}

// unseal turns a verified answer to an envelope into the plain answer: only the
// header block speaks for the Mcp-* headers and the content type.
func unseal(keys enc1.Keys, reply Reply) (http.Header, []byte, error) {
	header := reply.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	if len(reply.Body) == 0 {
		enc1.Replace(header, nil, false)
		return header, reply.Body, nil
	}
	if !enc1.IsResponse(reply.Body) && plainRefusal(reply.Status, reply.Body) {
		enc1.Replace(header, nil, false)
		return header, reply.Body, nil
	}
	signature, err := jack.DecodeBase64URLFixed(reply.RequestSig, 64)
	if err != nil {
		return nil, nil, &jack.Error{Code: jack.CodeEncryptionBadResponse, Message: "the request signature is not usable"}
	}
	headers, body, err := keys.OpenResponse(signature, reply.Status, reply.Body)
	if err != nil {
		return nil, nil, err
	}
	enc1.Replace(header, headers, true)
	header.Set("Content-Length", strconv.Itoa(len(body)))
	return header, body, nil
}

func headerValue(h http.Header, name string) string {
	for key, values := range h {
		if strings.EqualFold(key, name) && len(values) != 0 {
			return values[0]
		}
	}
	return ""
}

// open performs one jack.session.open. It carries the outer headers of the
// call, which a proxy may need, but none of its Mcp-* headers apart from the
// protocol version; Content-* and Jack-* are the opening's own (section 3.1).
func (p Plan) open(ctx context.Context) (opened, error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return opened{}, cannotEncrypt("no randomness")
	}
	public := private.PublicKey().Bytes()
	header := p.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	version := headerValue(header, versionHeader)
	enc1.Replace(header, nil, false)
	for key := range header {
		if lower := strings.ToLower(key); strings.HasPrefix(lower, "content-") || strings.HasPrefix(lower, "jack-") {
			delete(header, key)
		}
	}
	header.Set("Content-Type", "application/json")
	params := map[string]any{
		"name":      enc1.ToolOpen,
		"arguments": map[string]any{"public_key": jack.EncodeBase64URL(public), "suite": enc1.Suite},
	}
	// The call takes the era of the request it opens the session for.
	if version >= modern.ModernMin && len(version) == len(modern.ModernMin) {
		mirrors, err := modern.BuildRequestMirrors(version, "tools/call", params, nil)
		if err != nil {
			return opened{}, cannotEncrypt("the protocol version is not usable")
		}
		params["_meta"] = mirrors.Meta
		for _, mirror := range mirrors.Headers {
			header.Set(mirror.Name, mirror.Value)
		}
	} else if version != "" {
		header.Set(versionHeader, version)
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
	if err != nil {
		return opened{}, cannotEncrypt("the request cannot be encoded")
	}
	reply, err := p.Open(ctx, header, body)
	if err != nil {
		return opened{}, err
	}
	return finish(private, public, p.Key, reply)
}

// finish checks the verified answer to jack.session.open and derives the keys.
func finish(private *ecdh.PrivateKey, public []byte, key Key, reply Reply) (opened, error) {
	bad := &jack.Error{Code: jack.CodeEncryptionBadResponse, Message: "the answer to jack.session.open is not usable"}
	if reply.Status != http.StatusOK {
		code := errorCode(reply.Body)
		if reply.Status == http.StatusForbidden && code == jack.CodeOperationDenied {
			return opened{}, errUnsupported
		}
		if code == "" {
			return opened{}, bad
		}
		return opened{}, &jack.Error{HTTPStatus: reply.Status, Code: code, Message: "the session was not opened"}
	}
	value, err := strictjson.Scan(reply.Body)
	if err != nil {
		return opened{}, bad
	}
	message, _ := value.(map[string]any)
	result, _ := message["result"].(map[string]any)
	content, _ := result["structuredContent"].(map[string]any)
	isError, present := result["isError"]
	suite, _ := content["suite"].(string)
	encodedSID, _ := content["sid"].(string)
	encodedPeer, _ := content["public_key"].(string)
	number, _ := content["expires_in"].(json.Number)
	lifetime, lifetimeErr := strconv.ParseInt(string(number), 10, 64)
	sid, sidErr := jack.DecodeBase64URLFixed(encodedSID, enc1.SIDSize)
	peer, peerErr := jack.DecodeBase64URLFixed(encodedPeer, 32)
	_, failed := message["error"]
	if failed || (present && isError != false) || suite != enc1.Suite || sidErr != nil || peerErr != nil ||
		lifetimeErr != nil || lifetime < 1 || lifetime > enc1.MaxLifetime {
		return opened{}, bad
	}
	keys, err := enc1.Derive(private, peer, enc1.Transcript{
		Aud: key.Aud, ClientKID: key.KID, RequestSig: reply.RequestSig,
		ClientPublic: public, ServerPublic: peer, SID: enc1.SID(sid),
	})
	if err != nil {
		// An all-zero result: the answer cannot be used.
		return opened{}, bad
	}
	return opened{keys: keys, lifetime: time.Duration(lifetime) * time.Second}, nil
}
