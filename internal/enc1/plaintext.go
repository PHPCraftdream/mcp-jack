package enc1

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"
)

// Header is one entry of the header block.
type Header struct{ Name, Value string }

// ErrHeaders reports headers the header block cannot carry.
var ErrHeaders = errors.New("enc1: headers cannot be carried: repeated, invalid or too large")

func validName(name string, response bool) bool {
	if response && name == "content-type" {
		return true
	}
	if len(name) <= len("mcp-") || !strings.HasPrefix(name, "mcp-") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

func validValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return value == strings.Trim(value, " \t")
}

// hasPrefixFold reports an ASCII case-insensitive prefix.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// Moved reports whether a header travels inside the envelope, never outside.
// A response's content type does too.
func Moved(name string, response bool) bool {
	return hasPrefixFold(name, "mcp-") || response && strings.EqualFold(name, "content-type") ||
		response && hasPrefixFold(name, http.TrailerPrefix+"mcp-")
}

// Collect returns the headers of h that move inside, sorted by name. A repeated
// or unrepresentable one is ErrHeaders: it is never sent outside instead.
func Collect(h http.Header, response bool) ([]Header, error) {
	var out []Header
	for key, values := range h {
		if !Moved(key, response) || len(values) == 0 {
			continue
		}
		name := strings.ToLower(key)
		// net/http would trim the same bytes on the wire.
		value := strings.Trim(values[0], " \t")
		if len(values) != 1 || !validName(name, response) || !validValue(value) {
			return nil, ErrHeaders
		}
		out = append(out, Header{name, value})
	}
	slices.SortFunc(out, func(a, b Header) int { return strings.Compare(a.Name, b.Name) })
	for i := 1; i < len(out); i++ {
		if out[i].Name == out[i-1].Name {
			return nil, ErrHeaders
		}
	}
	return out, nil
}

// Replace drops every moved header of h and sets those of the block.
func Replace(h http.Header, headers []Header, response bool) {
	for key := range h {
		if Moved(key, response) {
			delete(h, key)
		}
	}
	for _, header := range headers {
		h.Set(header.Name, header.Value)
	}
}

// EncodePlaintext renders uint32be(len(H)) || H || body.
func EncodePlaintext(headers []Header, body []byte) ([]byte, error) {
	pairs := make([][2]string, len(headers))
	for i, h := range headers {
		pairs[i] = [2]string{h.Name, h.Value}
	}
	var block bytes.Buffer
	encoder := json.NewEncoder(&block)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(pairs); err != nil {
		return nil, ErrHeaders
	}
	h := bytes.TrimSuffix(block.Bytes(), []byte("\n"))
	if len(h) > MaxHeaderBlock {
		return nil, ErrHeaders
	}
	out := make([]byte, 4, 4+len(h)+len(body))
	binary.BigEndian.PutUint32(out, uint32(len(h)))
	return append(append(out, h...), body...), nil
}

// decodePlaintext applies section 4.1; the flag selects the response rules.
func decodePlaintext(plaintext []byte, response bool) ([]Header, []byte, bool) {
	if len(plaintext) < 4 {
		return nil, nil, false
	}
	length := binary.BigEndian.Uint32(plaintext)
	if length > MaxHeaderBlock || uint64(length) > uint64(len(plaintext)-4) {
		return nil, nil, false
	}
	block := plaintext[4 : 4+int(length)]
	var pairs []json.RawMessage
	// encoding/json would replace invalid UTF-8; null leaves the slice nil.
	if !utf8.Valid(block) || json.Unmarshal(block, &pairs) != nil || pairs == nil {
		return nil, nil, false
	}
	headers := make([]Header, 0, len(pairs))
	seen := make(map[string]bool, len(pairs))
	for _, raw := range pairs {
		var pair []any
		if json.Unmarshal(raw, &pair) != nil || len(pair) != 2 {
			return nil, nil, false
		}
		name, okName := pair[0].(string)
		value, okValue := pair[1].(string)
		if !okName || !okValue || !validName(name, response) || !validValue(value) || seen[name] {
			return nil, nil, false
		}
		seen[name] = true
		headers = append(headers, Header{name, value})
	}
	return headers, plaintext[4+int(length):], true
}

// ParsePlaintext is the section 4.1 parser for tests and fuzzing.
func ParsePlaintext(plaintext []byte, response bool) ([]Header, []byte, bool) {
	return decodePlaintext(plaintext, response)
}
