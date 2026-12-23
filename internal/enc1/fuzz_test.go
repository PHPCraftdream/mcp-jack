package enc1_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
)

// FuzzPlaintext: whatever parses is re-encoded to a plaintext that parses the
// same, and no accepted header can inject a header line.
func FuzzPlaintext(f *testing.F) {
	for _, c := range load(f).Plaintext {
		f.Add(b64(f, c.Plaintext), false)
		f.Add(b64(f, c.Plaintext), true)
	}
	f.Fuzz(func(t *testing.T, data []byte, response bool) {
		headers, body, ok := enc1.ParsePlaintext(data, response)
		if !ok {
			return
		}
		seen := map[string]bool{}
		for _, h := range headers {
			if seen[h.Name] || bytes.ContainsAny([]byte(h.Name+h.Value), "\r\n\x00") {
				t.Fatalf("accepted header %q: %q", h.Name, h.Value)
			}
			seen[h.Name] = true
		}
		again, err := enc1.EncodePlaintext(headers, body)
		if err != nil {
			return // re-encoding may escape a block past its limit
		}
		headers2, body2, ok := enc1.ParsePlaintext(again, response)
		if !ok || !slices.Equal(headers, headers2) || !bytes.Equal(body, body2) {
			t.Fatal("round trip differs")
		}
	})
}

// FuzzEnvelope: arbitrary bytes never open unless they are a genuine envelope
// of the vectors.
func FuzzEnvelope(f *testing.F) {
	v := load(f)
	keys := v.keys(f)
	request, response := v.Request.Seal[0], v.Response.Seal[0]
	signature := b64(f, response.RequestSig)
	frames, err := keys.Stream(signature, b64(f, v.Stream.StreamSID))
	if err != nil {
		f.Fatal(err)
	}
	for _, c := range v.Request.Open {
		f.Add(b64(f, c.Envelope))
	}
	for _, c := range v.Response.Open {
		f.Add(b64(f, c.Envelope))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, _, err := keys.OpenRequest(request.Method, request.Target, data); err == nil && !bytes.Equal(data, b64(t, request.Envelope)) {
			t.Fatal("a forged request opened")
		}
		if _, _, err := keys.OpenResponse(signature, response.Status, data); err == nil && !bytes.Equal(data, b64(t, response.Envelope)) {
			t.Fatal("a forged response opened")
		}
		if opened, err := frames.Open(0, string(data)); err == nil && frames.Seal(0, opened) != string(data) {
			t.Fatal("a forged frame opened")
		}
	})
}
