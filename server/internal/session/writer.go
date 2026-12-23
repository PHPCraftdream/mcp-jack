package session

import (
	"crypto/rand"
	"net/http"

	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
)

// Writer is the response writer of an opened envelope. Whatever is signed
// through it is encrypted first, so no answer path can leave it out.
type Writer struct {
	http.ResponseWriter
	keys       enc1.Keys
	requestSig []byte
}

// Wrap binds w to the session and the 64 signature bytes of the request.
func Wrap(w http.ResponseWriter, keys enc1.Keys, requestSig []byte) *Writer {
	return &Writer{ResponseWriter: w, keys: keys, requestSig: requestSig}
}

// Erase zeroes the keys once the request is answered.
func (w *Writer) Erase() { w.keys.Erase() }

// Unwrap keeps http.ResponseController working.
func (w *Writer) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush flushes the underlying writer.
func (w *Writer) Flush() { _ = http.NewResponseController(w.ResponseWriter).Flush() }

// Close forwards the interrupt of a blocked writer.
func (w *Writer) Close() error {
	if closer, ok := w.ResponseWriter.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

// Frames returns the frame cipher of a stream with the given 16-byte id.
func (w *Writer) Frames(streamSID []byte) (enc1.Frames, error) {
	return w.keys.Stream(w.requestSig, streamSID)
}

// Seal turns a final answer into what is signed and sent: Mcp-* headers and the
// content type move inside, and the body becomes a response envelope. plain is
// the body that was sealed. ok is false when nothing can be sent.
func (w *Writer) Seal(status int, header http.Header, body []byte) (_ int, _ http.Header, envelope, plain []byte, ok bool) {
	header = header.Clone()
	// 204, 205 and 304 cannot carry an envelope, and what would be in the header
	// block is never sent outside (section 4.3).
	if status == http.StatusNoContent || status == http.StatusResetContent || status == http.StatusNotModified {
		enc1.Replace(header, nil, true)
		return status, header, nil, nil, true
	}
	// net/http would otherwise sniff the type from the body of a plain answer.
	if _, set := header["Content-Type"]; !set && len(body) != 0 {
		header.Set("Content-Type", http.DetectContentType(body))
	}
	headers, err := enc1.Collect(header, true)
	var plaintext []byte
	if err == nil {
		plaintext, err = enc1.EncodePlaintext(headers, body)
	}
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":{"code":"internal_error","message":"internal error"}}`)
		headers = []enc1.Header{{Name: "content-type", Value: "application/json"}}
		if plaintext, err = enc1.EncodePlaintext(headers, body); err != nil {
			return 0, nil, nil, nil, false
		}
	}
	enc1.Replace(header, nil, true)
	if len(body) == 0 && len(headers) == 0 {
		return status, header, nil, nil, true
	}
	var rid [16]byte
	if _, err := rand.Read(rid[:]); err != nil {
		return 0, nil, nil, nil, false
	}
	envelope, err = w.keys.SealResponse(rid, w.requestSig, status, plaintext)
	if err != nil {
		return 0, nil, nil, nil, false
	}
	header.Set("Content-Type", enc1.ContentType)
	return status, header, envelope, body, true
}
