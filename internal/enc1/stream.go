package enc1

import (
	"bytes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"unicode/utf8"
)

// Frames seals and opens the data values of one stream (section 4.4). It holds
// its own key, so it outlives the session.
type Frames struct{ aead cipher.AEAD }

// Stream derives the key of one stream from the 64 request signature bytes and
// the 16 bytes of the stream id.
func (k Keys) Stream(requestSig, streamSID []byte) (Frames, error) {
	aead, err := aeadFor(&k.s2c, []byte("mcp-jack/enc1/stream\n"), requestSig, streamSID)
	if err != nil {
		return Frames{}, badResponse()
	}
	return Frames{aead}, nil
}

func frameParams(seq uint64) (nonce, aad []byte) {
	nonce = make([]byte, len(zeroNonce))
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce, []byte("mcp-jack/enc1/stream\n" + strconv.FormatUint(seq, 10))
}

// Seal returns the wire form of one message data value.
func (f Frames) Seal(seq uint64, data string) string {
	nonce, aad := frameParams(seq)
	return base64.RawURLEncoding.EncodeToString(f.aead.Seal(nil, nonce, []byte(data), aad))
}

// Open returns the data value of a verified frame.
func (f Frames) Open(seq uint64, wire string) (string, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(wire)
	// The decoder skips CR and LF and ignores trailing bits; only the canonical
	// form is legal.
	if err != nil || base64.RawURLEncoding.EncodeToString(sealed) != wire {
		return "", badResponse()
	}
	nonce, aad := frameParams(seq)
	data, err := f.aead.Open(nil, nonce, sealed, aad)
	// Decryption must not let through what 05 sections 2.9 and 2.10 forbid.
	if err != nil || len(data) == 0 || bytes.IndexByte(data, '\r') >= 0 || !utf8.Valid(data) {
		return "", badResponse()
	}
	return string(data), nil
}

// WireFrameMax is the longest wire value of a data value of at most max bytes.
func WireFrameMax(max int64) int64 {
	const limit = 1 << 40
	if max > limit {
		max = limit
	}
	// Unpadded base64url.
	return ((max+tagSize)*4 + 2) / 3
}
