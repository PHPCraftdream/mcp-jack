package enc1

import (
	"bytes"
	"crypto/cipher"
	"strconv"

	jack "github.com/PHPCraftdream/mcp-jack"
	"golang.org/x/crypto/chacha20poly1305"
)

var zeroNonce [chacha20poly1305.NonceSize]byte

// IsRequest reports whether a signed body is a request envelope; no JSON text
// starts with these bytes.
func IsRequest(body []byte) bool { return bytes.HasPrefix(body, []byte(requestMagic)) }

// IsResponse reports whether a body is a response envelope.
func IsResponse(body []byte) bool { return bytes.HasPrefix(body, []byte(responseMagic)) }

func refusal(status int, code, message string) error {
	return &jack.Error{HTTPStatus: status, Code: code, Message: message}
}

func invalidEnvelope() error {
	return refusal(400, jack.CodeInvalidRequest, "the request envelope is malformed")
}

func decryptionFailed() error {
	return refusal(400, jack.CodeDecryptionFailed, "the request does not decrypt")
}

func badResponse() error {
	return refusal(0, jack.CodeEncryptionBadResponse, "the response does not decrypt or is malformed")
}

// RequestSID returns the session id of a request envelope (section 6 step 2).
func RequestSID(method string, envelope []byte) (SID, error) {
	var sid SID
	if method != "POST" || len(envelope) < MinRequest || !IsRequest(envelope) {
		return sid, invalidEnvelope()
	}
	copy(sid[:], envelope[4:])
	return sid, nil
}

// aeadFor derives the single-use or per-stream key from a direction key.
func aeadFor(direction *[32]byte, info ...[]byte) (cipher.AEAD, error) {
	var key [32]byte
	defer clear(key[:])
	if err := expand(&key, direction[:], string(bytes.Join(info, nil))); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key[:])
}

func requestAAD(method, target string, sid SID) []byte {
	return []byte("mcp-jack/enc1/request\n" + method + "\n" + target + "\n" + jack.EncodeBase64URL(sid[:]))
}

func responseAAD(status int, sid SID) []byte {
	return []byte("mcp-jack/enc1/response\n" + strconv.Itoa(status) + "\n" + jack.EncodeBase64URL(sid[:]))
}

// SealRequest builds a request envelope; mid must be 16 fresh random bytes.
func (k Keys) SealRequest(mid [16]byte, method, target string, plaintext []byte) ([]byte, error) {
	aead, err := aeadFor(&k.c2s, []byte("mcp-jack/enc1/request\n"), mid[:])
	if err != nil {
		return nil, invalidEnvelope()
	}
	out := make([]byte, 0, MinRequest+len(plaintext))
	out = append(out, requestMagic...)
	out = append(out, k.SID[:]...)
	out = append(out, mid[:]...)
	return aead.Seal(out, zeroNonce[:], plaintext, requestAAD(method, target, k.SID)), nil
}

// OpenRequest runs steps 2 to 4 of section 6 for the session k.
func (k Keys) OpenRequest(method, target string, envelope []byte) ([]Header, []byte, error) {
	sid, err := RequestSID(method, envelope)
	if err != nil {
		return nil, nil, err
	}
	if sid != k.SID {
		return nil, nil, refusal(409, jack.CodeEncryptionSessionUnknown, "the session is not known")
	}
	aead, err := aeadFor(&k.c2s, []byte("mcp-jack/enc1/request\n"), envelope[20:36])
	if err != nil {
		return nil, nil, decryptionFailed()
	}
	plaintext, err := aead.Open(nil, zeroNonce[:], envelope[36:], requestAAD(method, target, sid))
	if err != nil {
		return nil, nil, decryptionFailed()
	}
	headers, body, ok := decodePlaintext(plaintext, false)
	if !ok {
		return nil, nil, decryptionFailed()
	}
	return headers, body, nil
}

// SealResponse builds a response envelope bound to the 64 signature bytes of
// its request; rid must be 16 fresh random bytes.
func (k Keys) SealResponse(rid [16]byte, requestSig []byte, status int, plaintext []byte) ([]byte, error) {
	aead, err := aeadFor(&k.s2c, []byte("mcp-jack/enc1/response\n"), requestSig, rid[:])
	if err != nil {
		return nil, badResponse()
	}
	out := make([]byte, 0, MinResponse+len(plaintext))
	out = append(out, responseMagic...)
	out = append(out, rid[:]...)
	return aead.Seal(out, zeroNonce[:], plaintext, responseAAD(status, k.SID)), nil
}

// OpenResponse opens a body that is neither empty nor a plain refusal.
func (k Keys) OpenResponse(requestSig []byte, status int, envelope []byte) ([]Header, []byte, error) {
	if !IsResponse(envelope) {
		return nil, nil, refusal(0, jack.CodeEncryptionPlaintextResponse, "the response is not encrypted")
	}
	if len(envelope) < MinResponse {
		return nil, nil, badResponse()
	}
	aead, err := aeadFor(&k.s2c, []byte("mcp-jack/enc1/response\n"), requestSig, envelope[4:20])
	if err != nil {
		return nil, nil, badResponse()
	}
	plaintext, err := aead.Open(nil, zeroNonce[:], envelope[20:], responseAAD(status, k.SID))
	if err != nil {
		return nil, nil, badResponse()
	}
	headers, body, ok := decodePlaintext(plaintext, true)
	if !ok {
		return nil, nil, badResponse()
	}
	return headers, body, nil
}
