package jack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strconv"
)

// All strings are UTF-8, joined with a single LF, no trailing LF
// (spec 01 sections 3.1 and 5, spec 03 section 3.1); ts is plain decimal.

// RequestSigningString builds the eight-line v1 request signing string:
// "mcp-jack/v1/request", method, target, aud, kid, ts, nonce, body-hash (spec 01 section 3.1).
// body is hashed over its exact bytes.
func RequestSigningString(method, target, aud, kid string, ts int64, nonce string, body []byte) string {
	return joinLines(
		"mcp-jack/v1/request",
		method,
		target,
		aud,
		kid,
		strconv.FormatInt(ts, 10),
		nonce,
		BodyHash(body),
	)
}

// ResponseSigningString builds the six-line v1 response signing string:
// "mcp-jack/v1/response", status (decimal), request-sig, kid, ts, body-hash (spec 01 section 5).
func ResponseSigningString(status int, requestSig, kid string, ts int64, body []byte) string {
	return joinLines(
		"mcp-jack/v1/response",
		strconv.Itoa(status),
		requestSig,
		kid,
		strconv.FormatInt(ts, 10),
		BodyHash(body),
	)
}

// RotateProofString builds the five-line rotate proof string:
// "mcp-jack/v1/rotate", aud, old kid, new kid, ts (spec 03 section 3.1).
func RotateProofString(aud, oldKid, newKid string, ts int64) string {
	return joinLines(
		"mcp-jack/v1/rotate",
		aud,
		oldKid,
		newKid,
		strconv.FormatInt(ts, 10),
	)
}

// EnrollProofString builds the five-line enrollment proof string:
// "mcp-jack/v1/enroll", aud, new kid, name, ts (spec 03 section 3.2).
func EnrollProofString(aud, newKid, name string, ts int64) string {
	return joinLines(
		"mcp-jack/v1/enroll",
		aud,
		newKid,
		name,
		strconv.FormatInt(ts, 10),
	)
}

// InviteKey derives the invite key pair of an invite code (spec 03 section
// 3.2). The KeyID of its public key is the invite id. The code and this key
// are secrets: neither is ever sent.
func InviteKey(code string) (ed25519.PrivateKey, error) {
	if _, err := DecodeBase64URLFixed(code, 32); err != nil {
		return nil, errors.New("jack: the invite code is not 32 bytes of canonical base64url")
	}
	seed := sha256.Sum256([]byte(joinLines("mcp-jack/v1/invite-key", code)))
	return ed25519.NewKeyFromSeed(seed[:]), nil
}

// EnrollProof returns the invite_key and invite_proof arguments that prove the
// invite code for one enrollment. ts must be the ts of the signed request.
func EnrollProof(code, aud, newKid, name string, ts int64) (inviteKey, inviteProof string, err error) {
	key, err := InviteKey(code)
	if err != nil {
		return "", "", err
	}
	defer clear(key)
	inviteKey = EncodeBase64URL(key.Public().(ed25519.PublicKey))
	inviteProof = EncodeBase64URL(ed25519.Sign(key, []byte(EnrollProofString(aud, newKid, name, ts))))
	return inviteKey, inviteProof, nil
}

// joinLines concatenates parts with "\n" and no trailing newline.
func joinLines(parts ...string) string {
	out := make([]byte, 0, 128)
	for i, p := range parts {
		if i > 0 {
			out = append(out, '\n')
		}
		out = append(out, p...)
	}
	return string(out)
}

// Encryption is the enc1 mode of a client or a server
// (spec/candidate/session-encryption.md section 5). The zero value is off.
type Encryption string

const (
	// EncryptionOff never opens or accepts a session.
	EncryptionOff Encryption = "off"
	// EncryptionOptional encrypts when the other side supports it.
	EncryptionOptional Encryption = "optional"
	// EncryptionRequired never sends, or never accepts, a plain request.
	EncryptionRequired Encryption = "required"
)

// Valid reports whether e is a defined mode, the zero value included.
func (e Encryption) Valid() bool {
	return e == "" || e == EncryptionOff || e == EncryptionOptional || e == EncryptionRequired
}

// Enabled reports whether e is optional or required.
func (e Encryption) Enabled() bool {
	return e == EncryptionOptional || e == EncryptionRequired
}
