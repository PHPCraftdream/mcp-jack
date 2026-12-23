// Package enc1 is the codec of spec/candidate/session-encryption.md: key
// schedule, envelopes, plaintext format and stream frames. It does no HTTP and
// draws no randomness; callers pass every random value in. Errors carry only a
// code, never key material or plaintext.
package enc1

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"strings"

	jack "github.com/PHPCraftdream/mcp-jack"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Suite is the only suite.
	Suite = "enc1"
	// ToolOpen is the protocol-native tool that opens a session.
	ToolOpen = "jack.session.open"
	// ToolEnroll is the other call that may be sent in the clear.
	ToolEnroll = "jack.enroll"
	// ContentType is the unsigned outer type of an envelope.
	ContentType = "application/jack-encrypted"

	// MaxHeaderBlock bounds the header block of a plaintext.
	MaxHeaderBlock = 16384
	// MinRequest and MinResponse are the shortest well-formed envelopes.
	MinRequest  = 4 + SIDSize + 16 + tagSize
	MinResponse = 4 + 16 + tagSize
	// MaxOverhead is the most an envelope adds to its body.
	MaxOverhead = MinRequest + 4 + MaxHeaderBlock

	// SIDSize is the size of a session id.
	SIDSize = 16
	// MaxLifetime is the longest session in seconds.
	MaxLifetime = 3600

	tagSize       = chacha20poly1305.Overhead
	requestMagic  = "JKE1"
	responseMagic = "JKR1"
)

// SID is a session id.
type SID [SIDSize]byte

// Keys holds the two direction keys of one session. It is a value: a copy stays
// usable after the original is erased.
type Keys struct {
	SID      SID
	c2s, s2c [32]byte
}

// Erase zeroes the keys.
func (k *Keys) Erase() { *k = Keys{} }

// Transcript is what both sides bind the session keys to.
type Transcript struct {
	Aud          string
	ClientKID    string
	RequestSig   string
	ClientPublic []byte
	ServerPublic []byte
	SID          SID
}

// Text renders T of section 3.2.
func (t Transcript) Text() string {
	return strings.Join([]string{
		"mcp-jack/enc1/transcript", t.Aud, t.ClientKID, t.RequestSig,
		jack.EncodeBase64URL(t.ClientPublic), jack.EncodeBase64URL(t.ServerPublic), jack.EncodeBase64URL(t.SID[:]),
	}, "\n")
}

func keyRejected() error {
	return &jack.Error{Code: jack.CodeKeyRejected, Message: "the X25519 public key is not acceptable"}
}

// Derive computes the session keys from the own private key and the peer's
// public key, which must be the other member of t.
func Derive(private *ecdh.PrivateKey, peer []byte, t Transcript) (Keys, error) {
	public, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return Keys{}, keyRejected()
	}
	// ECDH refuses an all-zero result.
	shared, err := private.ECDH(public)
	if err != nil {
		return Keys{}, keyRejected()
	}
	defer clear(shared)
	salt := sha256.Sum256([]byte(t.Text()))
	prk, err := hkdf.Extract(sha256.New, shared, salt[:])
	if err != nil {
		return Keys{}, keyRejected()
	}
	defer clear(prk)
	keys := Keys{SID: t.SID}
	if err := expand(&keys.c2s, prk, "mcp-jack/enc1/c2s"); err != nil {
		return Keys{}, err
	}
	if err := expand(&keys.s2c, prk, "mcp-jack/enc1/s2c"); err != nil {
		return Keys{}, err
	}
	return keys, nil
}

func expand(dst *[32]byte, prk []byte, info string) error {
	out, err := hkdf.Expand(sha256.New, prk, info, len(dst))
	if err != nil {
		return keyRejected()
	}
	copy(dst[:], out)
	clear(out)
	return nil
}
