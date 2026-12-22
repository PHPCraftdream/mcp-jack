// Package invite holds the enrollment proof check shared by the verifier and
// the protocol-native tools.
package invite

import (
	"encoding/json"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/server/internal/jsonvalue"
)

// Proof is the invite part of the jack.enroll arguments.
type Proof struct {
	// ID is the id of the invite the submitted key names.
	ID        string
	name      string
	key, sign []byte
}

// ParseProof reads the proof from the arguments of jack.enroll. It checks the
// encodings only, so the caller can look the invite up before Verify.
func ParseProof(args map[string]json.RawMessage) (Proof, bool) {
	name, okName := jsonvalue.String(args["name"])
	keyText, okKey := jsonvalue.String(args["invite_key"])
	signText, okSign := jsonvalue.String(args["invite_proof"])
	if !okName || !okKey || !okSign {
		return Proof{}, false
	}
	key, err := jack.DecodeBase64URLFixed(keyText, 32)
	if err != nil {
		return Proof{}, false
	}
	sign, err := jack.DecodeBase64URLFixed(signText, 64)
	if err != nil {
		return Proof{}, false
	}
	return Proof{ID: jack.KeyID(key), name: name, key: key, sign: sign}, true
}

// Verify reports whether the proof was made for this audience, key and time
// (spec 03 section 3.2).
func (p Proof) Verify(aud, kid string, ts int64) bool {
	return jack.Verify(p.key, []byte(jack.EnrollProofString(aud, kid, p.name, ts)), p.sign)
}
