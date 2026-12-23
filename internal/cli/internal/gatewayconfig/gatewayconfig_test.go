package gatewayconfig

import (
	"encoding/json"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
)

// "encryption" is optional, off by default, and takes exactly three values.
func TestEncryptionMember(t *testing.T) {
	for document, want := range map[string]jack.Encryption{
		`{}`: "", `{"encryption":"off"}`: jack.EncryptionOff,
		`{"encryption":"optional"}`: jack.EncryptionOptional, `{"encryption":"required"}`: jack.EncryptionRequired,
	} {
		var c Config
		if err := json.Unmarshal([]byte(document), &c); err != nil || jack.Encryption(c.Encryption) != want {
			t.Error(document, c.Encryption, err)
		}
	}
	for _, value := range []string{`""`, `null`, `"on"`, `"Required"`, `true`, `1`} {
		var c Config
		if json.Unmarshal([]byte(`{"encryption":`+value+`}`), &c) == nil {
			t.Error(value, "was accepted")
		}
	}
}
