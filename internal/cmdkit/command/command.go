// Package command holds the diagnostics shared by the management commands and
// the jack services. The texts are fixed by spec 07 section 8.
package command

import (
	"encoding/json"
	"errors"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
)

// Encryption is the "encryption" member of a configuration: off, optional or
// required. An absent member stays off; "", null and other values are refused.
type Encryption jack.Encryption

// UnmarshalJSON implements json.Unmarshaler.
func (e *Encryption) UnmarshalJSON(data []byte) error {
	var value string
	if json.Unmarshal(data, &value) != nil || value == "" || !jack.Encryption(value).Valid() {
		return ErrConfig
	}
	*e = Encryption(value)
	return nil
}

var (
	ErrUsage          = errors.New("invalid command or options; see help")
	ErrConfig         = errors.New("invalid configuration or private storage")
	ErrProtocol       = errors.New("unsupported or invalid protocol message")
	ErrRemote         = errors.New("remote call failed; no retry performed")
	ErrEnrollRejected = errors.New("enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown")
	ErrCancelled      = errors.New("operation cancelled or deadline exceeded")
)

func CallDuration(ms int) (time.Duration, error) {
	if ms < 100 || ms > 30000 {
		return 0, ErrConfig
	}
	return time.Duration(ms) * time.Millisecond, nil
}
