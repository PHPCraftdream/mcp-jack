// Package command holds the diagnostics shared by the management commands and
// the jack services. The texts are fixed by spec 07 section 8.
package command

import (
	"errors"
	"time"
)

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
