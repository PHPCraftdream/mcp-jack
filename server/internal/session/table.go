// Package session holds the server side of the encrypted sessions: the session
// table and the response writer of an opened envelope.
package session

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
	"github.com/PHPCraftdream/mcp-jack/server/internal/jsonvalue"
)

// Limits bounds the encrypted sessions of a server. A zero field means the
// default.
type Limits struct {
	// Lifetime of a session, whole seconds from 1 to 3600; default 3600.
	Lifetime time.Duration
	// PerKey is the number of sessions of one registered user, all of whose keys
	// share it; the oldest is dropped for a new one. Default 8.
	PerKey int
	// Total is the number of sessions; a further open is refused with 429.
	// Default 4096.
	Total int
}

// Normalize fills the defaults and refuses values outside the ranges.
func (l Limits) Normalize() (Limits, error) {
	if l.Lifetime == 0 {
		l.Lifetime = enc1.MaxLifetime * time.Second
	}
	if l.PerKey == 0 {
		l.PerKey = 8
	}
	if l.Total == 0 {
		l.Total = 4096
	}
	if l.Lifetime < time.Second || l.Lifetime > enc1.MaxLifetime*time.Second || l.Lifetime%time.Second != 0 {
		return l, errors.New("server: session lifetime must be whole seconds from 1 to 3600")
	}
	if l.PerKey < 0 || l.Total < 0 {
		return l, errors.New("server: session limits must not be negative")
	}
	return l, nil
}

type entry struct {
	keys    enc1.Keys
	kid     string
	owner   string
	expires int64
	timer   *time.Timer
}

// Table is the in-memory session table; it is never written to disk.
type Table struct {
	mu     sync.Mutex
	limits Limits
	// now is the server's monotone effective time in Unix seconds.
	now      func() int64
	sessions map[enc1.SID]*entry
	// byOwner lists the sessions of one registry name, oldest first. Key
	// rotation keeps the name, so it cannot be used to exceed the limit.
	byOwner map[string][]enc1.SID
}

// NewTable returns a table for normalized limits.
func NewTable(limits Limits, now func() int64) *Table {
	return &Table{limits: limits, now: now, sessions: map[enc1.SID]*entry{}, byOwner: map[string][]enc1.SID{}}
}

// remove erases one session; the caller holds mu.
func (t *Table) remove(sid enc1.SID) {
	e, ok := t.sessions[sid]
	if !ok {
		return
	}
	e.keys.Erase()
	e.timer.Stop()
	delete(t.sessions, sid)
	rest := slices.DeleteFunc(t.byOwner[e.owner], func(other enc1.SID) bool { return other == sid })
	if len(rest) == 0 {
		delete(t.byOwner, e.owner)
	} else {
		t.byOwner[e.owner] = rest
	}
}

// sweep erases every expired session; the caller holds mu.
func (t *Table) sweep(now int64) {
	for sid, e := range t.sessions {
		if now >= e.expires {
			t.remove(sid)
		}
	}
}

// Lookup returns a copy of the keys of a live session of kid.
func (t *Table) Lookup(sid enc1.SID, kid string) (enc1.Keys, bool) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.sessions[sid]
	if ok && now >= e.expires {
		t.remove(sid)
		return enc1.Keys{}, false
	}
	if !ok || e.kid != kid {
		return enc1.Keys{}, false
	}
	return e.keys, true
}

// Len is the number of held sessions.
func (t *Table) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions)
}

func (t *Table) insert(owner, kid string, keys enc1.Keys) error {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweep(now)
	for len(t.byOwner[owner]) >= t.limits.PerKey {
		t.remove(t.byOwner[owner][0])
	}
	if len(t.sessions) >= t.limits.Total {
		return &jack.Error{HTTPStatus: 429, Code: jack.CodeSessionLimitExceeded, Message: "no further session can be opened"}
	}
	sid := keys.SID
	e := &entry{keys: keys, kid: kid, owner: owner, expires: now + int64(t.limits.Lifetime/time.Second)}
	// Erases at expiry even when no request arrives.
	e.timer = time.AfterFunc(t.limits.Lifetime+time.Second, func() {
		now := t.now()
		t.mu.Lock()
		defer t.mu.Unlock()
		t.sweep(now)
	})
	t.sessions[sid] = e
	t.byOwner[owner] = append(t.byOwner[owner], sid)
	return nil
}

// Call is the authenticated jack.session.open call.
type Call struct {
	Aud string
	Kid string
	// Owner is what the per-key limit counts: the stable name of the caller.
	Owner      string
	RequestSig string
	Arguments  json.RawMessage
}

func internalError() *jack.Error {
	return &jack.Error{HTTPStatus: 500, Code: "internal_error", Message: "internal error"}
}

// Open answers jack.session.open and returns its structured result.
func (t *Table) Open(call Call) (map[string]any, *jack.Error) {
	invalid := &jack.Error{HTTPStatus: 400, Code: jack.CodeInvalidParams, Message: "an argument is missing, mistyped or out of range"}
	var args map[string]json.RawMessage
	if json.Unmarshal(call.Arguments, &args) != nil || args == nil {
		return nil, invalid
	}
	suite, okSuite := jsonvalue.String(args["suite"])
	encoded, okKey := jsonvalue.String(args["public_key"])
	if !okSuite || !okKey || suite != enc1.Suite {
		return nil, invalid
	}
	peer, err := jack.DecodeBase64URLFixed(encoded, 32)
	if err != nil {
		return nil, invalid
	}
	// The private key is used for this one derivation and then dropped.
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, internalError()
	}
	var sid enc1.SID
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, internalError()
	}
	public := private.PublicKey().Bytes()
	keys, err := enc1.Derive(private, peer, enc1.Transcript{
		Aud: call.Aud, ClientKID: call.Kid, RequestSig: call.RequestSig,
		ClientPublic: peer, ServerPublic: public, SID: sid,
	})
	if err != nil {
		return nil, &jack.Error{HTTPStatus: 400, Code: jack.CodeKeyRejected, Message: "the public key is not acceptable"}
	}
	defer keys.Erase()
	if err := t.insert(call.Owner, call.Kid, keys); err != nil {
		var refused *jack.Error
		if errors.As(err, &refused) {
			return nil, refused
		}
		return nil, internalError()
	}
	return map[string]any{
		"suite": enc1.Suite, "sid": jack.EncodeBase64URL(sid[:]),
		"public_key": jack.EncodeBase64URL(public), "expires_in": int64(t.limits.Lifetime / time.Second),
	}, nil
}
