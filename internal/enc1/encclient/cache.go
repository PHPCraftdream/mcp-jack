// Package encclient is the client side of the encrypted sessions, shared by
// the signing transport, the rotation client and the commands. It performs no
// I/O of its own: the caller supplies the signed and verified exchanges.
package encclient

import (
	"context"
	"errors"
	"sync"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
)

// errUnsupported is the verified answer "there is no jack.session.open".
var errUnsupported = errors.New("encclient: the server does not support enc1")

const unsupportedMemo = enc1.MaxLifetime * time.Second

// Key names what one session belongs to.
type Key struct{ KID, Aud, Endpoint, ServerKID string }

type session struct {
	keys             enc1.Keys
	renewAt, expires time.Time
}

type flight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	// keys and err are written before done is closed.
	keys *enc1.Keys
	err  error
}

// Cache holds the sessions of one client object. The zero value is ready.
type Cache struct {
	mu          sync.Mutex
	sessions    map[Key]session
	flights     map[Key]*flight
	unsupported map[Key]time.Time
	// established is set by the first session and never cleared: from then on
	// this client sends no plain request (section 5.2).
	established bool
}

// Established reports whether a session was ever opened.
func (c *Cache) Established() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.established
}

// Drop forgets the session of key if it still is the one with sid.
func (c *Cache) Drop(key Key, sid enc1.SID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.sessions[key]; ok && s.keys.SID == sid {
		delete(c.sessions, key)
	}
}

// Forget drops the remembered "not supported" of key: the server has just shown
// that it knows encryption.
func (c *Cache) Forget(key Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.unsupported, key)
}

// sweep erases the expired sessions.
func (c *Cache) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, s := range c.sessions {
		if !now.Before(s.expires) {
			delete(c.sessions, key)
		}
	}
}

// opened is a freshly derived session and its lifetime.
type opened struct {
	keys     enc1.Keys
	lifetime time.Duration
}

func unavailable() error {
	return &jack.Error{Code: jack.CodeEncryptionUnavailable, Message: "the server does not support encrypted sessions"}
}

// get returns a copy of the keys of the session of key, opening one when there
// is none. A nil result without an error means "send in the clear", which only
// an optional client that never had a session can get. Concurrent callers share
// one opening, which is cancelled only when all of them have left.
func (c *Cache) get(ctx context.Context, key Key, required bool, now func() time.Time, open func(context.Context) (opened, error)) (*enc1.Keys, error) {
	c.mu.Lock()
	at := now()
	if s, ok := c.sessions[key]; ok && at.Before(s.renewAt) {
		keys := s.keys
		c.mu.Unlock()
		return &keys, nil
	}
	if until, ok := c.unsupported[key]; ok && !required && !c.established && at.Before(until) {
		c.mu.Unlock()
		return nil, nil
	}
	f := c.flights[key]
	if f == nil {
		openCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight{done: make(chan struct{}), cancel: cancel}
		if c.flights == nil {
			c.flights = map[Key]*flight{}
		}
		c.flights[key] = f
		go c.run(openCtx, key, f, now, open)
	}
	f.waiters++
	c.mu.Unlock()

	select {
	case <-f.done:
	case <-ctx.Done():
		c.mu.Lock()
		f.waiters--
		if f.waiters == 0 {
			f.cancel()
			if c.flights[key] == f {
				delete(c.flights, key)
			}
		}
		c.mu.Unlock()
		return nil, ctx.Err()
	}
	if f.err != nil {
		if !errors.Is(f.err, errUnsupported) {
			return nil, f.err
		}
		if required || c.Established() {
			return nil, unavailable()
		}
		return nil, nil
	}
	keys := *f.keys
	return &keys, nil
}

func (c *Cache) run(ctx context.Context, key Key, f *flight, now func() time.Time, open func(context.Context) (opened, error)) {
	defer f.cancel()
	sent := now()
	result, err := func() (result opened, err error) {
		defer func() {
			if recover() != nil {
				err = errors.New("jack client: opening the encrypted session failed")
			}
		}()
		return open(ctx)
	}()

	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(f.done)
	if f.err = err; err == nil {
		keys := result.keys
		f.keys = &keys
	}
	if c.flights[key] != f {
		return
	}
	delete(c.flights, key)
	switch {
	case err == nil:
		// Counting from before the request keeps the client's expiry no later
		// than the server's.
		margin := min(result.lifetime/10, time.Minute)
		if c.sessions == nil {
			c.sessions = map[Key]session{}
		}
		c.sessions[key] = session{keys: result.keys, renewAt: sent.Add(result.lifetime - margin), expires: sent.Add(result.lifetime)}
		c.established = true
		delete(c.unsupported, key)
		time.AfterFunc(result.lifetime, func() { c.sweep(now()) })
	case errors.Is(err, errUnsupported) && !c.established:
		if c.unsupported == nil {
			c.unsupported = map[Key]time.Time{}
		}
		c.unsupported[key] = sent.Add(unsupportedMemo)
	}
}
