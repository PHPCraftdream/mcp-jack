package encclient

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PHPCraftdream/mcp-jack/internal/enc1"
)

// Concurrent first calls share one opening, a caller that leaves does not break
// it, and the last one leaving cancels it.
func TestSharedOpening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache Cache
		key := Key{KID: "k"}
		release := make(chan struct{})
		openings := 0
		open := func(ctx context.Context) (opened, error) {
			openings++
			select {
			case <-release:
				return opened{keys: enc1.Keys{SID: enc1.SID{byte(openings)}}, lifetime: time.Hour}, nil
			case <-ctx.Done():
				return opened{}, ctx.Err()
			}
		}
		type outcome struct {
			keys *enc1.Keys
			err  error
		}
		get := func(ctx context.Context) <-chan outcome {
			done := make(chan outcome, 1)
			go func() {
				keys, err := cache.get(ctx, key, true, time.Now, open)
				done <- outcome{keys, err}
			}()
			return done
		}
		first, cancel := context.WithCancel(t.Context())
		left, stayed := get(first), get(t.Context())
		synctest.Wait()
		cancel()
		if got := <-left; !errors.Is(got.err, context.Canceled) {
			t.Fatal("the cancelled caller got", got.err)
		}
		close(release)
		if got := <-stayed; got.err != nil || got.keys.SID != (enc1.SID{1}) || openings != 1 {
			t.Fatal("the other caller got", got.err, openings)
		}

		// Alone, a leaving caller takes its opening with it.
		release = make(chan struct{})
		alone, cancelAlone := context.WithCancel(t.Context())
		key = Key{KID: "other"}
		only := get(alone)
		synctest.Wait()
		cancelAlone()
		<-only
		synctest.Wait()
		close(release)
		if got := <-get(t.Context()); got.err != nil || openings != 3 {
			t.Fatal("a cancelled opening was reused", got.err, openings)
		}

		// Expiry erases the keys even when nothing asks for them.
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if len(cache.sessions) != 0 || !cache.established {
			t.Fatal("sessions kept past expiry", len(cache.sessions))
		}
	})
}
