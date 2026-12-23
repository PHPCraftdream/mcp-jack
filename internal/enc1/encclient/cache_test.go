package encclient

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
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

// Section 6: a verified answer to the opening that cannot be used is
// encryption_bad_response; only a verified refusal means "not supported".
func TestOpeningAnswerCodes(t *testing.T) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	zero := `{"result":{"structuredContent":{"suite":"enc1","sid":"` + jack.EncodeBase64URL(make([]byte, 16)) +
		`","public_key":"` + jack.EncodeBase64URL(make([]byte, 32)) + `","expires_in":60}}}`
	for name, reply := range map[string]Reply{
		"status without a code": {Status: 500, Body: []byte("oops")},
		"denial without a code": {Status: 403},
		"not a result":          {Status: 200, Body: []byte(`{}`)},
		"all-zero result":       {Status: 200, Body: []byte(zero)},
	} {
		_, err := finish(private, private.PublicKey().Bytes(), Key{}, reply)
		var refused *jack.Error
		if !errors.As(err, &refused) || refused.Code != jack.CodeEncryptionBadResponse {
			t.Error(name, err)
		}
	}
	_, err = finish(private, nil, Key{}, Reply{Status: 403, Body: []byte(`{"error":{"code":"operation_denied"}}`)})
	if !errors.Is(err, errUnsupported) {
		t.Error("a verified denial:", err)
	}
}
