package urlpolicy

import (
	"errors"
	"net/http"
	"testing"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/client/internal/testfixture"
)

func TestCheckFixture(t *testing.T) {
	encrypted := 0
	for _, c := range testfixture.LoadURLPolicyCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			if c.AllowEncrypted {
				encrypted++
			}
			for _, mode := range []jack.Encryption{"", jack.EncryptionOff, jack.EncryptionOptional, jack.EncryptionRequired} {
				want := c.Allow || c.AllowEncrypted && mode == jack.EncryptionRequired
				if err := Check(c.URL, mode); (err == nil) != want {
					t.Errorf("Check(%q, %q) = %v, want accepted %t", c.URL, mode, err, want)
				}
			}
			if err := CheckSyntax(c.URL); (err == nil) != (c.Allow || c.AllowEncrypted) {
				t.Errorf("CheckSyntax(%q) = %v", c.URL, err)
			}
			if err := CheckDestination(c.URL); (err == nil) != c.Allow || errors.Is(err, ErrInsecureDestination) != c.AllowEncrypted {
				t.Errorf("CheckDestination(%q) = %v", c.URL, err)
			}
		})
	}
	if encrypted == 0 {
		t.Fatal("the fixture has no allow_encrypted row")
	}
}

// Encryption does not cover outer headers, so credentials never go over http.
func TestCheckRequestRefusesCredentials(t *testing.T) {
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "aUTHORIZATION"} {
		for url, want := range map[string]bool{"http://203.0.113.7/mcp": false, "http://127.0.0.1/mcp": true, "https://203.0.113.7/mcp": true} {
			r, err := http.NewRequest(http.MethodPost, url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckRequest(r, jack.EncryptionRequired); err != nil {
				t.Fatalf("%s without %s: %v", url, name, err)
			}
			r.Header[name] = []string{"secret"}
			err = CheckRequest(r, jack.EncryptionRequired)
			var refused *jack.Error
			if want && err != nil || !want && (!errors.As(err, &refused) || refused.Code != jack.CodeEncryptionRequired) {
				t.Errorf("%s with %s: %v", url, name, err)
			}
		}
	}
}
