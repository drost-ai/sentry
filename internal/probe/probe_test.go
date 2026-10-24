package probe

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

func key(t *testing.T) *seal.Key {
	path := filepath.Join(t.TempDir(), "probe.key")
	seal.GenerateKeyFile(path, "probe")
	k, err := seal.LoadKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestProbeAuthentication(t *testing.T) {
	k := key(t)
	c := NewChecker(k, "demo-web")
	id := contract.NewID("pb")
	h := Sign(k, id, "deny", "GET", "/api/search?x=1", "demo-web", time.Now())
	if p, err := c.Verify(h, "GET", "/api/search?x=1"); err != nil || p.ProbeID != id || p.Expected != "deny" {
		t.Fatalf("valid probe: %v", err)
	}
	if _, err := c.Verify(h, "GET", "/api/search?x=1"); err != ErrReplay {
		t.Fatalf("replay: %v", err)
	}
	fresh := func(method, uri, target string, at time.Time, k *seal.Key) string {
		return Sign(k, contract.NewID("pb"), "pass", method, uri, target, at)
	}
	cases := map[string]struct {
		header, method, uri string
		want                error
	}{
		"other uri":    {fresh("GET", "/a", "demo-web", time.Now(), k), "GET", "/b", ErrForged},
		"other method": {fresh("GET", "/a", "demo-web", time.Now(), k), "POST", "/a", ErrForged},
		"other target": {fresh("GET", "/a", "other-web", time.Now(), k), "GET", "/a", ErrForged},
		"other key":    {fresh("GET", "/a", "demo-web", time.Now(), key(t)), "GET", "/a", ErrForged},
		"too old":      {fresh("GET", "/a", "demo-web", time.Now().Add(-2*time.Minute), k), "GET", "/a", ErrExpired},
		"future":       {fresh("GET", "/a", "demo-web", time.Now().Add(2*time.Minute), k), "GET", "/a", ErrExpired},
		"garbage":      {"v1.x.y", "GET", "/a", ErrMalformed},
		"bad expected": {strings.Replace(fresh("GET", "/a", "demo-web", time.Now(), k), ".pass.", ".maybe.", 1), "GET", "/a", ErrMalformed},
	}
	for name, tc := range cases {
		if _, err := c.Verify(tc.header, tc.method, tc.uri); err != tc.want {
			t.Errorf("%s: got %v want %v", name, err, tc.want)
		}
	}
}
