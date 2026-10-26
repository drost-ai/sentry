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

// FuzzVerifyRejectsForgedHeaders feeds arbitrary Sentry-Probe headers to a
// checker. Seeds are well-formed probes signed with a different key, so any
// acceptance would be a forgery; Verify must also never panic.
func FuzzVerifyRejectsForgedHeaders(f *testing.F) {
	dir := f.TempDir()
	load := func(name string) *seal.Key {
		path := filepath.Join(dir, name)
		seal.GenerateKeyFile(path, "probe")
		k, err := seal.LoadKeyFile(path)
		if err != nil {
			f.Fatal(err)
		}
		return k
	}
	trusted, attacker := load("trusted.key"), load("attacker.key")
	c := NewChecker(trusted, "demo-web")
	now := time.Now()
	for _, exp := range []string{"deny", "pass"} {
		f.Add(Sign(attacker, contract.NewID("pb"), exp, "GET", "/api/search?q=1", "demo-web", now), "GET", "/api/search?q=1")
	}
	f.Add("v1.pb_aaaaaaaaaaaaaaaaaaaaaaaaaa.deny.0.00", "GET", "/")
	f.Add("v1....", "POST", "/upload")
	f.Fuzz(func(t *testing.T, header, method, uri string) {
		if p, err := c.Verify(header, method, uri); err == nil {
			t.Fatalf("forged probe header accepted: %q -> %+v", header, p)
		}
	})
}

// A v2 probe carries an assumed source covered by the MAC: changing the
// source, or presenting it as v1, fails authentication.
func TestProbeWithAssumedSource(t *testing.T) {
	k := key(t)
	c := NewChecker(k, "demo-web")
	id := contract.NewID("pb")
	h := SignWithSource(k, id, "deny", "GET", "/api/items/1", "demo-web", "198.51.100.7", time.Now())
	p, err := c.Verify(h, "GET", "/api/items/1")
	if err != nil || p.AssumedSource != "198.51.100.7" || p.ProbeID != id {
		t.Fatalf("valid v2 probe: %+v %v", p, err)
	}
	parts := strings.Split(SignWithSource(k, contract.NewID("pb"), "deny", "GET", "/api/items/1", "demo-web", "198.51.100.7", time.Now()), ".")
	parts[4] = "198_51_100_8"
	if _, err := c.Verify(strings.Join(parts, "."), "GET", "/api/items/1"); err != ErrForged {
		t.Fatalf("changed source: %v", err)
	}
	parts = strings.Split(SignWithSource(k, contract.NewID("pb"), "deny", "GET", "/api/items/1", "demo-web", "198.51.100.7", time.Now()), ".")
	v1 := strings.Join([]string{"v1", parts[1], parts[2], parts[3], parts[5]}, ".")
	if _, err := c.Verify(v1, "GET", "/api/items/1"); err != ErrForged {
		t.Fatalf("v2 MAC presented as v1: %v", err)
	}
	for _, bad := range []string{"2001_db8__1", "999_1_1_1", "", "198_51_100_007"} {
		parts[4] = bad
		if _, err := c.Verify(strings.Join(parts, "."), "GET", "/api/items/1"); err != ErrMalformed {
			t.Errorf("source %q: %v", bad, err)
		}
	}
}
