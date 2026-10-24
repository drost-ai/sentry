package auth

import (
	"regexp"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestTokenFormatAndHint(t *testing.T) {
	tokenRE := regexp.MustCompile(contract.TokenPattern)
	hintRE := regexp.MustCompile(`^sst_[a-z]{2,10}_[A-Za-z0-9_-]{4}$`)
	seen := map[string]bool{}
	for _, role := range contract.Roles {
		for i := 0; i < 2000; i++ {
			token, digest := NewToken(role)
			if !tokenRE.MatchString(token) {
				t.Fatalf("token %q does not match %s", token, contract.TokenPattern)
			}
			if h := hint(token); !hintRE.MatchString(h) || h == token {
				t.Fatalf("hint %q for %q", h, token)
			}
			if seen[digest] || len(digest) != 64 || TokenDigest(token) != digest {
				t.Fatal("token digests repeat or are inconsistent")
			}
			seen[digest] = true
		}
	}
}
