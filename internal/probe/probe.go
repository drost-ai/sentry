// Package probe authenticates platform verification probes. A probe is a
// real HTTP request sent through a gateway listener to observe a policy's
// effect; the gateway evaluates it with its installed policies but never
// forwards it upstream, so verification cannot replay attack-shaped traffic
// at the application.
//
// The probe header is
//
//	Sentry-Probe: v1.<probe_id>.<expected>.<unix_seconds>.<hex HMAC-SHA-256>
//
// with the MAC over (probe_id, expected, unix_seconds, method, request-URI,
// target) under the probe subkey of a key file shared only by the platform
// and that target's gateways. Probes expire after MaxAge and are single use.
package probe

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// Header is the probe header name.
const Header = "Sentry-Probe"

// MaxAge bounds clock skew and replay windows.
const MaxAge = 60 * time.Second

func mac(key *seal.Key, id, expected string, ts int64, method, uri, target string) string {
	m := hmac.New(sha256.New, key.Subkey(seal.PurposeProbe))
	for _, part := range []string{"drost.sentry.probe.v1", id, expected, strconv.FormatInt(ts, 10), method, uri, target} {
		fmt.Fprintf(m, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// Sign returns the header value for a probe request.
func Sign(key *seal.Key, id, expected, method, uri, target string, now time.Time) string {
	ts := now.Unix()
	return fmt.Sprintf("v1.%s.%s.%d.%s", id, expected, ts, mac(key, id, expected, ts, method, uri, target))
}

// Checker verifies probe headers for one target, rejecting forgeries,
// stale timestamps and replays.
type Checker struct {
	key    *seal.Key
	target string
	now    func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
}

// NewChecker creates a checker.
func NewChecker(key *seal.Key, target string) *Checker {
	return &Checker{key: key, target: target, now: time.Now, seen: map[string]time.Time{}}
}

// Errors from Verify.
var (
	ErrMalformed = errors.New("malformed probe header")
	ErrForged    = errors.New("probe authentication failed")
	ErrExpired   = errors.New("probe timestamp outside the allowed window")
	ErrReplay    = errors.New("probe already used")
)

// Verify authenticates a header for the given request line.
func (c *Checker) Verify(header, method, uri string) (*contract.Probe, error) {
	parts := strings.Split(header, ".")
	if len(parts) != 5 || parts[0] != "v1" || !contract.ValidID("pb", parts[1]) || (parts[2] != "deny" && parts[2] != "pass") {
		return nil, ErrMalformed
	}
	ts, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil {
		return nil, ErrMalformed
	}
	want := mac(c.key, parts[1], parts[2], ts, method, uri, c.target)
	if !hmac.Equal([]byte(want), []byte(parts[4])) {
		return nil, ErrForged
	}
	now := c.now()
	at := time.Unix(ts, 0)
	if now.Sub(at) > MaxAge || at.Sub(now) > MaxAge {
		return nil, ErrExpired
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, t := range c.seen {
		if now.Sub(t) > 2*MaxAge {
			delete(c.seen, id)
		}
	}
	if _, used := c.seen[parts[1]]; used {
		return nil, ErrReplay
	}
	c.seen[parts[1]] = now
	return &contract.Probe{ProbeID: parts[1], Expected: parts[2]}, nil
}
