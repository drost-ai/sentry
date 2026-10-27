// Package keys provides archive payload keys (docs/e03-custody-contract.md
// section 8.2). A provider generates a fresh 256-bit data key per archive
// unit and returns it with its wrapped form; the wrapped form is stored
// with the unit, and unwrapping it requires the same binding (installation,
// target, class, unit and format), which providers authenticate (AES-GCM
// associated data for the local provider, the KMS encryption context for
// AWS KMS).
//
// Key wrapping is separate from payload encryption: payload keys are used
// by the archive format, never by a provider. Providers never fall back to
// one another or to plaintext; an unavailable or denied provider is
// ErrKeyUnavailable.
package keys

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
)

// Provider kinds.
const (
	ProviderLocal  = "local"
	ProviderAWSKMS = "aws-kms"
)

// Binding is the context a payload key is bound to. Every field is part of
// the authenticated wrapping context.
type Binding struct {
	Installation string `json:"installation"`
	Target       string `json:"target"`
	Class        string `json:"class"`
	Unit         string `json:"unit"`   // archive segment or preservation unit ID
	Format       string `json:"format"` // the unit's format identifier
}

// Map returns the binding as an encryption context.
func (b Binding) Map() map[string]string {
	return map[string]string{"installation": b.Installation, "target": b.Target, "class": b.Class, "unit": b.Unit, "format": b.Format}
}

// canonical is a stable, unambiguous encoding of the binding.
func (b Binding) canonical() []byte {
	m := b.Map()
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString("drost.sentry.key-binding.v1")
	for _, k := range keys {
		fmt.Fprintf(&sb, "\x00%s=%d:%s", k, len(m[k]), m[k])
	}
	return []byte(sb.String())
}

// Validate requires every field.
func (b Binding) Validate() error {
	if b.Installation == "" || b.Target == "" || b.Class == "" || b.Unit == "" || b.Format == "" {
		return errors.New("keys: incomplete key binding")
	}
	return nil
}

// WrappedKey is a payload key as stored with its unit.
type WrappedKey struct {
	Provider   string `json:"provider"`
	KeyRef     string `json:"key_ref"`           // local key ring ID; KMS key ARN
	Version    string `json:"version,omitempty"` // local key version
	Ciphertext []byte `json:"ciphertext"`
}

// Provider issues and unwraps payload keys.
type Provider interface {
	Kind() string
	// KeyRef identifies the wrapping key new units use.
	KeyRef() string
	GenerateDataKey(ctx context.Context, b Binding) (plaintext []byte, wrapped WrappedKey, err error)
	Unwrap(ctx context.Context, w WrappedKey, b Binding) ([]byte, error)
}

// ErrKeyUnavailable means the provider could not produce or unwrap a key:
// unreachable, throttled, denied, disabled or missing. Archive sealing
// pauses; reads report key_unavailable. Reason says which, without key
// material.
type ErrKeyUnavailable struct {
	Provider string
	Reason   string
	Cause    error
}

func (e *ErrKeyUnavailable) Error() string {
	return fmt.Sprintf("key provider %s unavailable: %s", e.Provider, e.Reason)
}

func (e *ErrKeyUnavailable) Unwrap() error { return e.Cause }

// IsUnavailable reports whether err is a key-provider unavailability.
func IsUnavailable(err error) bool {
	var u *ErrKeyUnavailable
	return errors.As(err, &u)
}

// ErrMismatch means a wrapped key does not unwrap under the given binding
// (another unit, target, class or installation, or a tampered key).
var ErrMismatch = errors.New("keys: wrapped key does not authenticate for this binding")

// Counted wraps a provider and counts the calls it forwards (the archive
// trace reports them; a KMS bills each request).
type Counted struct {
	Provider
	Generates, Unwraps atomic.Int64
}

func (c *Counted) GenerateDataKey(ctx context.Context, b Binding) ([]byte, WrappedKey, error) {
	c.Generates.Add(1)
	return c.Provider.GenerateDataKey(ctx, b)
}

func (c *Counted) Unwrap(ctx context.Context, w WrappedKey, b Binding) ([]byte, error) {
	c.Unwraps.Add(1)
	return c.Provider.Unwrap(ctx, w, b)
}
