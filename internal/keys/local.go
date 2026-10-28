package keys

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/seal"
)

// Local is the local key provider: a key ring directory of owner-only key
// files (drost.sentry.local-key.v1), archive-<n>.key. The newest file wraps
// new payload keys; every file unwraps the keys it wrapped, so rotation
// adds a file and old units stay readable. Each payload key is wrapped with
// AES-256-GCM under the file's archive-wrap subkey with the binding as
// associated data.
//
// Local keys are an explicitly selected profile, never a fallback for a
// KMS provider.
type Local struct {
	ring    string
	keys    map[string][]byte // version -> wrap subkey
	newest  string
	ringRef string
}

// OpenLocal loads the key ring in dir (at least one key file).
func OpenLocal(dir string) (*Local, error) {
	if err := seal.CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	l := &Local{ring: dir, keys: map[string][]byte{}}
	var versions []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "archive-") || !strings.HasSuffix(name, ".key") {
			continue
		}
		k, err := seal.LoadKeyFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("archive key %s: %w", name, err)
		}
		v := strings.TrimSuffix(strings.TrimPrefix(name, "archive-"), ".key")
		l.keys[v] = k.Subkey(seal.PurposeArchiveWrap)
		versions = append(versions, v)
	}
	if len(versions) == 0 {
		return nil, fmt.Errorf("archive key ring %s holds no archive-<n>.key file", dir)
	}
	sort.Slice(versions, func(i, j int) bool {
		if len(versions[i]) != len(versions[j]) {
			return len(versions[i]) < len(versions[j])
		}
		return versions[i] < versions[j]
	})
	l.newest = versions[len(versions)-1]
	l.ringRef = "local:" + filepath.Base(dir)
	return l, nil
}

// AddLocalKey creates the next key version in the ring (rotation). It never
// overwrites a file.
func AddLocalKey(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for n := 1; n < 1<<20; n++ {
		path := filepath.Join(dir, fmt.Sprintf("archive-%d.key", n))
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if _, err := seal.GenerateKeyFile(path, "archive-key-ring"); err != nil {
			return "", err
		}
		return fmt.Sprint(n), nil
	}
	return "", errors.New("archive key ring is full")
}

func (l *Local) Kind() string   { return ProviderLocal }
func (l *Local) KeyRef() string { return l.ringRef }

func gcmFor(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (l *Local) aad(b Binding, version string) []byte {
	return append(append(b.canonical(), 0), []byte("local-version="+version)...)
}

// GenerateDataKey returns a fresh random key wrapped by the newest version.
func (l *Local) GenerateDataKey(_ context.Context, b Binding) ([]byte, WrappedKey, error) {
	if err := b.Validate(); err != nil {
		return nil, WrappedKey{}, err
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, WrappedKey{}, err
	}
	aead, err := gcmFor(l.keys[l.newest])
	if err != nil {
		return nil, WrappedKey{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, WrappedKey{}, err
	}
	ct := aead.Seal(nonce, nonce, dek, l.aad(b, l.newest))
	return dek, WrappedKey{Provider: ProviderLocal, KeyRef: l.ringRef, Version: l.newest, Ciphertext: ct}, nil
}

// Unwrap opens a key wrapped by any version of this ring.
func (l *Local) Unwrap(_ context.Context, w WrappedKey, b Binding) ([]byte, error) {
	if w.Provider != ProviderLocal || w.KeyRef != l.ringRef {
		return nil, &ErrKeyUnavailable{Provider: ProviderLocal, Reason: "the unit was wrapped by another key provider or ring"}
	}
	kek, ok := l.keys[w.Version]
	if !ok {
		return nil, &ErrKeyUnavailable{Provider: ProviderLocal, Reason: "key version " + w.Version + " is not in the ring"}
	}
	aead, err := gcmFor(kek)
	if err != nil {
		return nil, err
	}
	if len(w.Ciphertext) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrMismatch
	}
	ns := aead.NonceSize()
	dek, err := aead.Open(nil, w.Ciphertext[:ns], w.Ciphertext[ns:], l.aad(b, w.Version))
	if err != nil || len(dek) != 32 {
		return nil, ErrMismatch
	}
	return dek, nil
}
