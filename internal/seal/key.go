// Package seal implements Sentry's encrypted evidence format and local key
// handling using only standard-library primitives (AES-256-GCM, HKDF-SHA-256,
// HMAC-SHA-256, SHA-256, crypto/rand). It invents no cryptographic algorithm:
// the streaming format is the STREAM construction (Hoang, Reyhanitabar,
// Rogaway, Vizár, "Online Authenticated-Encryption and its Nonce-Reuse
// Misuse-Resistance", CRYPTO 2015) instantiated with AES-256-GCM, as used by
// age and Tink streaming AEAD.
package seal

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// KeyFileFormat identifies a local key file.
const KeyFileFormat = "drost.sentry.local-key.v1"

// Purposes for subkeys derived from a master key with HKDF-SHA-256. Each
// purpose yields an independent 32-byte key; the master key is never used
// directly for encryption or MAC.
const (
	PurposeWrap   = "drost.sentry.dek-wrap.v1"
	PurposeMAC    = "drost.sentry.catalog-mac.v1"
	PurposeHandle = "drost.sentry.match-handle.v1"
	PurposeProbe  = "drost.sentry.probe-mac.v1"
	// PurposeActivation authenticates emergency restoration activations
	// (a separate key file shared only with the pre-staged path).
	PurposeActivation = "drost.sentry.emergency-activation.v1"
	// PurposeArchiveWrap wraps archive payload keys (E03 local key
	// provider; a separate key file from the platform's evidence key).
	PurposeArchiveWrap = "drost.sentry.archive-kek.v1"
	// PurposeFingerprint keys the comparison fingerprints of sensitive
	// sensor values in projections (E05 argv): equal within a target,
	// not computable without the platform's key.
	PurposeFingerprint = "drost.sentry.sensor-fingerprint.v1"
)

// Key is a loaded 256-bit master key. Subkeys are derived on load.
type Key struct {
	id      string
	wrap    []byte
	derived map[string][]byte
}

type keyFile struct {
	Format  string `json:"format"`
	KeyID   string `json:"key_id"`
	Key     string `json:"key"`
	Purpose string `json:"purpose"`
}

// ErrKeyPermissions is returned when a key file is readable by group/other.
var ErrKeyPermissions = errors.New("key file must not be accessible by group or other users (chmod 600)")

// NewKeyFileBytes returns a new random key file's content (without its
// trailing newline) and key ID, for a key kept only in a secret store.
func NewKeyFileBytes(purpose string) ([]byte, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, "", err
	}
	id := keyID(raw[:])
	data, err := json.Marshal(keyFile{Format: KeyFileFormat, KeyID: id, Key: base64.StdEncoding.EncodeToString(raw[:]), Purpose: purpose})
	return data, id, err
}

// GenerateKeyFile creates a new random key file at path with mode 0600. It
// refuses to overwrite an existing file. purpose is a descriptive label
// recorded in the file (for example "platform-evidence" or "gateway-spool").
func GenerateKeyFile(path, purpose string) (string, error) {
	data, id, err := NewKeyFileBytes(purpose)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	_, werr := f.Write(append(data, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(path)
		return "", err
	}
	return id, nil
}

// LoadKeyFile reads and validates a key file. On Unix it rejects files with
// any group/other permission bits.
func LoadKeyFile(path string) (*Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("key file is not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, ErrKeyPermissions
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	var kf keyFile
	if err := json.Unmarshal(data, &kf); err != nil || kf.Format != KeyFileFormat {
		return nil, errors.New("key file is not a drost.sentry.local-key.v1 document")
	}
	raw, err := base64.StdEncoding.DecodeString(kf.Key)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("key file does not contain a 256-bit key")
	}
	if keyID(raw) != kf.KeyID {
		return nil, errors.New("key file key_id does not match its key")
	}
	return NewKey(raw)
}

// NewKey derives subkeys from a 32-byte master key.
func NewKey(master []byte) (*Key, error) {
	if len(master) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	k := &Key{id: keyID(master), derived: map[string][]byte{}}
	for _, purpose := range []string{PurposeWrap, PurposeMAC, PurposeHandle, PurposeProbe, PurposeActivation, PurposeArchiveWrap, PurposeFingerprint} {
		sub, err := hkdf.Key(sha256.New, master, nil, purpose, 32)
		if err != nil {
			return nil, err
		}
		k.derived[purpose] = sub
	}
	k.wrap = k.derived[PurposeWrap]
	return k, nil
}

// ID is the public key identifier recorded in every sealed blob header.
func (k *Key) ID() string { return k.id }

// Subkey returns the derived key for purpose.
func (k *Key) Subkey(purpose string) []byte {
	sub, ok := k.derived[purpose]
	if !ok {
		panic("seal: unknown key purpose " + purpose)
	}
	return sub
}

func keyID(master []byte) string {
	sum := sha256.Sum256(append([]byte("drost.sentry.key-id.v1\x00"), master...))
	return hex.EncodeToString(sum[:8])
}

// CheckPrivateDir verifies dir exists and is not accessible by group/other.
func CheckPrivateDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return &fs.PathError{Op: "check", Path: dir, Err: errors.New("directory must not be accessible by group or other users (chmod 700)")}
	}
	return nil
}
