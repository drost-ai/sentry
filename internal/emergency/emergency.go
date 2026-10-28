// Package emergency defines the operator restoration authority of the
// customer Compose preview (E04): the documents an operator signs to open
// and retire the pre-staged restoration path, the closure receipts and
// audit entries the front door signs, and their key files.
//
// It carries the E02 restoration lifecycle forward (docs/e02-edge-contract.md
// section 5): every restoration has a generation; the path executor accepts
// an activation only above the highest generation it retired, persists that,
// closes established emergency connections at every closure and answers with
// a closure receipt. What changes is the authority. E02 activations are
// HMAC tokens under a key the platform shares with the path, issued through
// the platform API. Here the operator holds an Ed25519 key of their own, so
// an activation can be issued while the platform is down, the front door
// holds only the public key (it cannot mint activations) and the platform
// cannot open the path either. Token prefixes carry a "2" so neither format
// is ever accepted as the other.
package emergency

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// Token prefixes.
const (
	ActivationPrefix = "dsea2."
	RetirementPrefix = "dser2."
	ClosurePrefix    = "dsec2."
)

// Key and record formats.
const (
	FormatPrivateKey = "drost.sentry.signing-key.v1"
	FormatPublicKey  = "drost.sentry.public-key.v1"
	FormatAudit      = "drost.sentry.frontdoor-audit.v1"
)

// Key roles. A key file names its role so an operator key is never loaded
// where a front door key belongs.
const (
	RoleOperator  = "operator-restoration"
	RoleFrontDoor = "frontdoor-receipts"
)

// Bounds.
const (
	MinDuration   = 60 * time.Second
	MaxDuration   = 4 * time.Hour
	MaxTokenBytes = 2048
)

// Closure causes.
const (
	CauseRetired = "retired"
	CauseExpired = "expired"
)

var (
	namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	idPattern   = regexp.MustCompile(`^rs_[a-z2-7]{26}$`)
	hexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Activation authorizes the front door of one installation and target to
// send new connections to one pre-staged restoration destination until
// ExpiresAt. ClientAuth and CertSHA256 bind the authentication the
// destination must enforce and the certificate it must present; the front
// door checks both against the live destination before opening the path.
type Activation struct {
	Installation  string    `json:"installation"`
	Target        string    `json:"target"`
	RestorationID string    `json:"restoration_id"`
	Generation    uint64    `json:"generation"`
	Destination   string    `json:"destination"`
	ClientAuth    string    `json:"client_auth"`
	CertSHA256    string    `json:"cert_sha256"`
	Reason        string    `json:"reason"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	KeyID         string    `json:"key_id"`
}

// Retirement retires a restoration generation and every older one.
type Retirement struct {
	Installation  string    `json:"installation"`
	Target        string    `json:"target"`
	RestorationID string    `json:"restoration_id"`
	Generation    uint64    `json:"generation"`
	RetiredAt     time.Time `json:"retired_at"`
	KeyID         string    `json:"key_id"`
}

// Closure is the front door's signed report that a restoration's path is
// closed and its established connections ended.
type Closure struct {
	Installation      string    `json:"installation"`
	Target            string    `json:"target"`
	RestorationID     string    `json:"restoration_id"`
	Generation        uint64    `json:"generation"`
	Cause             string    `json:"cause"`
	ClosedAt          time.Time `json:"closed_at"`
	ConnectionsClosed int       `json:"connections_closed"`
	KeyID             string    `json:"key_id"`
}

// Validate checks an activation's own fields (not its signature or its
// fit with a particular front door).
func (a *Activation) Validate() error {
	switch {
	case !namePattern.MatchString(a.Installation) || !namePattern.MatchString(a.Target) || !namePattern.MatchString(a.Destination):
		return errors.New("activation names an invalid installation, target or destination")
	case !idPattern.MatchString(a.RestorationID):
		return errors.New("activation restoration_id is invalid")
	case a.Generation == 0:
		return errors.New("activation generation must be positive")
	case a.ClientAuth != "none" && a.ClientAuth != "request" && a.ClientAuth != "require":
		return errors.New("activation client_auth must be none, request or require")
	case !hexPattern.MatchString(a.CertSHA256):
		return errors.New("activation cert_sha256 must be 64 lowercase hex digits")
	case strings.TrimSpace(a.Reason) == "" || len(a.Reason) > 256:
		return errors.New("activation reason must be 1 to 256 characters")
	case a.IssuedAt.IsZero() || a.ExpiresAt.Sub(a.IssuedAt) < MinDuration || a.ExpiresAt.Sub(a.IssuedAt) > MaxDuration:
		return fmt.Errorf("activation duration must be %s to %s", MinDuration, MaxDuration)
	}
	return nil
}

// Validate checks a retirement's own fields.
func (r *Retirement) Validate() error {
	if !namePattern.MatchString(r.Installation) || !namePattern.MatchString(r.Target) || !idPattern.MatchString(r.RestorationID) || r.Generation == 0 || r.RetiredAt.IsZero() {
		return errors.New("retirement fields are invalid")
	}
	return nil
}

// NewRestorationID returns a fresh restoration identifier.
func NewRestorationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "rs_" + base32(b[:])
}

func base32(b []byte) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	var out strings.Builder
	var buffer, bits uint
	for _, x := range b {
		buffer = buffer<<8 | uint(x)
		bits += 8
		for bits >= 5 {
			out.WriteByte(alphabet[(buffer>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		out.WriteByte(alphabet[(buffer<<(5-bits))&31])
	}
	return out.String()[:26]
}

// Signer holds a private signing key.
type Signer struct {
	Role  string
	KeyID string
	key   ed25519.PrivateKey
}

// Public returns the signer's public key document.
func (s *Signer) Public() PublicKey {
	return PublicKey{Format: FormatPublicKey, Role: s.Role, KeyID: s.KeyID, Key: base64.StdEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey))}
}

// Sign returns "<prefix><base64url claims>.<base64url Ed25519 signature over
// prefix and claims>".
func (s *Signer) Sign(prefix string, claims any) (string, error) {
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(s.key, append([]byte(prefix), body...))
	tok := prefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig)
	if len(tok) > MaxTokenBytes {
		return "", errors.New("token exceeds the size bound")
	}
	return tok, nil
}

// PublicKey is a trusted verification key.
type PublicKey struct {
	Format string `json:"format"`
	Role   string `json:"role"`
	KeyID  string `json:"key_id"`
	Key    string `json:"public_key"`
}

func (p PublicKey) parse() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(p.Key)
	if err != nil || len(raw) != ed25519.PublicKeySize || p.Format != FormatPublicKey {
		return nil, errors.New("public key is malformed")
	}
	if KeyIDFor(p.Role, raw) != p.KeyID {
		return nil, errors.New("public key id does not match the key")
	}
	return raw, nil
}

// KeyIDFor derives a key's identifier from its role and public key bytes.
func KeyIDFor(role string, pub []byte) string {
	prefix := "op_"
	if role == RoleFrontDoor {
		prefix = "fd_"
	}
	sum := sha256.Sum256(pub)
	return prefix + hex.EncodeToString(sum[:8])
}

// Verifier holds the trusted keys of one role.
type Verifier struct {
	role string
	keys map[string]ed25519.PublicKey
}

// NewVerifier trusts the given keys, all of which must have role.
func NewVerifier(role string, keys ...PublicKey) (*Verifier, error) {
	v := &Verifier{role: role, keys: map[string]ed25519.PublicKey{}}
	for _, k := range keys {
		if k.Role != role {
			return nil, fmt.Errorf("key %s has role %q, want %q", k.KeyID, k.Role, role)
		}
		raw, err := k.parse()
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", k.KeyID, err)
		}
		v.keys[k.KeyID] = raw
	}
	if len(v.keys) == 0 {
		return nil, errors.New("no trusted keys")
	}
	return v, nil
}

// Open authenticates a token and decodes its claims. The claims must name
// a trusted key_id; unknown fields are refused.
func (v *Verifier) Open(prefix, token string, claims any) error {
	if len(token) > MaxTokenBytes {
		return errors.New("token exceeds the size bound")
	}
	rest, ok := strings.CutPrefix(token, prefix)
	body64, sig64, ok2 := strings.Cut(rest, ".")
	body, err1 := base64.RawURLEncoding.DecodeString(body64)
	sig, err2 := base64.RawURLEncoding.DecodeString(sig64)
	if !ok || !ok2 || err1 != nil || err2 != nil {
		return errors.New("malformed token")
	}
	var head struct {
		KeyID string `json:"key_id"`
	}
	if json.Unmarshal(body, &head) != nil {
		return errors.New("malformed token")
	}
	key, ok := v.keys[head.KeyID]
	if !ok {
		return fmt.Errorf("token is signed by an untrusted key %q", head.KeyID)
	}
	if !ed25519.Verify(key, append([]byte(prefix), body...), sig) {
		return errors.New("token is not authentic")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(claims) != nil {
		return errors.New("malformed token claims")
	}
	return nil
}

// privateKeyFile is the owner-only key file.
type privateKeyFile struct {
	Format string `json:"format"`
	Role   string `json:"role"`
	KeyID  string `json:"key_id"`
	Seed   string `json:"seed"`
}

// GenerateKey creates a key of role and writes it to path (owner-only,
// never overwriting an existing file) and returns its signer.
func GenerateKey(role, path string) (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s := &Signer{Role: role, KeyID: KeyIDFor(role, pub), key: priv}
	data, _ := json.MarshalIndent(privateKeyFile{Format: FormatPrivateKey, Role: role, KeyID: s.KeyID, Seed: base64.StdEncoding.EncodeToString(priv.Seed())}, "", "  ")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return s, f.Close()
}

// LoadKey reads a key of role from an owner-only file.
func LoadKey(role, path string) (*Signer, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be accessible by group or other users", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f privateKeyFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Format != FormatPrivateKey {
		return nil, fmt.Errorf("%s is not a signing key file", path)
	}
	if f.Role != role {
		return nil, fmt.Errorf("%s holds a %q key, not %q", path, f.Role, role)
	}
	seed, err := base64.StdEncoding.DecodeString(f.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s holds a malformed key", path)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	s := &Signer{Role: role, KeyID: KeyIDFor(role, priv.Public().(ed25519.PublicKey)), key: priv}
	if s.KeyID != f.KeyID {
		return nil, fmt.Errorf("%s key_id does not match its key", path)
	}
	return s, nil
}

// LoadPublicKey reads a public key document.
func LoadPublicKey(path string) (PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PublicKey{}, err
	}
	var p PublicKey
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return PublicKey{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := p.parse(); err != nil {
		return PublicKey{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// AuditEntry is one record of the front door's audit log: what happened on
// the restoration path, kept outside the platform so coverage loss survives
// a platform outage. Entries are hash chained (PrevSHA256 is the SHA-256 of
// the previous entry's line) and signed by the front door key, so the
// platform can verify the sequence it reconciles.
type AuditEntry struct {
	Format        string          `json:"format"`
	Seq           uint64          `json:"seq"`
	PrevSHA256    string          `json:"prev_sha256"`
	At            time.Time       `json:"at"`
	Installation  string          `json:"installation"`
	Target        string          `json:"target"`
	Kind          string          `json:"kind"`
	RestorationID string          `json:"restoration_id,omitempty"`
	Generation    uint64          `json:"generation,omitempty"`
	Detail        json.RawMessage `json:"detail,omitempty"`
	KeyID         string          `json:"key_id"`
	Signature     string          `json:"signature,omitempty"`
}

// Audit entry kinds.
const (
	AuditStarted            = "frontdoor_started"
	AuditActivationAccepted = "activation_accepted"
	AuditActivationRefused  = "activation_refused"
	AuditRetirementAccepted = "retirement_accepted"
	AuditRetirementRefused  = "retirement_refused"
	AuditClosure            = "closure"
	AuditConnection         = "restored_connection"
	AuditConnectionsSummary = "restored_connections_summary"
	AuditRouteUnavailable   = "route_unavailable"
)

func (e *AuditEntry) signingBytes() []byte {
	c := *e
	c.Signature = ""
	data, _ := json.Marshal(c)
	return data
}

// SignEntry signs e in place and returns its line (without newline).
func (s *Signer) SignEntry(e *AuditEntry) ([]byte, error) {
	e.Format, e.KeyID = FormatAudit, s.KeyID
	e.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, e.signingBytes()))
	return json.Marshal(e)
}

// VerifyChain checks a sequence of audit lines: each signed by a trusted
// front door key, numbered consecutively from the first and chained by
// hash. prevSHA is the hash of the line before the first ("" for the
// log's start, when the first entry must have seq 1).
func (v *Verifier) VerifyChain(lines [][]byte, prevSHA string) ([]AuditEntry, error) {
	var out []AuditEntry
	var lastSeq uint64
	for i, line := range lines {
		var e AuditEntry
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil || e.Format != FormatAudit {
			return nil, fmt.Errorf("audit line %d is malformed", i)
		}
		key, ok := v.keys[e.KeyID]
		if !ok {
			return nil, fmt.Errorf("audit line %d is signed by an untrusted key %q", i, e.KeyID)
		}
		sig, err := base64.RawURLEncoding.DecodeString(e.Signature)
		if err != nil || !ed25519.Verify(key, e.signingBytes(), sig) {
			return nil, fmt.Errorf("audit entry %d is not authentic", e.Seq)
		}
		if e.PrevSHA256 != prevSHA {
			return nil, fmt.Errorf("audit entry %d does not chain to its predecessor", e.Seq)
		}
		if (i == 0 && prevSHA == "" && e.Seq != 1) || (i > 0 && e.Seq != lastSeq+1) {
			return nil, fmt.Errorf("audit entry %d is out of sequence", e.Seq)
		}
		sum := sha256.Sum256(line)
		prevSHA, lastSeq = hex.EncodeToString(sum[:]), e.Seq
		out = append(out, e)
	}
	return out, nil
}

// LineSHA256 is the chain hash of one audit line.
func LineSHA256(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}
