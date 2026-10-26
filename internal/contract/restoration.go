package contract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Operator emergency restoration (E02 EC-11): an operator-authorized,
// pre-staged traffic path around failed gateways. The platform records the
// coverage loss outside the failed gateways and issues an activation that the
// pre-staged path verifies; nothing opens the path without it. While a
// restoration is active, traffic on that path is not observed or enforced by
// Sentry.
//
// Lifecycle (EC-14 EL-05): each restoration of a target has the next
// generation. Its activation names that generation; ending it returns a
// retirement for the same generation. The path executor refuses any
// activation at or below the highest generation it has retired (also after
// a local deactivation and across its restarts), closes established
// emergency connections at retirement, deactivation or expiry, and answers
// with a closure receipt. Coverage is lost while the restoration is active,
// closure_pending once the operator ended it (or it expired) until the
// platform verifies a closure receipt from the path, and only then restored.

// FormatEmergencyRestoration identifies a restoration record.
const FormatEmergencyRestoration = "drost.sentry.emergency-restoration.v1"

// Restoration bounds.
const (
	MinRestorationSeconds = 60
	MaxRestorationSeconds = 4 * 3600
)

// EmergencyRestorationRequest asks for a restoration around failed gateways.
// IdempotencyKey names the operation (EC-14 EL2-02): repeating the request
// with the same key returns the same restoration and, while it is active,
// the same activation; the same key with a different request is
// idempotency_conflict.
type EmergencyRestorationRequest struct {
	Gateways        []string `json:"gateways" schema:"minItems=1;maxItems=16;itemPattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Reason          string   `json:"reason" schema:"minLength=1;maxLength=256"`
	DurationSeconds int      `json:"duration_seconds" schema:"min=60;max=14400"`
	IdempotencyKey  string   `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._:-]{8,128}$"`
}

// EndRestorationRequest ends a restoration. Ending one that has already
// ended returns the retirement of the same generation and changes nothing.
type EndRestorationRequest struct {
	Reason string `json:"reason" schema:"minLength=1;maxLength=256"`
}

// ReissueRestorationRequest asks again for a restoration's current token:
// its activation while it is active, its retirement once it has ended.
type ReissueRestorationRequest struct {
	Reason string `json:"reason" schema:"minLength=1;maxLength=256"`
}

// ConfirmClosureRequest carries the path executor's closure receipt.
type ConfirmClosureRequest struct {
	Receipt string `json:"receipt" schema:"minLength=1;maxLength=1024"`
}

// RestorationClosure is the path closure the platform verified.
type RestorationClosure struct {
	Cause             string    `json:"cause" schema:"enum=retired|deactivated|expired"`
	ClosedAt          time.Time `json:"closed_at"`
	ConfirmedAt       time.Time `json:"confirmed_at"`
	ConfirmedBy       string    `json:"confirmed_by" schema:"pattern=^pr_[a-z2-7]{26}$"`
	ConnectionsClosed int       `json:"connections_closed" schema:"min=0"`
}

// EmergencyRestoration is the platform's record of a restoration. Coverage
// is lost from StartedAt and is restored only when the path executor's
// closure receipt was verified (Closure); EndedAt is the operator's request.
// Activation is returned by create (and its replay) and reissue while the
// restoration is active, Retirement by end (and its repetition) and reissue
// once it has ended; a list never carries either. Both are derived again
// from the stored record, so a repeated or reissued token is the same token
// with the same expiry and generation.
type EmergencyRestoration struct {
	Format        string              `json:"format" schema:"enum=drost.sentry.emergency-restoration.v1"`
	RestorationID string              `json:"restoration_id" schema:"pattern=^er_[a-z2-7]{26}$"`
	Target        string              `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Generation    uint64              `json:"generation,omitempty"`
	Gateways      []string            `json:"gateways" schema:"maxItems=16"`
	Reason        string              `json:"reason" schema:"maxLength=256"`
	StartedAt     time.Time           `json:"started_at"`
	ExpiresAt     time.Time           `json:"expires_at"`
	StartedBy     string              `json:"started_by" schema:"pattern=^pr_[a-z2-7]{26}$"`
	EndedAt       *time.Time          `json:"ended_at,omitempty"`
	EndedBy       string              `json:"ended_by,omitempty" schema:"pattern=^pr_[a-z2-7]{26}$"`
	EndReason     string              `json:"end_reason,omitempty" schema:"maxLength=256"`
	Coverage      string              `json:"coverage" schema:"enum=lost|closure_pending|restored"`
	Closure       *RestorationClosure `json:"closure,omitempty"`
	Activation    string              `json:"activation,omitempty" schema:"maxLength=512"`
	Retirement    string              `json:"retirement,omitempty" schema:"maxLength=512"`
}

// EmergencyRestorationList lists a target's restorations, newest first.
type EmergencyRestorationList struct {
	Restorations []EmergencyRestoration `json:"restorations" schema:"maxItems=100"`
}

// ActivationClaims are what an activation authorizes.
type ActivationClaims struct {
	Target        string    `json:"target"`
	RestorationID string    `json:"restoration_id"`
	Generation    uint64    `json:"generation"`
	Gateways      []string  `json:"gateways"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// RetirementClaims retire a restoration generation (and every older one).
type RetirementClaims struct {
	Target        string    `json:"target"`
	RestorationID string    `json:"restoration_id"`
	Generation    uint64    `json:"generation"`
	RetiredAt     time.Time `json:"retired_at"`
}

// ClosureClaims are the path executor's report that the emergency path of
// a restoration is closed and its established connections were ended.
type ClosureClaims struct {
	Target            string    `json:"target"`
	RestorationID     string    `json:"restoration_id"`
	Generation        uint64    `json:"generation"`
	Cause             string    `json:"cause"`
	ClosedAt          time.Time `json:"closed_at"`
	ConnectionsClosed int       `json:"connections_closed"`
}

// Token prefixes keep the three documents apart under the one key.
const (
	activationPrefix = "dsea1."
	retirementPrefix = "dser1."
	closurePrefix    = "dsec1."
)

func signToken(key []byte, prefix string, claims any) string {
	body, _ := json.Marshal(claims)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(prefix))
	m.Write(body)
	return prefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func openToken(key []byte, prefix, token string, claims any) error {
	rest, ok := strings.CutPrefix(token, prefix)
	body64, mac64, ok2 := strings.Cut(rest, ".")
	body, err1 := base64.RawURLEncoding.DecodeString(body64)
	mac, err2 := base64.RawURLEncoding.DecodeString(mac64)
	if !ok || !ok2 || err1 != nil || err2 != nil {
		return errors.New("malformed token")
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(prefix))
	m.Write(body)
	if !hmac.Equal(mac, m.Sum(nil)) {
		return errors.New("token is not authentic")
	}
	if json.Unmarshal(body, claims) != nil {
		return errors.New("malformed token")
	}
	return nil
}

// SignActivation returns the activation for claims under key (the
// pre-staged emergency key shared with the restoration path).
func SignActivation(key []byte, c ActivationClaims) string {
	return signToken(key, activationPrefix, c)
}

// SignRetirement returns the retirement of a restoration generation.
func SignRetirement(key []byte, c RetirementClaims) string {
	return signToken(key, retirementPrefix, c)
}

// SignClosure returns a closure receipt (as a path executor signs it).
func SignClosure(key []byte, c ClosureClaims) string {
	return signToken(key, closurePrefix, c)
}

// OpenClosure authenticates a closure receipt and returns its claims.
func OpenClosure(key []byte, receipt string) (ClosureClaims, error) {
	var c ClosureClaims
	err := openToken(key, closurePrefix, receipt, &c)
	return c, err
}

// ActivationKeyCheck is a public check value of the emergency activation
// key: the operator compares it with the path executor's own to confirm
// both hold the same key, without revealing it.
func ActivationKeyCheck(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("drost.sentry.emergency-key-check.v1"))
	return hex.EncodeToString(m.Sum(nil))[:16]
}
