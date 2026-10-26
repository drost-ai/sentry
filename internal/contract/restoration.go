package contract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"
)

// Operator emergency restoration (E02 EC-11): an operator-authorized,
// pre-staged traffic path around failed gateways. The platform records the
// coverage loss outside the failed gateways and issues an activation that the
// pre-staged path verifies; nothing opens the path without it. While a
// restoration is active, traffic on that path is not observed or enforced by
// Sentry.

// FormatEmergencyRestoration identifies a restoration record.
const FormatEmergencyRestoration = "drost.sentry.emergency-restoration.v1"

// Restoration bounds.
const (
	MinRestorationSeconds = 60
	MaxRestorationSeconds = 4 * 3600
)

// EmergencyRestorationRequest asks for a restoration around failed gateways.
type EmergencyRestorationRequest struct {
	Gateways        []string `json:"gateways" schema:"minItems=1;maxItems=16;itemPattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Reason          string   `json:"reason" schema:"minLength=1;maxLength=256"`
	DurationSeconds int      `json:"duration_seconds" schema:"min=60;max=14400"`
}

// EndRestorationRequest ends an active restoration.
type EndRestorationRequest struct {
	Reason string `json:"reason" schema:"minLength=1;maxLength=256"`
}

// EmergencyRestoration is the platform's record of a restoration. Coverage
// is lost from StartedAt until EndedAt, or ExpiresAt when it was not ended.
// Activation is returned only when the restoration is created.
type EmergencyRestoration struct {
	Format        string     `json:"format" schema:"enum=drost.sentry.emergency-restoration.v1"`
	RestorationID string     `json:"restoration_id" schema:"pattern=^er_[a-z2-7]{26}$"`
	Target        string     `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Gateways      []string   `json:"gateways" schema:"maxItems=16"`
	Reason        string     `json:"reason" schema:"maxLength=256"`
	StartedAt     time.Time  `json:"started_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	StartedBy     string     `json:"started_by" schema:"pattern=^pr_[a-z2-7]{26}$"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	EndedBy       string     `json:"ended_by,omitempty" schema:"pattern=^pr_[a-z2-7]{26}$"`
	EndReason     string     `json:"end_reason,omitempty" schema:"maxLength=256"`
	Coverage      string     `json:"coverage" schema:"enum=lost|restored"`
	Activation    string     `json:"activation,omitempty" schema:"maxLength=512"`
}

// EmergencyRestorationList lists a target's restorations, newest first.
type EmergencyRestorationList struct {
	Restorations []EmergencyRestoration `json:"restorations" schema:"maxItems=100"`
}

// ActivationClaims are what an activation authorizes.
type ActivationClaims struct {
	Target        string    `json:"target"`
	RestorationID string    `json:"restoration_id"`
	Gateways      []string  `json:"gateways"`
	ExpiresAt     time.Time `json:"expires_at"`
}

const activationPrefix = "dsea1."

// SignActivation returns the activation for claims under key (the
// pre-staged emergency key shared with the restoration path).
func SignActivation(key []byte, c ActivationClaims) string {
	body, _ := json.Marshal(c)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(activationPrefix))
	m.Write(body)
	return activationPrefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
