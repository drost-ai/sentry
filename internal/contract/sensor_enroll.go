package contract

import "time"

// Sensor enrollment (E05, docs/e05-sensor-contract.md section 6): a node
// agent exchanges its pod's projected service-account token for the
// sensor credentials of its own node's sources, so no node agent ever
// holds another node's credential.

// SensorEnrollmentAudience is the audience a node agent's projected
// service-account token must name.
const SensorEnrollmentAudience = "drost-sentry"

// MaxEnrollmentTokenSeconds bounds the lifetime (exp - iat) of an accepted
// service-account token: projected tokens are short-lived; legacy and
// long-lived tokens are refused.
const MaxEnrollmentTokenSeconds = 7200

// Formats of the enrollment documents.
const (
	FormatSensorEnrollment   = "drost.sentry.sensor-enrollment.v1"
	FormatSensorEnrollResult = "drost.sentry.sensor-enroll-result.v1"
)

// CredentialServiceAccountToken marks a route whose caller authenticates
// with a Kubernetes service-account token in its request body instead of
// a bearer token.
const CredentialServiceAccountToken = "service_account_token"

// JWK is a public key of a cluster's service-account issuer (RSA, or EC
// P-256), as the issuer's JWKS document publishes it.
type JWK struct {
	Kty string `json:"kty" schema:"enum=RSA|EC"`
	Kid string `json:"kid,omitempty" schema:"maxLength=256"`
	Alg string `json:"alg,omitempty" schema:"enum=RS256|ES256"`
	Use string `json:"use,omitempty" schema:"enum=sig"`
	N   string `json:"n,omitempty" schema:"maxLength=1400;pattern=^[A-Za-z0-9_-]*$"`
	E   string `json:"e,omitempty" schema:"maxLength=16;pattern=^[A-Za-z0-9_-]*$"`
	Crv string `json:"crv,omitempty" schema:"enum=P-256"`
	X   string `json:"x,omitempty" schema:"maxLength=64;pattern=^[A-Za-z0-9_-]*$"`
	Y   string `json:"y,omitempty" schema:"maxLength=64;pattern=^[A-Za-z0-9_-]*$"`
}

// SensorEnrollmentRequest registers (or replaces) how the node agents of
// one installation enroll: the cluster they run in, its service-account
// issuer and public keys, and the agents' service account.
type SensorEnrollmentRequest struct {
	Cluster        string `json:"cluster" schema:"pattern=^kc_[0-9a-f]{32}$"`
	Issuer         string `json:"issuer" schema:"minLength=1;maxLength=512"`
	Keys           []JWK  `json:"keys" schema:"minItems=1;maxItems=16"`
	Namespace      string `json:"namespace" schema:"pattern=^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"`
	ServiceAccount string `json:"service_account" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
}

// SensorEnrollment is a registered enrollment binding. Node sources
// registered with its name may enroll through it.
type SensorEnrollment struct {
	Format  string `json:"format" schema:"enum=drost.sentry.sensor-enrollment.v1"`
	Binding string `json:"binding" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	SensorEnrollmentRequest
	Audience  string    `json:"audience" schema:"enum=drost-sentry"`
	Revision  int       `json:"revision" schema:"min=1"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SensorEnrollmentList lists the enrollment bindings.
type SensorEnrollmentList struct {
	Enrollments []SensorEnrollment `json:"enrollments" schema:"maxItems=1000"`
}

// SensorEnrollRequest is a node agent's enrollment: its binding and its
// pod's projected service-account token.
type SensorEnrollRequest struct {
	Binding string `json:"binding" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Token   string `json:"service_account_token" schema:"minLength=1;maxLength=16384"`
}

// SensorCredential is one source's sensor credential.
type SensorCredential struct {
	Target      string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer    string `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	PrincipalID string `json:"principal_id" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Token       string `json:"token" schema:"minLength=1;maxLength=256"`
}

// SensorEnrollResult carries the credentials of the enrolled node's
// sources. Each enrollment rotates them: the credentials an earlier pod on
// the node held stop working.
type SensorEnrollResult struct {
	Format      string             `json:"format" schema:"enum=drost.sentry.sensor-enroll-result.v1"`
	Binding     string             `json:"binding" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Cluster     string             `json:"cluster" schema:"pattern=^kc_[0-9a-f]{32}$"`
	NodeUID     string             `json:"node_uid" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	NodeName    string             `json:"node_name" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	PodUID      string             `json:"pod_uid" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Credentials []SensorCredential `json:"credentials" schema:"minItems=1;maxItems=64"`
	Notice      string             `json:"notice" schema:"maxLength=256"`
}
