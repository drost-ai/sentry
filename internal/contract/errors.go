package contract

import (
	"fmt"
	"net/http"
)

// ErrorCode is a stable machine-readable error identifier. Clients branch on
// the code, never on the message text.
type ErrorCode string

// Error codes. Messages accompanying them are bounded and never contain raw
// evidence, credentials or token material.
const (
	ErrInvalidRequest        ErrorCode = "invalid_request"
	ErrSchemaViolation       ErrorCode = "schema_violation"
	ErrPayloadTooLarge       ErrorCode = "payload_too_large"
	ErrUnsupportedMediaType  ErrorCode = "unsupported_media_type"
	ErrUnauthenticated       ErrorCode = "unauthenticated"
	ErrForbiddenRole         ErrorCode = "forbidden_role"
	ErrNoGrant               ErrorCode = "no_grant"
	ErrGrantScope            ErrorCode = "grant_scope_violation"
	ErrGrantMismatch         ErrorCode = "grant_mismatch"
	ErrGrantRevoked          ErrorCode = "grant_revoked"
	ErrGrantExpired          ErrorCode = "grant_expired"
	ErrCapabilityNotGranted  ErrorCode = "capability_not_granted"
	ErrRawReadNotGranted     ErrorCode = "raw_read_not_granted"
	ErrTargetOutOfScope      ErrorCode = "target_out_of_scope"
	ErrNotFound              ErrorCode = "not_found"
	ErrMethodNotAllowed      ErrorCode = "method_not_allowed"
	ErrConflict              ErrorCode = "conflict"
	ErrIdentityConflict      ErrorCode = "identity_conflict"
	ErrIdempotencyConflict   ErrorCode = "idempotency_conflict"
	ErrStaleRevision         ErrorCode = "stale_revision"
	ErrCitationInvalid       ErrorCode = "citation_invalid"
	ErrEvidenceStale         ErrorCode = "evidence_stale"
	ErrEvidenceDurability    ErrorCode = "evidence_durability_insufficient"
	ErrCursorInvalid         ErrorCode = "cursor_invalid"
	ErrCursorExpired         ErrorCode = "cursor_expired"
	ErrQueryTooLarge         ErrorCode = "query_too_large"
	ErrPolicyInvalid         ErrorCode = "policy_invalid"
	ErrPredicateUnsupported  ErrorCode = "predicate_unsupported"
	ErrDurationExceeded      ErrorCode = "duration_exceeded"
	ErrProtectedTarget       ErrorCode = "protected_target"
	ErrImpactExceeded        ErrorCode = "impact_limit_exceeded"
	ErrImpactInsufficient    ErrorCode = "impact_baseline_insufficient"
	ErrPreviewInvalid        ErrorCode = "preview_invalid"
	ErrConcurrencyExceeded   ErrorCode = "concurrent_action_budget_exceeded"
	ErrRateExceeded          ErrorCode = "action_rate_exceeded"
	ErrModeNotGranted        ErrorCode = "mode_not_granted"
	ErrOwnershipConflict     ErrorCode = "ownership_conflict"
	ErrActionState           ErrorCode = "action_state_conflict"
	ErrActionsSuspended      ErrorCode = "actions_suspended"
	ErrCapabilityUnavailable ErrorCode = "capability_unavailable"
	ErrUnavailable           ErrorCode = "service_unavailable"
	ErrEvidenceIntegrity     ErrorCode = "evidence_integrity_failed"
	ErrRangeUnavailable      ErrorCode = "range_not_committed"
	ErrEvidenceNotFinal      ErrorCode = "evidence_not_final"
	// Retrieval (E03, docs/e03-custody-contract.md section 8.5).
	ErrEvidenceExpired    ErrorCode = "evidence_expired"
	ErrEvidenceMissing    ErrorCode = "evidence_missing"
	ErrKeyUnavailable     ErrorCode = "key_unavailable"
	ErrArchiveUnavailable ErrorCode = "archive_unavailable"
	// ErrEvidenceIncomplete (E03): the grant requires complete captures.
	ErrEvidenceIncomplete ErrorCode = "evidence_incomplete"
	// E05: a sensor evidence ID asked of an HTTP-record route (served by
	// the /v1/sensor routes instead), and a sensor record outside its
	// producer's registered sensor source.
	ErrSensorEvidence ErrorCode = "sensor_evidence"
	ErrSensorScope    ErrorCode = "sensor_scope_violation"
	// ErrReplayBelowFloor (E03 #1257): the record's sequence lies at or
	// below its epoch's replay floor and holds no record; it is never
	// committed (FormatTerminalHistory). Only producers that settle their
	// epochs meet it.
	ErrReplayBelowFloor ErrorCode = "replay_below_floor"
	ErrInternal         ErrorCode = "internal_error"
)

// StatusFor maps an error code to its HTTP status.
func StatusFor(code ErrorCode) int {
	switch code {
	case ErrInvalidRequest, ErrSchemaViolation, ErrCursorInvalid, ErrCitationInvalid, ErrPolicyInvalid:
		return http.StatusBadRequest
	case ErrUnauthenticated:
		return http.StatusUnauthorized
	case ErrForbiddenRole, ErrNoGrant, ErrGrantScope, ErrGrantMismatch, ErrGrantRevoked, ErrGrantExpired,
		ErrCapabilityNotGranted, ErrRawReadNotGranted, ErrTargetOutOfScope, ErrProtectedTarget,
		ErrModeNotGranted, ErrDurationExceeded, ErrImpactExceeded, ErrImpactInsufficient,
		ErrEvidenceStale, ErrEvidenceDurability, ErrEvidenceNotFinal, ErrEvidenceIncomplete, ErrOwnershipConflict, ErrActionsSuspended,
		ErrSensorScope:
		return http.StatusForbidden
	case ErrNotFound:
		return http.StatusNotFound
	case ErrMethodNotAllowed:
		return http.StatusMethodNotAllowed
	case ErrConflict, ErrIdentityConflict, ErrIdempotencyConflict, ErrStaleRevision, ErrActionState, ErrPreviewInvalid, ErrSensorEvidence, ErrReplayBelowFloor:
		return http.StatusConflict
	case ErrCursorExpired, ErrEvidenceExpired, ErrEvidenceMissing:
		return http.StatusGone
	case ErrPayloadTooLarge, ErrQueryTooLarge:
		return http.StatusRequestEntityTooLarge
	case ErrUnsupportedMediaType:
		return http.StatusUnsupportedMediaType
	case ErrPredicateUnsupported:
		return http.StatusUnprocessableEntity
	case ErrConcurrencyExceeded, ErrRateExceeded:
		return http.StatusTooManyRequests
	case ErrCapabilityUnavailable:
		return http.StatusNotImplemented
	case ErrRangeUnavailable:
		return http.StatusRequestedRangeNotSatisfiable
	case ErrUnavailable, ErrKeyUnavailable, ErrArchiveUnavailable:
		return http.StatusServiceUnavailable
	case ErrEvidenceIntegrity:
		// Stored evidence failed authentication or digest verification; the
		// platform refuses to serve it rather than return unverified bytes.
		return http.StatusInternalServerError
	}
	return http.StatusInternalServerError
}

// AllErrorCodes lists every code for documentation and tests.
func AllErrorCodes() []ErrorCode {
	return []ErrorCode{
		ErrInvalidRequest, ErrSchemaViolation, ErrPayloadTooLarge, ErrUnsupportedMediaType,
		ErrUnauthenticated, ErrForbiddenRole, ErrNoGrant, ErrGrantScope, ErrGrantMismatch,
		ErrGrantRevoked, ErrGrantExpired, ErrCapabilityNotGranted, ErrRawReadNotGranted,
		ErrTargetOutOfScope, ErrNotFound, ErrMethodNotAllowed, ErrConflict, ErrIdentityConflict,
		ErrIdempotencyConflict, ErrStaleRevision, ErrCitationInvalid, ErrEvidenceStale,
		ErrEvidenceDurability, ErrCursorInvalid, ErrCursorExpired, ErrQueryTooLarge,
		ErrPolicyInvalid, ErrPredicateUnsupported, ErrDurationExceeded, ErrProtectedTarget,
		ErrImpactExceeded, ErrImpactInsufficient, ErrPreviewInvalid, ErrConcurrencyExceeded,
		ErrRateExceeded, ErrModeNotGranted, ErrOwnershipConflict, ErrActionState,
		ErrActionsSuspended, ErrCapabilityUnavailable, ErrUnavailable, ErrEvidenceIntegrity, ErrInternal, ErrRangeUnavailable, ErrEvidenceNotFinal,
		ErrEvidenceExpired, ErrEvidenceMissing, ErrKeyUnavailable, ErrArchiveUnavailable, ErrEvidenceIncomplete,
		ErrSensorEvidence, ErrSensorScope,
	}
}

// ErrorBody is the JSON error envelope returned by every route.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail describes one failure.
type ErrorDetail struct {
	Code       ErrorCode         `json:"code" schema:"pattern=^[a-z_]{3,64}$"`
	Message    string            `json:"message" schema:"maxLength=512"`
	RequestID  string            `json:"request_id" schema:"pattern=^rq_[a-z2-7]{26}$"`
	Violations []FieldViolation  `json:"violations,omitempty" schema:"maxItems=16"`
	Details    map[string]string `json:"details,omitempty" schema:"maxProperties=16;itemMaxLength=256"`
}

// FieldViolation is a schema or semantic violation at a JSON pointer path.
type FieldViolation struct {
	Path    string `json:"path" schema:"maxLength=256"`
	Message string `json:"message" schema:"maxLength=256"`
}

// APIError is a typed error carrying a stable code.
type APIError struct {
	Code       ErrorCode
	Message    string
	Violations []FieldViolation
	Details    map[string]string
}

func (e *APIError) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Errorf builds an APIError with a formatted, non-sensitive message.
func Errorf(code ErrorCode, format string, args ...any) *APIError {
	msg := fmt.Sprintf(format, args...)
	if len(msg) > 512 {
		msg = msg[:512]
	}
	return &APIError{Code: code, Message: msg}
}

// WithDetail adds a bounded detail key.
func (e *APIError) WithDetail(key, value string) *APIError {
	if e.Details == nil {
		e.Details = map[string]string{}
	}
	if len(value) > 256 {
		value = value[:256]
	}
	if len(e.Details) < 16 {
		e.Details[key] = value
	}
	return e
}
