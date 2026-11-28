package contract

import (
	"errors"
	"time"
)

// FormatInvestigation is the investigation record format.
const FormatInvestigation = "drost.sentry.investigation.v1"

// Investigation outcomes. An outcome is the submitting agent's statement of
// how its investigation ended.
const (
	InvestigationAssessed     = "assessed"
	InvestigationNoAssessment = "no_assessment"
	InvestigationFailed       = "failed"
)

// MaxInvestigationsPerIncident bounds the records one incident keeps.
const MaxInvestigationsPerIncident = 64

// InvestigationClaimNotice is attached to every investigation record.
const InvestigationClaimNotice = "The steps are the submitting agent's own record of its work; the platform stored them and verified nothing in them."

// InvestigationStep is one step of an agent's work on an incident, as the
// agent reports it: something it reasoned, said, ran or decided. Text is the
// agent's own and may quote evidence.
type InvestigationStep struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind" schema:"enum=note|reasoning|message|tool_call|tool_result|assessment|action"`
	// Name is the tool of a call or result, or a short label.
	Name string `json:"name,omitempty" schema:"maxLength=64"`
	// Ref pairs a tool result with its call, or names the assessment or
	// action a step recorded.
	Ref   string `json:"ref,omitempty" schema:"maxLength=128"`
	Text  string `json:"text,omitempty" schema:"maxLength=8192"`
	Error bool   `json:"error,omitempty"`
	// Cut is how many characters the agent left out of Text to fit.
	Cut int `json:"cut_characters,omitempty" schema:"min=0"`
}

// InvestigationRequest records how an agent investigated an incident
// revision. It grants nothing and changes nothing: it is the agent's account
// of its own work, kept so an operator can inspect it.
type InvestigationRequest struct {
	Target           string    `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	IncidentID       string    `json:"incident_id" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int       `json:"incident_revision" schema:"min=1"`
	StartedAt        time.Time `json:"started_at"`
	FinishedAt       time.Time `json:"finished_at"`
	Outcome          string    `json:"outcome" schema:"enum=assessed|no_assessment|failed"`
	// Note says why there is no assessment or what failed.
	Note string `json:"note,omitempty" schema:"maxLength=512"`
	// AssessmentID is the assessment this investigation ended in. It is
	// required when the outcome is assessed and refused otherwise.
	AssessmentID string `json:"assessment_id,omitempty" schema:"pattern=^as_[a-z2-7]{26}$"`
	Model        string `json:"model,omitempty" schema:"maxLength=128"`
	ModelCalls   int    `json:"model_calls" schema:"min=0"`
	ToolCalls    int    `json:"tool_calls" schema:"min=0"`
	// Steps are in order. StepsOmitted is how many the agent left out to
	// fit the limits.
	Steps          []InvestigationStep `json:"steps" schema:"minItems=1;maxItems=512"`
	StepsOmitted   int                 `json:"steps_omitted,omitempty" schema:"min=0"`
	AgentName      string              `json:"agent_name" schema:"pattern=^[A-Za-z0-9._ -]{1,64}$"`
	AgentVersion   string              `json:"agent_version" schema:"pattern=^[A-Za-z0-9._+-]{1,32}$"`
	IdempotencyKey string              `json:"idempotency_key" schema:"pattern=^[A-Za-z0-9._:-]{8,128}$"`
}

// Validate performs cross-field checks.
func (r *InvestigationRequest) Validate() error {
	if r.FinishedAt.Before(r.StartedAt) {
		return errors.New("finished_at must not be before started_at")
	}
	if (r.Outcome == InvestigationAssessed) != (r.AssessmentID != "") {
		return errors.New("assessment_id is given exactly when the outcome is assessed")
	}
	return nil
}

// Investigation is a recorded investigation. Steps are present only in the
// audited read (accessInvestigation); every other response leaves them out.
type Investigation struct {
	Format           string              `json:"format" schema:"enum=drost.sentry.investigation.v1"`
	InvestigationID  string              `json:"investigation_id" schema:"pattern=^iv_[a-z2-7]{26}$"`
	Target           string              `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Principal        string              `json:"principal" schema:"pattern=^pr_[a-z2-7]{26}$"`
	GrantID          string              `json:"grant_id" schema:"pattern=^gr_[a-z2-7]{26}$"`
	GrantRevision    int                 `json:"grant_revision" schema:"min=1"`
	IncidentID       string              `json:"incident_id" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int                 `json:"incident_revision" schema:"min=1"`
	StartedAt        time.Time           `json:"started_at"`
	FinishedAt       time.Time           `json:"finished_at"`
	Outcome          string              `json:"outcome" schema:"enum=assessed|no_assessment|failed"`
	Note             string              `json:"note,omitempty" schema:"maxLength=512"`
	AssessmentID     string              `json:"assessment_id,omitempty" schema:"pattern=^as_[a-z2-7]{26}$"`
	Model            string              `json:"model,omitempty" schema:"maxLength=128"`
	ModelCalls       int                 `json:"model_calls" schema:"min=0"`
	ToolCalls        int                 `json:"tool_calls" schema:"min=0"`
	StepCount        int                 `json:"step_count" schema:"min=1;max=512"`
	StepsOmitted     int                 `json:"steps_omitted,omitempty" schema:"min=0"`
	Steps            []InvestigationStep `json:"steps,omitempty" schema:"maxItems=512"`
	AgentName        string              `json:"agent_name" schema:"maxLength=64"`
	AgentVersion     string              `json:"agent_version" schema:"maxLength=32"`
	RecordedAt       time.Time           `json:"recorded_at"`
	ClaimNotice      string              `json:"claim_notice" schema:"maxLength=256"`
	// AccessAudit names the audit entry of the read that returned Steps.
	AccessAudit string `json:"access_audit_id,omitempty" schema:"maxLength=64"`
}

// InvestigationList is the investigation records of one incident, oldest
// first, without their steps.
type InvestigationList struct {
	Investigations []Investigation `json:"investigations" schema:"maxItems=64"`
}

// InvestigationAccessRequest records why an investigation's steps are read;
// the reason is audited.
type InvestigationAccessRequest struct {
	Reason string `json:"reason" schema:"minLength=1;maxLength=256"`
}

// InvestigationEventData is carried by investigation.recorded events.
type InvestigationEventData struct {
	InvestigationID  string `json:"investigation_id" schema:"pattern=^iv_[a-z2-7]{26}$"`
	IncidentID       string `json:"incident_id" schema:"pattern=^in_[a-z2-7]{26}$"`
	IncidentRevision int    `json:"incident_revision" schema:"min=1"`
	Outcome          string `json:"outcome" schema:"enum=assessed|no_assessment|failed"`
	AssessmentID     string `json:"assessment_id,omitempty" schema:"pattern=^as_[a-z2-7]{26}$"`
	Principal        string `json:"principal" schema:"pattern=^pr_[a-z2-7]{26}$"`
}
