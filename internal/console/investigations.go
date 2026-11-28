package console

import (
	"context"
	"regexp"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// An investigation record is an agent's own account of how it worked on an
// incident. The console lists an incident's records and shows one step by
// step. The steps quote evidence, so the platform serves them only through
// an audited read that needs evidence.raw_read; the console makes that read
// when an operator opens the record, as it does for a request line.

var investigationIDForm = regexp.MustCompile(`^iv_[a-z2-7]{26}$`)

const (
	investigationCapability = "agents.investigation_records"
	investigationReadReason = "operator console: investigation opened by the operator"
)

// SetInvestigationRecords records whether the platform keeps investigation
// records. A platform older than the feature has neither the routes nor the
// event, and the console must not ask it for them.
func (s *State) SetInvestigationRecords(kept bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.investigationRecords = kept
}

// InvestigationRecords reports whether the platform keeps investigation records.
func (s *State) InvestigationRecords() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.investigationRecords
}

func keepsInvestigationRecords(caps contract.Capabilities) bool {
	for _, c := range caps.Capabilities {
		if c.ID == investigationCapability && c.Status == contract.StatusImplemented {
			return true
		}
	}
	return false
}

// InvestigationRow is one investigation record without its steps.
type InvestigationRow struct {
	InvestigationID string    `json:"investigation_id"`
	IncidentID      string    `json:"incident_id"`
	Revision        int       `json:"revision"`
	Agent           string    `json:"agent"`
	Model           string    `json:"model"`
	Outcome         string    `json:"outcome"`
	Note            string    `json:"note"`
	AssessmentID    string    `json:"assessment_id"`
	StartedAt       time.Time `json:"started_at"`
	DurationMS      int64     `json:"duration_ms"`
	ModelCalls      int       `json:"model_calls"`
	ToolCalls       int       `json:"tool_calls"`
	Steps           int       `json:"steps"`
	StepsOmitted    int       `json:"steps_omitted"`
	RecordedAt      time.Time `json:"recorded_at"`
}

func investigationRow(v contract.Investigation) InvestigationRow {
	agent := v.AgentName
	if agent == "" {
		agent = "agent"
	}
	if v.AgentVersion != "" {
		agent += " " + v.AgentVersion
	}
	return InvestigationRow{InvestigationID: v.InvestigationID, IncidentID: v.IncidentID, Revision: v.IncidentRevision, Agent: agent, Model: v.Model, Outcome: v.Outcome,
		Note: v.Note, AssessmentID: v.AssessmentID, StartedAt: v.StartedAt.UTC(), DurationMS: max(v.FinishedAt.Sub(v.StartedAt).Milliseconds(), 0),
		ModelCalls: v.ModelCalls, ToolCalls: v.ToolCalls, Steps: v.StepCount, StepsOmitted: v.StepsOmitted, RecordedAt: v.RecordedAt.UTC()}
}

// investigationsOf lists an incident's records, newest first. It is part of
// the incident page and never fails it: a platform that cannot answer simply
// shows none.
func (p *Pages) investigationsOf(ctx context.Context, incidentID string) []InvestigationRow {
	rows := []InvestigationRow{}
	if !p.State.InvestigationRecords() {
		return rows
	}
	var list contract.InvestigationList
	if err := p.API.Do(ctx, "GET", "/v1/incidents/"+incidentID+"/investigations", nil, &list); err != nil {
		return rows
	}
	for _, v := range list.Investigations {
		rows = append(rows, investigationRow(v))
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].RecordedAt.After(rows[j].RecordedAt) })
	return rows
}

// TraceStep is one step of an investigation as the page shows it.
type TraceStep struct {
	AfterMS int64  `json:"after_ms"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Ref     string `json:"ref"`
	Text    string `json:"text"`
	Error   bool   `json:"error"`
	Cut     int    `json:"cut"`
}

// InvestigationDetail is one investigation record. Steps are present when the
// console made the audited read; StepsRead says whether it did.
type InvestigationDetail struct {
	Investigation InvestigationRow `json:"investigation"`
	Target        string           `json:"target"`
	ClaimNotice   string           `json:"claim_notice"`
	StepsRead     bool             `json:"steps_read"`
	AuditID       string           `json:"audit_id"`
	Steps         []TraceStep      `json:"steps"`
}

// Investigation reads one record. With raw reads allowed it reads the steps
// through the audited route, because the operator opened the record; without
// them it shows what every reader of the target may see.
func (p *Pages) Investigation(ctx context.Context, id string) (InvestigationDetail, error) {
	out := InvestigationDetail{Steps: []TraceStep{}}
	if !investigationIDForm.MatchString(id) || !p.State.InvestigationRecords() {
		return out, ErrNotFound
	}
	var v contract.Investigation
	var err error
	if p.State.RawReads() {
		err = p.API.Do(ctx, "POST", "/v1/investigations/"+id+"/access", contract.InvestigationAccessRequest{Reason: investigationReadReason}, &v)
	} else {
		err = p.API.Do(ctx, "GET", "/v1/investigations/"+id, nil, &v)
	}
	if err != nil {
		return out, pageError(err)
	}
	out.Investigation, out.Target, out.ClaimNotice = investigationRow(v), v.Target, v.ClaimNotice
	out.StepsRead, out.AuditID = p.State.RawReads(), v.AccessAudit
	for _, s := range v.Steps {
		out.Steps = append(out.Steps, TraceStep{AfterMS: max(s.At.Sub(v.StartedAt).Milliseconds(), 0), Kind: s.Kind, Name: s.Name, Ref: s.Ref, Text: s.Text, Error: s.Error, Cut: s.Cut})
	}
	return out, nil
}
