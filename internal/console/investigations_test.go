package console

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const testInvestigation = "iv_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// investigated adds the record of an investigation of the attack story's
// incident: what the agent was asked, ran, found and decided.
func investigated(api *fakeAPI, opened time.Time) contract.Investigation {
	started := opened.Add(2 * time.Second)
	v := contract.Investigation{
		Format: contract.FormatInvestigation, InvestigationID: testInvestigation, Target: "demo-web", Principal: "pr-defender", IncidentID: testIncident, IncidentRevision: 2,
		StartedAt: started, FinishedAt: started.Add(63 * time.Second), Outcome: contract.InvestigationAssessed, AssessmentID: testAssessment, Model: "test-model",
		ModelCalls: 8, ToolCalls: 2, StepCount: 6, StepsOmitted: 1, AgentName: "Drost Defender", AgentVersion: "0.1.0", RecordedAt: started.Add(64 * time.Second),
		ClaimNotice: contract.InvestigationClaimNotice,
		Steps: []contract.InvestigationStep{
			{At: started, Kind: "note", Name: "task", Text: "Sentry escalated the incident. Investigate."},
			{At: started.Add(4 * time.Second), Kind: "reasoning", Text: "Read the request lines first."},
			{At: started.Add(5 * time.Second), Kind: "tool_call", Name: "Shell", Ref: "call-1", Text: `{"command":"jq -r .line requests.jsonl"}`},
			{At: started.Add(6 * time.Second), Kind: "tool_result", Name: "Shell", Ref: "call-1", Text: "GET /api/search?q=' OR 1=1-- HTTP/1.1\n<script>alert(1)</script>", Cut: 40},
			{At: started.Add(50 * time.Second), Kind: "assessment", Ref: testAssessment, Text: "malicious, high confidence"},
			{At: started.Add(55 * time.Second), Kind: "action", Ref: testAction, Text: "Asked for a block of 198.51.100.23/32."},
		},
	}
	api.mu.Lock()
	api.investigations[v.InvestigationID] = v
	api.mu.Unlock()
	return v
}

func TestAnInvestigationIsListedOnItsIncidentAndReadStepByStepUnderAudit(t *testing.T) {
	api := newFakeAPI()
	api.investigationRecords = true
	opened := time.Now().UTC().Add(-2 * time.Minute)
	attackStory(api, opened)
	v := investigated(api, opened)
	pages, state := testPages(t, api, RevealIncident)
	ctx := context.Background()

	incident, err := pages.Incident(ctx, testIncident)
	if err != nil {
		t.Fatal(err)
	}
	if !incident.InvestigationRecords || len(incident.Investigations) != 1 {
		t.Fatalf("investigations on the incident: %+v", incident.Investigations)
	}
	row := incident.Investigations[0]
	if row.InvestigationID != testInvestigation || row.Agent != "Drost Defender 0.1.0" || row.Outcome != "assessed" || row.DurationMS != 63000 ||
		row.ModelCalls != 8 || row.ToolCalls != 2 || row.Steps != 6 || row.StepsOmitted != 1 || row.AssessmentID != testAssessment {
		t.Fatalf("row: %+v", row)
	}
	// An agent that began investigating had picked the incident up, before its assessment.
	if picked := incident.Stages[1]; picked.At == nil || !picked.At.Equal(v.StartedAt) {
		t.Fatalf("agent picked up: %+v", picked)
	}
	if len(api.traceReads) != 0 {
		t.Fatal("listing an incident's investigations read their steps")
	}

	detail, err := pages.Investigation(ctx, testInvestigation)
	if err != nil {
		t.Fatal(err)
	}
	if !detail.StepsRead || detail.AuditID != "audit_1" || detail.ClaimNotice == "" || detail.Target != "demo-web" || len(detail.Steps) != 6 {
		t.Fatalf("detail: %+v", detail)
	}
	if s := detail.Steps[3]; s.Kind != "tool_result" || s.Name != "Shell" || s.AfterMS != 6000 || s.Cut != 40 || !strings.Contains(s.Text, "<script>alert(1)</script>") {
		t.Fatalf("a step is not as the agent recorded it: %+v", s)
	}
	if len(api.traceReads) != 1 || api.traceReads[0] != investigationReadReason {
		t.Fatalf("audited reads: %q", api.traceReads)
	}

	// The record of an investigation reaches the incident's timeline when it is made.
	api.emit(contract.EventInvestigationRecorded, "investigation", testInvestigation, contract.InvestigationEventData{InvestigationID: testInvestigation, IncidentID: testIncident})
	eventually(t, "the investigation on the timeline", state, func(s Snapshot) bool {
		return hasStep(s, ActorAgent, "Recorded its investigation: 8 model calls, 2 tool calls, ended in an assessment.")
	})

	// Over HTTP the page is the same view, and an id that is not one is not found.
	server := httptest.NewServer((&Server{State: state, Pages: pages}).Handler())
	defer server.Close()
	status, body := do(t, "GET", server.URL+"/api/investigations/"+testInvestigation, nil)
	if status != 200 || body["audit_id"] != "audit_2" || len(body["steps"].([]any)) != 6 {
		t.Fatalf("over HTTP: %d %v", status, body)
	}
	if status, _ := do(t, "GET", server.URL+"/api/investigations/not-an-id", nil); status != 404 {
		t.Fatalf("a malformed id: %d", status)
	}
	if _, err := pages.Investigation(ctx, "iv_bbbbbbbbbbbbbbbbbbbbbbbbbb"); err != ErrNotFound {
		t.Fatalf("an unknown record: %v", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.strayRequests) != 0 {
		t.Fatalf("stray requests: %q", api.strayRequests)
	}
}

func TestWithoutRawReadsAnInvestigationShowsNoSteps(t *testing.T) {
	api := newFakeAPI()
	api.investigationRecords = true
	opened := time.Now().UTC().Add(-2 * time.Minute)
	attackStory(api, opened)
	investigated(api, opened)
	pages, _ := testPages(t, api, RevealNone)

	detail, err := pages.Investigation(context.Background(), testInvestigation)
	if err != nil {
		t.Fatal(err)
	}
	if detail.StepsRead || len(detail.Steps) != 0 || detail.AuditID != "" || detail.Investigation.Agent != "Drost Defender 0.1.0" || detail.Investigation.ModelCalls != 8 {
		t.Fatalf("detail without raw reads: %+v", detail)
	}
	data, _ := json.Marshal(detail)
	if strings.Contains(string(data), "jq -r") || len(api.traceReads) != 0 {
		t.Fatalf("steps leaked or were read: %s %q", data, api.traceReads)
	}
}

func TestAPlatformWithoutInvestigationRecordsIsNeverAskedForThem(t *testing.T) {
	api := newFakeAPI() // as a platform older than investigation records
	opened := time.Now().UTC().Add(-2 * time.Minute)
	attackStory(api, opened)
	pages, state := testPages(t, api, RevealIncident)

	incident, err := pages.Incident(context.Background(), testIncident)
	if err != nil {
		t.Fatal(err)
	}
	if incident.InvestigationRecords || len(incident.Investigations) != 0 {
		t.Fatalf("investigations on an older platform: %+v", incident.Investigations)
	}
	if _, err := pages.Investigation(context.Background(), testInvestigation); err != ErrNotFound {
		t.Fatalf("investigation page on an older platform: %v", err)
	}
	// The console kept following: it did not name the event the platform does not know.
	api.emit(contract.EventEscalationRaised, "incident", testIncident, contract.EscalationEventData{IncidentID: testIncident, Revision: 2, Reason: "new_rule", Severity: "high", EscalatedAt: time.Now().UTC()})
	eventually(t, "the console to keep following", state, func(s Snapshot) bool {
		return s.Link.State == LinkLive && hasStep(s, ActorPlatform, "A further rule fired on the incident.")
	})
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.strayRequests) != 0 {
		t.Fatalf("the console asked an older platform for investigation records: %q", api.strayRequests)
	}
}
