package api_test

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// E03-A29/A30 (SC-11): evidence selected by an incident revision and by
// an action's citations is preserved through the public API and read back
// after routine retention expired every routine copy: same bytes, same
// evidence IDs, audited with source preserved; unselected evidence answers
// evidence_expired.
func TestPublicPreservationOutlivesRoutineRetention(t *testing.T) {
	var offset atomic.Int64
	env, reader, defender := setup(t, testenv.Options{Archive: "local", PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }})
	var issued contract.IssuedCredential
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian}, &issued); err != nil {
		t.Fatal(err)
	}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: constraints()}, nil); err != nil {
		t.Fatal(err)
	}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapEvidenceHold}, Constraints: constraints()}, nil); err != nil {
		t.Fatal(err)
	}
	custodian := caller{t, env.PlatformURL(), issued.Token}
	traffic(t, env, "POST /upload", "/api/diag?host=1.1.1.1;id", "POST /upload")
	ids := env.WaitTransactions(3, 10*time.Second)
	env.WaitFor("escalation", 10*time.Second, func() bool { return len(env.Events(contract.EventEscalationRaised)) == 1 })
	var esc contract.EscalationEventData
	json.Unmarshal(env.Events(contract.EventEscalationRaised)[0].Data, &esc)
	var rev contract.IncidentRevision
	reader.do("GET", "/v1/incidents/"+esc.IncidentID, nil).into(t, &rev)
	incidentEvidence := rev.Evidence[0]
	// An action's citations: a refused attempt is persisted with them.
	var grants contract.GrantList
	defender.do("GET", "/v1/grants", nil).into(t, &grants)
	refused := defender.do("POST", "/v1/actions", contract.ActionRequest{Format: contract.FormatActionRequestV2, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce,
		DurationSeconds: 60, GrantID: grants.Grants[0].GrantID, GrantRevision: grants.Grants[0].Revision, PreviewID: contract.NewID("ip"), Citations: contract.Citations{EvidenceIDs: ids[:1]},
		Reason: "preservation test", IdempotencyKey: "preserve-action-01", AgentName: "t", AgentVersion: "1",
		Deny: &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Body: &contract.BodyClause{Representation: contract.RepresentationPayloadBytes, Literals: []contract.BodyLiteral{{Text: "evil"}}, MaxInspectBytes: 1024}}})
	var refusal contract.ErrorBody
	json.Unmarshal(refused.Body, &refusal)
	actionID := refusal.Error.Details["action_id"]
	if actionID == "" {
		t.Fatalf("refused action %d %s", refused.Status, refused.Body)
	}
	env.WaitFor("archive commitment", 30*time.Second, func() bool {
		for _, id := range ids {
			if custodyOf(t, reader, id).Archive.State != contract.ArchiveCommitted {
				return false
			}
		}
		return true
	})
	_, originalAction, _ := rawRead(t, reader, ids[0])
	var jobs []contract.PreservationJob
	for i, req := range []contract.PreservationRequest{
		{Target: "demo-web", IncidentID: esc.IncidentID, IncidentRevision: esc.Revision, Reason: "incident record", IdempotencyKey: "preserve-incident"},
		{Target: "demo-web", ActionID: actionID, Reason: "action provenance", IdempotencyKey: "preserve-action"},
	} {
		var j contract.PreservationJob
		caller := []caller{custodian, defender}[i]
		r := caller.do("POST", "/v1/preservation/jobs", req)
		r.into(t, &j)
		if r.Status != 200 || len(j.Records) == 0 {
			t.Fatalf("job %d %s", r.Status, r.Body)
		}
		jobs = append(jobs, j)
	}
	if r := reader.do("POST", "/v1/preservation/jobs", contract.PreservationRequest{Target: "demo-web", EvidenceIDs: ids[:1], Reason: "x", IdempotencyKey: "preserve-reader"}); r.Status != 403 {
		t.Fatalf("reader preservation: %d", r.Status)
	}
	for _, j := range jobs {
		env.WaitFor("preservation", 30*time.Second, func() bool {
			var got contract.PreservationJob
			custodian.do("GET", "/v1/preservation/jobs/"+j.JobID, nil).into(t, &got)
			return got.State == contract.PreservationComplete
		})
	}
	// Routine retention expires every routine copy.
	policy := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: 3600, DerivedSeconds: 10800,
		Scope: contract.RetentionScope{Installation: testenv.Installation, CatalogID: env.Store().CatalogID()}}
	var plan contract.RetentionPlan
	custodian.do("POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: policy}).into(t, &plan)
	if r := custodian.do("PUT", "/v1/retention/policies/demo-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "evaluation"}); r.Status != 200 {
		t.Fatalf("apply %d %s", r.Status, r.Body)
	}
	offset.Store(int64(5 * time.Hour))
	env.WaitFor("routine expiry", 60*time.Second, func() bool {
		st := custodyOf(t, reader, ids[0])
		return st.Availability.ExpiredAt != nil
	})
	st := custodyOf(t, reader, ids[0])
	if st.Availability.State != contract.AvailabilityAvailable || len(st.Availability.Sources) != 1 || st.Availability.Sources[0] != contract.SourcePreserved {
		t.Fatalf("availability of a preserved record %+v", st.Availability)
	}
	raw, body, r := rawRead(t, reader, ids[0])
	if r.Status != 200 || string(body) != string(originalAction) || raw.EvidenceID != ids[0] {
		t.Fatalf("preserved read %d %s", r.Status, r.Body)
	}
	if r := reader.do("POST", "/v1/evidence/"+incidentEvidence+"/access", contract.RawAccessRequest{Reason: "incident"}); r.Status != 200 {
		t.Fatalf("incident evidence after routine expiry: %d %s", r.Status, r.Body)
	}
	if ids[2] != incidentEvidence {
		env.WaitFor("unpreserved evidence expiry", 60*time.Second, func() bool {
			return reader.do("POST", "/v1/evidence/"+ids[2]+"/access", contract.RawAccessRequest{Reason: "unselected"}).code() == contract.ErrEvidenceExpired
		})
	}
	preserved := 0
	for _, e := range rawAudit(t, env, ids[0]) {
		if e.Outcome == "allowed" && e.Source == contract.SourcePreserved {
			preserved++
		}
	}
	if preserved == 0 {
		t.Fatal("preserved reads were not audited with their source")
	}
}

// E03 SC-11: without a preservation key provider preservation is
// unavailable, and says so.
func TestPreservationUnavailableWithoutKeys(t *testing.T) {
	env, _, defender := setup(t, testenv.Options{Archive: "none"})
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapEvidenceHold}, Constraints: constraints()}, nil); err != nil {
		t.Fatal(err)
	}
	if r := defender.do("GET", "/v1/preservation/jobs/pv_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil); r.code() != contract.ErrCapabilityUnavailable {
		t.Fatalf("preservation without keys: %d %s", r.Status, r.Body)
	}
}
