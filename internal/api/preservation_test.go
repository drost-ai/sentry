package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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
//
// KS-19: this test once read a preserved record back as 404 at 413219f
// (docs/qualification/e05-runs/ks19/checks-413219f/test.log). It cited
// the first record in journal order, but the gateway seals each record
// after its response, concurrently, so journal order is not request
// order, and the body-less GET's body read is that same 404; the
// baseline read's status was not checked. The cited upload is now found
// by its marker, its baseline read must succeed, one incident revision
// is used throughout, and a failure names the record and the endpoint.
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
	traffic(t, env, "POST /upload?marker=cited", "/api/diag?host=1.1.1.1;id", "POST /upload?marker=other")
	ids := env.WaitTransactions(3, 10*time.Second)
	cited, other := byRequestURI(t, env, ids, "/upload?marker=cited"), byRequestURI(t, env, ids, "/upload?marker=other")
	var order []string
	for _, id := range ids {
		if rec, _, err := env.Store().RawRecord(id); err == nil && rec.HTTP != nil {
			order = append(order, rec.HTTP.Request.Method+" "+rec.HTTP.Request.RequestURI)
		}
	}
	t.Logf("journal order %q: cited upload at %d", order, slices.Index(ids, cited))
	env.WaitFor("escalation", 10*time.Second, func() bool { return len(env.Events(contract.EventEscalationRaised)) == 1 })
	var esc contract.EscalationEventData
	json.Unmarshal(env.Events(contract.EventEscalationRaised)[0].Data, &esc)
	// One incident revision throughout: the evidence it names and the
	// revision preserved.
	var rev contract.IncidentRevision
	reader.do("GET", "/v1/incidents/"+esc.IncidentID, nil).into(t, &rev)
	if rev.Revision < 1 || len(rev.Evidence) == 0 {
		t.Fatalf("incident revision %+v", rev)
	}
	incidentEvidence := rev.Evidence[0]
	// An action's citations: a refused attempt is persisted with them.
	var grants contract.GrantList
	defender.do("GET", "/v1/grants", nil).into(t, &grants)
	refused := defender.do("POST", "/v1/actions", contract.ActionRequest{Format: contract.FormatActionRequestV2, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce,
		DurationSeconds: 60, GrantID: grants.Grants[0].GrantID, GrantRevision: grants.Grants[0].Revision, PreviewID: contract.NewID("ip"), Citations: contract.Citations{EvidenceIDs: []string{cited}},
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
	// The GET has no request body: its body read is the 404 the test
	// once failed with.
	diag := byRequestURI(t, env, ids, "/api/diag?host=1.1.1.1;id")
	if _, _, dr := rawRead(t, reader, diag); dr.Status != 404 || dr.code() != contract.ErrNotFound || !strings.Contains(string(dr.Body), `"message":"not found"`) {
		t.Fatalf("body read of a body-less record: %d %s", dr.Status, dr.Body)
	}
	record := describeRecord(t, env, cited)
	baseline, originalAction, br := rawRead(t, reader, cited)
	if br.Status != 200 || len(originalAction) == 0 || baseline.EvidenceID != cited {
		t.Fatalf("baseline read before preservation: %s endpoint=%s status=%d %s", record, rawEndpoint(baseline), br.Status, br.Body)
	}
	var jobs []contract.PreservationJob
	for i, req := range []contract.PreservationRequest{
		{Target: "demo-web", IncidentID: esc.IncidentID, IncidentRevision: rev.Revision, Reason: "incident record", IdempotencyKey: "preserve-incident"},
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
	if r := reader.do("POST", "/v1/preservation/jobs", contract.PreservationRequest{Target: "demo-web", EvidenceIDs: []string{cited}, Reason: "x", IdempotencyKey: "preserve-reader"}); r.Status != 403 {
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
		st := custodyOf(t, reader, cited)
		return st.Availability.ExpiredAt != nil
	})
	st := custodyOf(t, reader, cited)
	if st.Availability.State != contract.AvailabilityAvailable || len(st.Availability.Sources) != 1 || st.Availability.Sources[0] != contract.SourcePreserved {
		t.Fatalf("availability of a preserved record (%s) %+v", record, st.Availability)
	}
	raw, body, r := rawRead(t, reader, cited)
	if r.Status != 200 || string(body) != string(originalAction) || raw.EvidenceID != cited {
		t.Fatalf("preserved read: %s endpoint=%s baseline_status=%d final_status=%d same_bytes=%v %s", record, rawEndpoint(raw), br.Status, r.Status, string(body) == string(originalAction), r.Body)
	}
	if r := reader.do("POST", "/v1/evidence/"+incidentEvidence+"/access", contract.RawAccessRequest{Reason: "incident"}); r.Status != 200 {
		t.Fatalf("incident evidence after routine expiry: %d %s", r.Status, r.Body)
	}
	if other != incidentEvidence {
		env.WaitFor("unpreserved evidence expiry", 60*time.Second, func() bool {
			return reader.do("POST", "/v1/evidence/"+other+"/access", contract.RawAccessRequest{Reason: "unselected"}).code() == contract.ErrEvidenceExpired
		})
	}
	preserved := 0
	for _, e := range rawAudit(t, env, cited) {
		if e.Outcome == "allowed" && e.Source == contract.SourcePreserved {
			preserved++
		}
	}
	if preserved == 0 {
		t.Fatal("preserved reads were not audited with their source")
	}
}

// byRequestURI finds the transaction record of the request with uri.
func byRequestURI(t *testing.T, env *testenv.Env, ids []string, uri string) string {
	t.Helper()
	for _, id := range ids {
		rec, _, err := env.Store().RawRecord(id)
		if err != nil {
			t.Fatal(err)
		}
		if rec.HTTP != nil && rec.HTTP.Request.RequestURI == uri {
			return id
		}
	}
	t.Fatalf("no transaction record of %s among %v", uri, ids)
	return ""
}

// describeRecord names a record for a failure message: its identity,
// request and stage, and the body parts it holds.
func describeRecord(t *testing.T, env *testenv.Env, id string) string {
	t.Helper()
	rec, _, err := env.Store().RawRecord(id)
	if err != nil {
		return fmt.Sprintf("evidence=%s (record unreadable: %v)", id, err)
	}
	parts := []string{}
	for _, b := range rec.Blobs {
		parts = append(parts, fmt.Sprintf("%s:%d", b.Part, b.Size))
	}
	if rec.HTTP == nil {
		return fmt.Sprintf("evidence=%s kind=%s parts=%v", id, rec.Kind, parts)
	}
	return fmt.Sprintf("evidence=%s sequence=%d request_id=%s method=%s uri=%s stage=%s parts=%v", id, rec.Identity.Sequence, rec.HTTP.RequestID, rec.HTTP.Request.Method, rec.HTTP.Request.RequestURI, rec.Stage(), parts)
}

// rawEndpoint is the endpoint a rawRead stopped at.
func rawEndpoint(raw contract.RawEvidence) string {
	if raw.EvidenceID == "" {
		return "POST /v1/evidence/{id}/access"
	}
	return "GET /v1/evidence/{id}/body/request_body"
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
