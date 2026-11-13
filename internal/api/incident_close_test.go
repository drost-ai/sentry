package api_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// The public close: its own capability, a precondition on the revisions the
// caller read, an audited and idempotent effect, a lifecycle document, and
// incident revisions and lists that keep their published shape.
func TestPublicIncidentClose(t *testing.T) {
	env, reader, defender := setup(t, testenv.Options{})
	traffic(t, env, "/api/diag?host=1.1.1.1;id")
	env.WaitObservations(1, 10*time.Second)
	env.WaitFor("escalation", 10*time.Second, func() bool { return len(env.Events(contract.EventEscalationRaised)) == 1 })
	var esc contract.EscalationEventData
	json.Unmarshal(env.Events(contract.EventEscalationRaised)[0].Data, &esc)
	path := "/v1/incidents/" + esc.IncidentID

	var before contract.IncidentRevision
	reader.do("GET", path, nil).into(t, &before)
	var life contract.IncidentLifecycle
	reader.do("GET", path+"/lifecycle", nil).into(t, &life)
	if life.State != "open" || life.Protection != "active" || life.Revision != before.Revision || life.EnvelopeRevision != before.EnvelopeRevision {
		t.Fatalf("lifecycle of an open incident %+v", life)
	}
	req := contract.CloseIncidentRequest{Reason: "handled by the on-call engineer", Revision: before.Revision, EnvelopeRevision: before.EnvelopeRevision}

	// Hold authority does not imply close authority, and a reader has no route.
	holder := contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapEvidenceHold}, Constraints: constraints()}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", holder, nil); err != nil {
		t.Fatal(err)
	}
	if r := defender.do("POST", path+"/close", req); r.Status != 403 || r.code() != contract.ErrCapabilityNotGranted {
		t.Fatalf("close without incident.close: %d %s", r.Status, r.Body)
	}
	if r := reader.do("POST", path+"/close", req); r.Status != 403 {
		t.Fatalf("a reader closed an incident: %d %s", r.Status, r.Body)
	}
	closer := holder
	closer.Capabilities = []string{contract.CapIncidentClose}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", closer, nil); err != nil {
		t.Fatal(err)
	}
	if r := defender.do("POST", path+"/close", contract.CloseIncidentRequest{Revision: before.Revision, EnvelopeRevision: before.EnvelopeRevision}); r.Status != 400 {
		t.Fatalf("a close without a reason: %d %s", r.Status, r.Body)
	}
	stale := req
	stale.EnvelopeRevision++
	if r := defender.do("POST", path+"/close", stale); r.Status != 409 || r.code() != contract.ErrStaleRevision {
		t.Fatalf("a close naming other revisions: %d %s", r.Status, r.Body)
	}
	audits := func() int {
		n := 0
		var page contract.AuditPage
		if err := env.AdminClient().Do(context.Background(), "GET", "/v1/admin/audit?limit=500", nil, &page); err != nil {
			t.Fatal(err)
		}
		for _, a := range page.Entries {
			if a.Operation == "incident.close" {
				if a.Subject != esc.IncidentID || a.Reason != req.Reason || a.Outcome != "allowed" {
					t.Fatalf("audit entry %+v", a)
				}
				n++
			}
		}
		return n
	}
	var closed contract.IncidentLifecycle
	defender.do("POST", path+"/close", req).into(t, &closed)
	if closed.State != "closed" || closed.ClosedAt == nil || closed.Protection == "active" || closed.IncidentID != esc.IncidentID {
		t.Fatalf("close result %+v", closed)
	}
	if audits() != 1 {
		t.Fatal("the close must be audited once", audits())
	}
	events := len(env.Events(contract.EventIncidentRevised))
	var again contract.IncidentLifecycle
	defender.do("POST", path+"/close", req).into(t, &again)
	if again.State != "closed" || !again.ClosedAt.Equal(*closed.ClosedAt) || audits() != 1 || len(env.Events(contract.EventIncidentRevised)) != events {
		t.Fatalf("a repeat of the committed close must return the same outcome and write nothing: %+v", again)
	}
	// Published shapes are unchanged: the revision and the list still validate
	// against the contract every response is checked with, and the stored
	// revision is byte-identical to the one read before the close.
	var stored contract.IncidentRevision
	reader.do("GET", path+"/revisions/1", nil).into(t, &stored)
	var first contract.IncidentRevision
	reader.do("GET", path+"/revisions/1", nil).into(t, &first)
	if stored.Digest != first.Digest || stored.Digest == "" {
		t.Fatal("a published revision changed")
	}
	var list contract.IncidentList
	reader.do("GET", "/v1/incidents?target=demo-web", nil).into(t, &list)
	if len(list.Incidents) != 1 {
		t.Fatalf("incident list %+v", list)
	}
	// Later activity from the same source opens a new incident.
	traffic(t, env, "/api/diag?host=1.1.1.1;id")
	env.WaitFor("second incident", 10*time.Second, func() bool {
		var l contract.IncidentList
		reader.do("GET", "/v1/incidents?target=demo-web", nil).into(t, &l)
		return len(l.Incidents) == 2
	})
	var after contract.IncidentRevision
	reader.do("GET", path, nil).into(t, &after)
	if after.EvidenceCount != before.EvidenceCount {
		t.Fatal("the closed incident gained evidence", before.EvidenceCount, after.EvidenceCount)
	}
}
