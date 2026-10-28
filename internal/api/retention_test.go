package api_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// E03-A26/A27 and SC-08's expiry read (SC-10): a custodian plans and
// applies a policy through the public API; held evidence stays readable,
// expired evidence answers 410 evidence_expired (distinct from missing or
// corrupt) with an audited failure, and a late hold is answered too_late.
// Roles stay separate: readers and defenders cannot administer retention,
// and custodians cannot read raw evidence.
func TestPublicRetentionAndHolds(t *testing.T) {
	var offset atomic.Int64
	env, reader, defender := setup(t, testenv.Options{Archive: "none", PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }})
	var issued contract.IssuedCredential
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian}, &issued); err != nil {
		t.Fatal(err)
	}
	spec := contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: constraints()}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	bad := spec
	bad.Principal, bad.Capabilities = env.Principals["defender"].PrincipalID, []string{contract.CapRetentionAdminister}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", bad, nil); err == nil {
		t.Fatal("a defender was granted retention administration")
	}
	holder := spec
	holder.Principal, holder.Capabilities = env.Principals["defender"].PrincipalID, []string{contract.CapEvidenceHold}
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", holder, nil); err != nil {
		t.Fatal(err)
	}
	custodian := caller{t, env.PlatformURL(), issued.Token}
	traffic(t, env, "POST /upload", "POST /upload", "POST /upload")
	ids := env.WaitTransactions(3, 10*time.Second)
	keep, gone, late := ids[0], ids[1], ids[2]

	// Custodians do not read raw evidence; readers do not administer.
	if r := custodian.do("POST", "/v1/evidence/"+gone+"/access", contract.RawAccessRequest{Reason: "x"}); r.Status != 403 {
		t.Fatalf("custodian raw read: %d", r.Status)
	}
	policy := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: 3600, DerivedSeconds: 10800}
	if r := reader.do("POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: policy}); r.Status != 403 {
		t.Fatalf("reader plan: %d", r.Status)
	}
	// The plan names this installation's scope; a predecessor's is
	// refused.
	var plan contract.RetentionPlan
	policy.Scope = contract.RetentionScope{Installation: "predecessor", CatalogID: "ct_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	r0 := custodian.do("POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: policy})
	r0.into(t, &plan)
	if r0.Status != 200 || plan.State != "refused" {
		t.Fatalf("plan for another scope: %d %s", r0.Status, r0.Body)
	}
	if r := custodian.do("PUT", "/v1/retention/policies/demo-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "x"}); r.Status != 400 || r.code() != contract.ErrPolicyInvalid {
		t.Fatalf("applying a refused plan: %d %s", r.Status, r.Body)
	}
	// The custodian learns the scope from the API; others cannot read it.
	if r := reader.do("GET", "/v1/retention/scope?target=demo-web", nil); r.Status != 403 {
		t.Fatalf("reader scope: %d", r.Status)
	}
	if r := custodian.do("GET", "/v1/retention/scope", nil); r.Status != 400 {
		t.Fatalf("scope without target: %d", r.Status)
	}
	if r := custodian.do("GET", "/v1/retention/scope?target=other-web", nil); r.Status != 403 {
		t.Fatalf("scope of a target out of scope: %d", r.Status)
	}
	var scope contract.RetentionScope
	custodian.do("GET", "/v1/retention/scope?target=demo-web", nil).into(t, &scope)
	if scope != (contract.RetentionScope{Installation: testenv.Installation, CatalogID: env.Store().CatalogID()}) {
		t.Fatalf("scope %+v", scope)
	}
	policy.Scope = scope
	r := custodian.do("POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: policy})
	r.into(t, &plan)
	if r.Status != 200 || plan.State != "applicable" || plan.Impact.RawEligible != 0 {
		t.Fatalf("plan %d %s", r.Status, r.Body)
	}
	var pol contract.RetentionPolicy
	r = custodian.do("PUT", "/v1/retention/policies/demo-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "evaluation preset"})
	r.into(t, &pol)
	if r.Status != 200 || pol.Revision != 1 || !pol.Enabled {
		t.Fatalf("apply %d %s", r.Status, r.Body)
	}
	// A defender holds one record before it is eligible.
	var hold contract.Hold
	r = defender.do("POST", "/v1/holds", contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{keep}, Reason: "incident review", IdempotencyKey: "hold-public-1"})
	r.into(t, &hold)
	if r.Status != 200 || hold.Records[0].Outcome != "held" {
		t.Fatalf("hold %d %s", r.Status, r.Body)
	}
	// Two hours later the unheld records expire.
	offset.Store(int64(2 * time.Hour))
	env.WaitFor("raw expiry", 30*time.Second, func() bool {
		return reader.do("POST", "/v1/evidence/"+gone+"/access", contract.RawAccessRequest{Reason: "check"}).code() == contract.ErrEvidenceExpired
	})
	if _, body, r := rawRead(t, reader, keep); r.Status != 200 || string(body) != "payload-POST /upload" {
		t.Fatalf("held record: %d %s", r.Status, r.Body)
	}
	if r := reader.do("GET", "/v1/evidence/"+gone+"/body/request_body", nil); r.Status != 410 || r.code() != contract.ErrEvidenceExpired {
		t.Fatalf("expired body: %d %s", r.Status, r.Body)
	}
	st := custodyOf(t, reader, gone)
	if st.Availability.State != contract.AvailabilityExpired || st.Availability.ExpiredAt == nil {
		t.Fatalf("custody of an expired record %+v", st.Availability)
	}
	env.WaitFor("late record expiry", 30*time.Second, func() bool {
		return reader.do("POST", "/v1/evidence/"+late+"/access", contract.RawAccessRequest{Reason: "check"}).code() == contract.ErrEvidenceExpired
	})
	r = defender.do("POST", "/v1/holds", contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{late}, Reason: "too late", IdempotencyKey: "hold-public-2"})
	r.into(t, &hold)
	if r.Status != 200 || hold.Records[0].Outcome != "too_late" || hold.Records[0].IntentState != contract.IntentDone {
		t.Fatalf("late hold %d %s", r.Status, r.Body)
	}
	custodian.do("GET", "/v1/retention/policies/demo-web", nil).into(t, &pol)
	if pol.Status.Done < 2 || pol.Status.Blocked != 0 {
		t.Fatalf("policy status %+v", pol.Status)
	}
	// Failed reads are audited with their code.
	failed := 0
	for _, e := range rawAudit(t, env, gone) {
		if e.Outcome == "failed" && e.Code == string(contract.ErrEvidenceExpired) {
			failed++
		}
	}
	if failed == 0 {
		t.Fatal("expired reads were not audited")
	}
	// After the derived period the projection answers 410 too.
	offset.Store(int64(4 * time.Hour))
	env.WaitFor("derived expiry", 30*time.Second, func() bool {
		return reader.do("GET", "/v1/observations/"+gone, nil).code() == contract.ErrEvidenceExpired
	})
	if r := reader.do("GET", "/v1/observations/"+keep, nil); r.Status != 200 {
		t.Fatalf("held projection: %d", r.Status)
	}
	// The remaining routes, under the contract checker.
	if r := custodian.do("GET", "/v1/retention/plans/"+plan.PlanID, nil); r.Status != 200 {
		t.Fatalf("get plan %d", r.Status)
	}
	if r := reader.do("GET", "/v1/retention/plans/"+plan.PlanID, nil); r.Status != 403 {
		t.Fatalf("reader get plan %d", r.Status)
	}
	var first contract.Hold
	defender.do("GET", "/v1/holds/"+hold.HoldID, nil).into(t, &first)
	if !strings.HasPrefix(first.HoldID, "hd_") || first.Records[0].Outcome != "too_late" {
		t.Fatalf("get hold %+v", first)
	}
	var released contract.Hold
	r = custodian.do("POST", "/v1/holds/"+hold.HoldID+"/release", contract.ReleaseHoldRequest{Reason: "done"})
	r.into(t, &released)
	if r.Status != 200 || released.State != "released" {
		t.Fatalf("release %d %s", r.Status, r.Body)
	}
	checked := env.Contract.Checked()
	for _, id := range []string{"planRetention", "getRetentionPlan", "applyRetention", "getRetentionPolicy", "placeHold", "getHold", "releaseHold"} {
		if checked[id] == 0 {
			t.Errorf("route %s was not exercised under the contract checker", id)
		}
	}
}
