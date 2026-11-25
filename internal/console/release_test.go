package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/console"
	"github.com/drost-ai/sentry/internal/contract"
)

// The whole story on a real platform and gateway: a defender blocks an
// attacker, the console shows the block and what it refused, the operator
// releases it from the console with a separate credential, and the attacker
// is served again.
func TestConsoleShowsARealBlockAndReleasesIt(t *testing.T) {
	env := startStack(t)
	ctx, cancel := context.WithCancel(context.Background())
	admin := env.AdminClient()
	limits := contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 2, MaxActionsPerHour: 20, MaxImpactFraction: 0.3,
		OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 4}
	var grant contract.Grant
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny, contract.CapAssessmentSubmit},
		Modes:        []string{contract.ModeSimulate, contract.ModeEnforce}, Constraints: limits}, &grant); err != nil {
		t.Fatalf("defender grant: %v", err)
	}
	// The operator's principal may release other principals' controls and
	// nothing else.
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals["defender-2"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapReleaseOthers}, Constraints: limits}, nil); err != nil {
		t.Fatalf("operator grant: %v", err)
	}

	request := func(pathAndQuery string, scanner bool) int {
		t.Helper()
		req, _ := http.NewRequest("GET", env.GatewayURL()+pathAndQuery, nil)
		if scanner {
			req.Header.Set("X-Synthetic-Scanner", "1")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 8; i++ {
		request(fmt.Sprintf("/api/search?q=normal%d", i), false)
	}
	if status := request("/api/search?q=probe", true); status == http.StatusForbidden {
		t.Fatal("the scanner was refused before any control existed")
	}
	evidence := env.WaitTransactions(9, 15*time.Second)

	state := console.NewState("demo-web", nil)
	follower := &console.Follower{API: env.Client("reader"), Target: "demo-web", State: state, Reveal: console.RevealFlagged, Wait: 2 * time.Second, Logf: t.Logf}
	done := make(chan struct{})
	go func() { follower.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	pages := &console.Pages{API: env.Client("reader"), Target: "demo-web", State: state, Operator: env.Client("defender-2")}
	eventually := func(what string, cond func(console.Snapshot) bool) console.Snapshot {
		t.Helper()
		deadline := time.Now().Add(40 * time.Second)
		for {
			snap := state.Snapshot()
			if cond(snap) {
				return snap
			}
			if time.Now().After(deadline) {
				data, _ := json.MarshalIndent(snap, "", " ")
				t.Fatalf("timed out waiting for %s; view:\n%s", what, data)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	eventually("the link", func(s console.Snapshot) bool { return s.Link.State == console.LinkLive })

	// The defender blocks requests that carry the scanner's header.
	defender := env.Client("defender")
	deny := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "search"}, Headers: []contract.FieldCondition{{Name: "x-synthetic-scanner", Op: "present"}}}
	var preview contract.ImpactPreview
	if err := defender.Do(ctx, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny}, &preview); err != nil {
		t.Fatalf("preview: %v", err)
	}
	var action contract.Action
	if err := defender.Do(ctx, "POST", "/v1/actions", contract.ActionRequest{
		Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 600,
		GrantID: grant.GrantID, GrantRevision: grant.Revision, PreviewID: preview.PreviewID,
		Citations: contract.Citations{EvidenceIDs: []string{evidence[len(evidence)-1]}},
		Reason:    "A scanner is probing the search route.", IdempotencyKey: "console-release-test-0001",
		Deny: deny, AgentName: "defender-01", AgentVersion: "1.0",
	}, &action); err != nil {
		t.Fatalf("deny: %v", err)
	}
	control := func(s console.Snapshot) *console.Control {
		for i := range s.Controls {
			if s.Controls[i].ActionID == action.ActionID {
				return &s.Controls[i]
			}
		}
		return nil
	}
	snap := eventually("the control in force and verified", func(s console.Snapshot) bool {
		c := control(s)
		return c != nil && c.Live && c.Verified
	})
	if c := control(snap); c.By != "defender-01" || c.Mode != contract.ModeEnforce || c.ExpiresAt == nil || snap.KPI.LiveControls != 1 {
		t.Fatalf("control: %+v", c)
	}

	// The scanner is refused; an ordinary visitor is not.
	if status := request("/api/search?q=probe", true); status != http.StatusForbidden {
		t.Fatalf("the scanner got %d under the block", status)
	}
	if status := request("/api/search?q=shoes", false); status == http.StatusForbidden {
		t.Fatal("an ordinary request was refused")
	}
	snap = eventually("the refused request", func(s console.Snapshot) bool { return s.KPI.Blocked == 1 && control(s).Blocked == 1 })
	blocked := 0
	for _, r := range snap.Requests {
		if r.Outcome == console.OutcomeBlocked {
			blocked++
		}
	}
	if blocked != 1 {
		t.Fatalf("blocked rows: %d", blocked)
	}
	page, err := pages.Controls(ctx)
	if err != nil || len(page.InForce) != 1 || !page.InForce[0].CanRelease || !page.CanRelease || page.InForce[0].Verification == nil ||
		page.InForce[0].Verification.State != "verified" || page.InForce[0].Impact == nil || page.InForce[0].Reason == "" {
		t.Fatalf("controls page: %+v %v", page, err)
	}
	detail, err := pages.Control(ctx, action.ActionID)
	if err != nil || len(detail.Ledger) < 3 {
		t.Fatalf("ledger: %+v %v", detail.Ledger, err)
	}

	// The reader's credential cannot release; the operator's can.
	if err := env.Client("reader").Do(ctx, "POST", "/v1/actions/"+action.ActionID+"/revoke", contract.RevokeRequest{Reason: "not allowed"}, nil); err == nil {
		t.Fatal("the reader credential released a control")
	}
	released, err := pages.Release(ctx, action.ActionID)
	if err != nil || released.State != contract.StateRevoking {
		t.Fatalf("release: %+v %v", released, err)
	}
	snap = eventually("the released control", func(s console.Snapshot) bool {
		c := control(s)
		return c != nil && !c.Live && c.State == contract.StateReverted
	})
	texts := map[string]bool{}
	for _, step := range state.Steps("", map[string]bool{action.ActionID: true}) {
		texts[step.Text] = true
	}
	for _, want := range []string{"Control is in force at the gateway.", "Verified by an independent probe through the gateway.", "Release of the control was requested.", "Control released."} {
		if !texts[want] {
			t.Fatalf("timeline lacks %q: %v", want, texts)
		}
	}
	if status := request("/api/search?q=probe", true); status == http.StatusForbidden {
		t.Fatal("the scanner is still refused after the release")
	}
	if after, err := pages.Control(ctx, action.ActionID); err != nil || after.Control.RevokedBy != env.Principals["defender-2"].PrincipalID || after.Control.Release == nil {
		t.Fatalf("after release: %+v %v", after.Control, err)
	}
}
