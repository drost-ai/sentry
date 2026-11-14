package gateway_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// What the scenario below ends with, compared between the two layouts.
type actionLifecycleOutcome struct {
	adoptedControlState       string // the control created before its evidence went
	adoptedEnforcedAfter      int    // status of a matching request after collection and restart
	unadoptedPreview          string // previewing a control from an expired, unprotected exchange's handle
	preservedControlState     string // a control created from a held exchange's preserved features
	preservedEnforced         int
	racedCreated              bool // a control created while its evidence was being retired
	racedState                string
	racedEnforced             int
	heldFeaturesStillReadable bool
}

// Controls and the evidence they were built from have separate lives. This
// takes controls through the retirement and collection of the evidence
// group their handles came from, in both layouts, and requires the same
// outcome in each:
//
//   - a control created earlier adopted its handles: it stays as it would
//     with ordinary evidence, and is enforced after the group is collected
//     and the platform and gateway restart;
//   - a handle no durable owner adopted is not usable once its exchange has
//     expired, exactly as in the ordinary layout;
//   - a held exchange is copied out of its group with its features and
//     handles, and a new control can be created from those preserved
//     features after the group is collected;
//   - a control created while the group is being retired either exists
//     complete or was refused, never half made.
//
// Adoption and the owner's own rows are one transaction: a transaction that
// adopts and then fails leaves no dictionary entry behind.
func TestControlsOutliveTheirGroupedEvidence(t *testing.T) {
	outcomes := map[bool]actionLifecycleOutcome{}
	for _, grouped := range []bool{false, true} {
		t.Run(fmt.Sprintf("grouped=%v", grouped), func(t *testing.T) { outcomes[grouped] = controlsOutliveEvidence(t, grouped) })
	}
	if t.Failed() {
		return
	}
	if outcomes[false] != outcomes[true] {
		t.Fatalf("the layouts ended differently:\nordinary %+v\ngrouped  %+v", outcomes[false], outcomes[true])
	}
	got := outcomes[true]
	// The control adopted before retirement is still verified and enforced
	// after its evidence group was collected and everything restarted. The
	// control from preserved features works fully. The control raced with
	// retirement cites the baseline exchange, which expired here, so the
	// platform withdraws it for the age of its evidence in both layouts; it
	// is complete or was never made.
	if got.adoptedControlState != contract.StateVerified || got.adoptedEnforcedAfter != 403 {
		t.Fatalf("the control adopted before retirement did not outlive its evidence group: %+v", got)
	}
	if got.preservedControlState != contract.StateVerified || got.preservedEnforced != 403 || !got.heldFeaturesStillReadable {
		t.Fatalf("a control from preserved features does not work after its group was collected: %+v", got)
	}
	if got.unadoptedPreview != string(contract.ErrPolicyInvalid) {
		t.Fatalf("a handle nobody adopted, from an expired exchange: %q", got.unadoptedPreview)
	}
	if got.racedCreated && got.racedState == "" {
		t.Fatalf("a control created during retirement has no state: %+v", got)
	}
	t.Logf("outcome in both layouts: %+v", got)
}

func controlsOutliveEvidence(t *testing.T, grouped bool) actionLifecycleOutcome {
	var offset atomic.Int64
	e := enforcementEnv(t, testenv.Options{InlineCommit: true, GroupedHTTP: grouped, Archive: "local", Catalog: "postgresql", CustodyRuntime: platform.SealedCustodyV1,
		PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) },
		GroupRetention: &store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "routine", CustodyOverdueNanos: int64(10 * time.Minute),
			BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 120, JournalSeconds: 3600, HistorySeconds: 3600, Slots: 256, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 256},
		Metadata:    &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 3600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}},
		ArchiveTune: func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 1 }})
	ctx := context.Background()
	var issued contract.IssuedCredential
	if err := e.env.AdminClient().Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian}, &issued); err != nil {
		t.Fatal(err)
	}
	e.env.Tokens["custodian"] = issued.Token
	for _, g := range []contract.GrantSpec{
		{Principal: issued.Principal.PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold},
			Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}},
	} {
		if err := e.env.AdminClient().Do(ctx, "POST", "/v1/admin/grants", g, nil); err != nil {
			t.Fatal(err)
		}
	}
	const adoptedPath, heldPath, unadoptedPath, racedPath = "/outlive-adopted", "/outlive-held", "/outlive-unadopted", "/outlive-raced"
	send(t, e.env, "GET", adoptedPath, "ol-adopted")
	send(t, e.env, "GET", heldPath, "ol-held")
	send(t, e.env, "GET", unadoptedPath, "ol-unadopted")
	send(t, e.env, "GET", racedPath, "ol-raced")
	// A swarm of further exchanges, each with its own path. Controls are
	// created from them concurrently, spread across the moment their group
	// is retired, to race adoption against retirement many times over.
	const swarm = 6
	members := []string{"ol-adopted", "ol-held", "ol-unadopted", "ol-raced"}
	for i := range swarm {
		m := fmt.Sprintf("ol-swarm-%d", i)
		send(t, e.env, "GET", "/outlive-swarm-"+fmt.Sprint(i), m)
		members = append(members, m)
	}
	ids := map[string]string{}
	for _, m := range members {
		ids[m], _ = finalTransaction(t, e.env, m)
	}
	handleOf := func(id string) string {
		t.Helper()
		var feats contract.FeaturePage
		if code := e.defender(t, "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{id}}, &feats); code != 200 || len(feats.Features) != 1 {
			t.Fatalf("features of %s: %d %+v", id, code, feats)
		}
		return feats.Features[0].Path.Handle
	}
	handles := map[string]string{}
	for m, id := range ids {
		handles[m] = handleOf(id)
	}
	if err := e.env.Store().View(func(tx *store.Tx) error {
		for m, id := range ids {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			if (g != nil) != grouped {
				t.Fatalf("fixture: %s grouped %v, layout grouped %v", m, g != nil, grouped)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	deny := func(m string) *contract.RequestPredicate {
		return &contract.RequestPredicate{Route: &contract.RouteSelector{PathHandle: handles[m]}}
	}
	// A transaction that adopts a handle and then fails leaves nothing.
	inDictionary := func(m string) bool {
		t.Helper()
		found := false
		if err := e.env.Store().View(func(tx *store.Tx) error { found = tx.GetRaw("match_handles", handles[m]) != nil; return nil }); err != nil {
			t.Fatal(err)
		}
		return found
	}
	before := inDictionary("ol-raced")
	aborted := errors.New("abort after adoption")
	if err := e.env.Store().Update(func(tx *store.Tx) error {
		if err := features.SetHandleOwner(tx, "action/ac_rolledback", "demo-web", []string{handles["ol-raced"]}); err != nil {
			return err
		}
		if tx.GetRaw("match_handles", handles["ol-raced"]) == nil {
			t.Fatal("fixture: the owner did not adopt inside its transaction")
		}
		return aborted
	}); !errors.Is(err, aborted) {
		t.Fatal(err)
	}
	if inDictionary("ol-raced") != before {
		t.Fatal("a rolled-back owner left its adopted handle in the dictionary")
	}

	if code := e.callAs(t, "custodian", "POST", "/v1/holds", contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{ids["ol-held"]}, Reason: "outlive hold", IdempotencyKey: "outlive-hold-1"}, nil); code != 200 {
		t.Fatalf("hold: %d", code)
	}
	// create makes a control that cites the held exchange, which does not
	// expire in this scenario, so the control is not withdrawn for the age
	// of its evidence and its whole life can be followed.
	create := func(m, reason, key string) contract.Action {
		t.Helper()
		var preview contract.ImpactPreview
		if code := e.callAs(t, "defender", "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny(m)}, &preview); code != 200 {
			t.Fatalf("preview %s: %d", reason, code)
		}
		req := contract.ActionRequest{Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 3000,
			GrantID: e.grant.GrantID, GrantRevision: e.grant.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{ids["ol-held"]}},
			Reason: reason, IdempotencyKey: key, Deny: deny(m), AgentName: "enforce-test", AgentVersion: "1"}
		var a contract.Action
		if code := e.callAs(t, "defender", "POST", "/v1/actions", req, &a); code != 201 {
			t.Fatalf("create %s: %d", reason, code)
		}
		return a
	}
	adopted := create("ol-adopted", "outlive: adopted before retirement", "outlive-adopted-key-0001")
	e.waitState(t, adopted.ActionID, contract.StateVerified)
	var scope contract.RetentionScope
	e.callAs(t, "custodian", "GET", "/v1/retention/scope?target=demo-web", nil, &scope)
	var plan contract.RetentionPlan
	e.callAs(t, "custodian", "POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: 60, DerivedSeconds: 120, Scope: scope}}, &plan)
	if plan.State != "applicable" {
		t.Fatalf("retention plan: %+v", plan)
	}
	if code := e.callAs(t, "custodian", "PUT", "/v1/retention/policies/demo-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "outlive"}, nil); code != 200 {
		t.Fatalf("apply retention: %d", code)
	}
	expired := func(m string) bool {
		return e.defender(t, "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{ids[m]}}, nil) == 410
	}
	// The group that holds the scenario's exchanges. Later traffic (the
	// gateway's own verification probes) goes to later groups.
	scenarioGroup := ""
	// The bucket ends, the group seals and is archived.
	offset.Store(int64(15 * time.Second))
	if grouped {
		e.env.WaitFor("the scenario's group to seal", 30*time.Second, func() bool {
			sealed := false
			if err := e.env.Store().View(func(tx *store.Tx) error {
				g, err := tx.EvidenceGroupFor(ids["ol-held"])
				sealed = g != nil && g.SealedAt != nil
				if g != nil {
					scenarioGroup = g.ID
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return sealed
		})
	}
	e.env.WaitFor("archive commitment of the held exchange", 30*time.Second, func() bool {
		var st contract.CustodyStatus
		return e.defender(t, "GET", "/v1/evidence/"+ids["ol-held"]+"/custody", nil, &st) == 200 && st.Archive.State == contract.ArchiveCommitted
	})

	// A control is created while its evidence is being retired.
	var out actionLifecycleOutcome
	raced := make(chan contract.Action, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		var preview contract.ImpactPreview
		if code := e.callAs(t, "defender", "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny("ol-raced")}, &preview); code != 200 {
			raced <- contract.Action{}
			return
		}
		req := contract.ActionRequest{Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 600,
			GrantID: e.grant.GrantID, GrantRevision: e.grant.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{e.cite}},
			Reason: "outlive: raced with retirement", IdempotencyKey: "outlive-raced-key-0001", Deny: deny("ol-raced"), AgentName: "enforce-test", AgentVersion: "1"}
		var a contract.Action
		if code := e.callAs(t, "defender", "POST", "/v1/actions", req, &a); code != 201 {
			raced <- contract.Action{}
			return
		}
		raced <- a
	}()
	// The swarm has a grant of its own, so that the only thing that can
	// refuse one of its controls is the state of its evidence.
	var swarmGrant contract.Grant
	if err := e.env.AdminClient().Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: e.env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"},
		Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny}, Modes: []string{contract.ModeEnforce},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 32, MaxActionsPerHour: 50, MaxImpactFraction: 0.5,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4}}, &swarmGrant); err != nil {
		t.Fatal(err)
	}
	swarmActions := make([]contract.Action, swarm)
	swarmRefusals := make([]string, swarm)
	var swarmDone sync.WaitGroup
	for i := range swarm {
		swarmDone.Add(1)
		go func() {
			defer swarmDone.Done()
			m := fmt.Sprintf("ol-swarm-%d", i)
			// Spread over the seconds in which the group is retired.
			time.Sleep(time.Duration(i) * 1200 * time.Millisecond)
			var preview contract.ImpactPreview
			var refusal contract.ErrorBody
			if code := e.callAs(t, "defender", "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny(m)}, &preview); code != 200 {
				e.callAs(t, "defender", "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny(m)}, &refusal)
				swarmRefusals[i] = "preview: " + string(refusal.Error.Code)
				return
			}
			req := contract.ActionRequest{Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 3000,
				GrantID: swarmGrant.GrantID, GrantRevision: swarmGrant.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{ids["ol-held"]}},
				Reason: "outlive: swarm raced with retirement", IdempotencyKey: fmt.Sprintf("outlive-swarm-key-%04d", i), Deny: deny(m), AgentName: "enforce-test", AgentVersion: "1"}
			var raw json.RawMessage
			if code := e.callAs(t, "defender", "POST", "/v1/actions", req, &raw); code == 201 {
				var a contract.Action
				if json.Unmarshal(raw, &a) == nil {
					swarmActions[i] = a
				}
			} else {
				json.Unmarshal(raw, &refusal)
				swarmRefusals[i] = "create: " + string(refusal.Error.Code)
			}
		}()
	}
	offset.Store(int64(6 * time.Minute))
	e.env.WaitFor("derived expiry of the unprotected exchanges", 90*time.Second, func() bool { return expired("ol-unadopted") && expired("ol-adopted") })
	if grouped {
		// The groups that held the scenario's own exchanges.
		pending := ""
		defer func() {
			if t.Failed() && pending != "" {
				t.Logf("groups not collected: %s", pending)
				_ = e.env.Store().View(func(tx *store.Tx) error {
					for m, id := range ids {
						g, err := tx.EvidenceGroupFor(id)
						where := "no group"
						if g != nil {
							where = fmt.Sprintf("%s sealed at %v", g.ID, g.SealedAt)
						}
						t.Logf("%s (%s): %s %v; store time %v", m, id, where, err, e.env.Store().Now())
					}
					return nil
				})
				_ = e.env.Store().Update(func(tx *store.Tx) error {
					page, _ := tx.EvidenceGroups("", 256)
					for _, g := range page {
						if g.Kind == store.GroupKindHTTP && g.DerivedRetiredAt == nil {
							out, err := tx.RetireEvidenceGroupForPolicy(g.ID, 60, 120, func(*store.Tx) error { return nil })
							t.Logf("retiring %s now would answer: %+v, %v", g.ID, out, err)
						}
					}
					return errors.New("probe only")
				})
				seen := map[string]bool{}
				for _, line := range strings.Split(e.env.PlatformLogs.String(), "\n") {
					if !strings.Contains(line, `"level":"WARN"`) && !strings.Contains(line, `"level":"ERROR"`) {
						continue
					}
					if i := strings.Index(line, `"msg"`); i >= 0 && !seen[line[i:]] && len(seen) < 8 {
						seen[line[i:]] = true
						t.Logf("platform: %s", line[i:])
					}
				}
			}
		}()
		e.env.WaitFor("collection of the group's slots", 60*time.Second, func() bool {
			pending = ""
			if err := e.env.Store().View(func(tx *store.Tx) error {
				page, err := tx.EvidenceGroups("", 256)
				for _, g := range page {
					if g.ID == scenarioGroup && !(g.DerivedRetiredAt != nil && g.RawCollected && g.DerivedCollected) {
						pending += fmt.Sprintf("[%s count %d closed %v sealed %v raw retired %v events %d derived retired %v raw collected %v derived collected %v exceptions %d] ",
							g.ID, g.Count, g.Closed, g.SealedAt != nil, g.RawRetiredAt != nil, g.RawExpiryEvents, g.DerivedRetiredAt != nil, g.RawCollected, g.DerivedCollected, g.Exceptions)
					}
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return pending == ""
		})
	}
	racedAction := <-raced
	swarmDone.Wait()

	// After the evidence is gone, and after a restart.
	e.env.StopGateway()
	e.env.StopPlatform()
	e.env.StartPlatform()
	e.env.StartGateway()
	status := func(path string) int {
		t.Helper()
		return send(t, e.env, "GET", path, "").StatusCode
	}
	out.adoptedControlState = e.action(t, adopted.ActionID).State
	out.adoptedEnforcedAfter = status(adoptedPath)
	// A handle nobody adopted, from an exchange that has expired.
	var refusal contract.ErrorBody
	if code := e.defender(t, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny("ol-unadopted")}, &refusal); code == 200 {
		out.unadoptedPreview = "accepted"
	} else {
		out.unadoptedPreview = string(refusal.Error.Code)
	}
	// The held exchange was copied out with its features: a new control
	// from those preserved features works.
	var feats contract.FeaturePage
	out.heldFeaturesStillReadable = e.defender(t, "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{ids["ol-held"]}}, &feats) == 200 &&
		len(feats.Features) == 1 && feats.Features[0].Path.Handle == handles["ol-held"]
	if out.heldFeaturesStillReadable {
		// Fresh traffic first: an action needs a current impact baseline,
		// and the earlier baseline exchanges have expired with the rest.
		for i := 0; i < 6; i++ {
			send(t, e.env, "GET", fmt.Sprintf("/api/search?q=later%d", i), "")
		}
		e.env.WaitFor("the later baseline exchanges", 15*time.Second, func() bool {
			var page contract.ObservationPage
			e.defender(t, "POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", RouteIDs: []string{"search"}, Limit: 50}, &page)
			return len(page.Observations) >= 6
		})
		// It cites the held exchange itself: the scenario's other evidence
		// has expired, and an action may not cite expired evidence.
		preserved := create("ol-held", "outlive: from preserved features", "outlive-preserved-key-0001")
		// Created means the predicate was compiled: the handle of the
		// preserved features resolved after the group was collected, and
		// the control owns it. It must then verify and be enforced.
		out.preservedControlState = e.waitState(t, preserved.ActionID, contract.StateVerified).State
		out.preservedEnforced = status(heldPath)
		if !inDictionary("ol-held") {
			t.Fatal("the control created from preserved features does not own its handle in the dictionary")
		}
		t.Logf("preserved-features control: state %s, enforced %d", out.preservedControlState, out.preservedEnforced)
	}
	if racedAction.ActionID != "" {
		out.racedCreated = true
		out.racedState = e.action(t, racedAction.ActionID).State
		out.racedEnforced = status(racedPath)
	}
	if status(unadoptedPath) == 403 {
		t.Fatal("a path no control names is denied")
	}
	// Every control of the swarm is whole or was never made, after its
	// evidence group was collected and everything restarted: a control that
	// exists owns its handle in the dictionary and has a state; a control
	// that was refused left no dictionary entry behind. How many fell on
	// each side depends on timing and is reported, not required.
	created := 0
	for i, a := range swarmActions {
		m := fmt.Sprintf("ol-swarm-%d", i)
		if a.ActionID == "" {
			if inDictionary(m) {
				t.Fatalf("swarm control %d was refused and its handle is in the dictionary", i)
			}
			continue
		}
		created++
		got := e.action(t, a.ActionID)
		if got.State == "" || !inDictionary(m) {
			t.Fatalf("swarm control %d exists (state %q) without its handle in the dictionary", i, got.State)
		}
		if contract.IsActiveState(got.State) {
			e.waitState(t, a.ActionID, contract.StateVerified)
			if code := status("/outlive-swarm-" + fmt.Sprint(i)); code != 403 {
				t.Fatalf("swarm control %d is %s and not enforced: %d", i, got.State, code)
			}
		}
	}
	t.Logf("swarm raced with retirement: %d of %d controls created; refusals %q; all whole", created, swarm, swarmRefusals)
	return out
}
