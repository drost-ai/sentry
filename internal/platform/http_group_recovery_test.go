package platform_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// HTTP evidence through an online backup and a restore, in the ordinary and
// in the grouped layout, under sealed-group custody on PostgreSQL (the only
// runtime with HTTP groups). What a reader is told about every exchange from
// before the recovery point is the same after the restore as before the
// backup, in both layouts; what came after it is gone; new exchanges are
// accepted, in the same layout as before; and the restored evidence still
// expires and is collected.
func TestHTTPEvidenceThroughBackupAndRestore(t *testing.T) {
	for _, grouped := range []bool{false, true} {
		t.Run(fmt.Sprintf("grouped=%v", grouped), func(t *testing.T) { httpEvidenceThroughBackupAndRestore(t, grouped) })
	}
}

func httpEvidenceThroughBackupAndRestore(t *testing.T, grouped bool) {
	var offset atomic.Int64
	env := testenv.Start(t, testenv.Options{PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }, InlineCommit: true, GroupedHTTP: grouped, Archive: "local", Catalog: "postgresql", CustodyRuntime: platform.SealedCustodyV1,
		GroupRetention: &store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "routine", CustodyOverdueNanos: int64(10 * time.Minute),
			BucketSeconds: 2, RawSeconds: 200, DerivedSeconds: 200, JournalSeconds: 3600, HistorySeconds: 3600, Slots: 512, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 256},
		Metadata:    &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 3600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}},
		ArchiveTune: func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 1 }})
	ctx := context.Background()
	world(t, env)
	post := func(path, body string) {
		t.Helper()
		r, err := client.Post(env.GatewayURL()+path, "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	for i := range 4 {
		post(fmt.Sprintf("/api/items?n=%d", i), fmt.Sprintf(`{"item":%d,"note":"body kept with the exchange before the recovery point"}`, i))
	}
	before := env.WaitTransactions(14, 15*time.Second)
	if err := env.AdminClient().Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: env.Principals["reader"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRawRead},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}, nil); err != nil {
		t.Fatal(err)
	}
	reader := env.Tokens["reader"]
	env.WaitFor("archive commitment of every exchange before the backup", 30*time.Second, func() bool {
		for _, id := range before {
			var st contract.CustodyStatus
			if r := do(t, env, reader, "GET", "/v1/evidence/"+id+"/custody", nil); r.status != 200 || json.Unmarshal(r.body, &st) != nil || st.Archive.State != contract.ArchiveCommitted {
				return false
			}
		}
		return true
	})
	inGroups := func(ids []string) int {
		n := 0
		if err := env.Store().View(func(tx *store.Tx) error {
			for _, id := range ids {
				g, err := tx.EvidenceGroupFor(id)
				if err != nil {
					return err
				}
				if g != nil && g.Kind == store.GroupKindHTTP {
					n++
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	groupedBefore := inGroups(before)
	// Not every exchange is eligible (a body held as a file, or staged
	// before its record, stays ordinary): the grouped side is a mixed
	// catalog, which is what a restore has to carry.
	if grouped && groupedBefore < 1 || !grouped && groupedBefore != 0 {
		t.Fatalf("fixture: %d of %d exchanges in HTTP groups, layout grouped %v", groupedBefore, len(before), grouped)
	}
	t.Logf("%d of %d exchanges are in HTTP groups before the backup", groupedBefore, len(before))
	// What a reader is told about one exchange: its observation, features,
	// the bytes of its raw record and its bodies.
	view := func(id string) map[string]string {
		t.Helper()
		out := map[string]string{}
		for name, call := range map[string]func() resp{
			"observation": func() resp { return do(t, env, reader, "GET", "/v1/observations/"+id, nil) },
			"features": func() resp {
				return do(t, env, env.Tokens["defender"], "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{id}})
			},
			"raw": func() resp {
				return do(t, env, reader, "POST", "/v1/evidence/"+id+"/access", contract.RawAccessRequest{Reason: "recovery comparison"})
			},
			"request body": func() resp {
				r := do(t, env, reader, "GET", "/v1/evidence/"+id+"/body/"+contract.PartRequestBody, nil)
				if r.status != 200 {
					r.body = nil // no such part, or a refusal: the status is what is compared
				}
				return r
			},
			"response body": func() resp {
				r := do(t, env, reader, "GET", "/v1/evidence/"+id+"/body/"+contract.PartResponseBody, nil)
				if r.status != 200 {
					r.body = nil
				}
				return r
			},
		} {
			r := call()
			out[name] = fmt.Sprintf("%d %s", r.status, r.body)
		}
		return out
	}
	views := map[string]map[string]string{}
	for _, id := range before {
		views[id] = view(id)
		for name, v := range views[id] {
			if v[:3] != "200" && name != "request body" && name != "response body" {
				t.Fatalf("before the backup, %s of %s: %s", name, id, v)
			}
		}
	}
	// A custodian holds one exchange and applies a retention policy, both
	// before the backup: the hold and the policy are part of what a restore
	// brings back.
	var issued contract.IssuedCredential
	if err := env.AdminClient().Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian}, &issued); err != nil {
		t.Fatal(err)
	}
	custodian := issued.Token
	if err := env.AdminClient().Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}, nil); err != nil {
		t.Fatal(err)
	}
	// The last four exchanges are the posted ones, with request bodies.
	held, unheld := before[len(before)-1], before[len(before)-2]
	if grouped && inGroups([]string{held, unheld}) != 2 {
		t.Fatal("fixture: the held and the unheld exchange are not both in HTTP groups")
	}
	if r := do(t, env, custodian, "POST", "/v1/holds", contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{held}, Reason: "recovery hold", IdempotencyKey: "recovery-hold-0001"}); r.status != 200 {
		t.Fatalf("hold: %d %s", r.status, r.body)
	}
	var scope contract.RetentionScope
	json.Unmarshal(do(t, env, custodian, "GET", "/v1/retention/scope?target=demo-web", nil).body, &scope)
	var plan contract.RetentionPlan
	json.Unmarshal(do(t, env, custodian, "POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: 200, DerivedSeconds: 200, Scope: scope}}).body, &plan)
	if plan.State != "applicable" {
		t.Fatalf("retention plan: %+v", plan)
	}
	if r := do(t, env, custodian, "PUT", "/v1/retention/policies/demo-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "recovery"}); r.status != 200 {
		t.Fatalf("apply retention: %d %s", r.status, r.body)
	}
	for _, id := range before {
		views[id] = view(id) // the hold is visible in what a reader is told
	}
	// The catalog validates cleanly before the backup, so anything
	// validation reports afterwards came from the backup or the restore.
	if err := env.Store().View(func(tx *store.Tx) error {
		problems, err := tx.ValidateIndexes(20)
		for _, p := range problems {
			t.Errorf("validation before the backup: %s %s: %s", p.Check, p.Subject, p.Detail)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var m contract.BackupManifest
	if err := env.AdminClient().Do(ctx, "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "http recovery"}, &m); err != nil {
		t.Fatalf("backup: %v", err)
	}
	post("/api/items?n=after", `{"note":"after the recovery point"}`)
	after := env.WaitTransactions(15, 15*time.Second)[14]

	env.StopGateway()
	env.StopPlatform()
	path := restoreConfig(t, env)
	if rep, err := platform.Restore(ctx, m.Directory, path); err != nil || rep.Result != "restored" {
		t.Fatalf("restore %+v %v", rep, err)
	}
	cfg, err := platform.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clock = env.PlatformCfg.Clock // the test's clock is not part of a stored configuration
	env.PlatformCfg = cfg
	env.StartPlatform()
	env.StartGateway()
	for _, id := range before {
		got := view(id)
		for name, want := range views[id] {
			if name == "raw" {
				// An access is itself recorded; only its outcome and the
				// bytes it returns are compared.
				if !sameRawAccess(want, got[name]) {
					t.Errorf("after the restore, raw access of %s:\n before %s\n after  %s", id, clip(want), clip(got[name]))
				}
				continue
			}
			if got[name] != want {
				t.Errorf("after the restore, %s of %s:\n before %s\n after  %s", name, id, clip(want), clip(got[name]))
			}
		}
	}
	if r := do(t, env, reader, "GET", "/v1/observations/"+after, nil); r.status != 404 {
		t.Fatalf("an exchange from after the recovery point: %d", r.status)
	}
	if got := inGroups(before); got != groupedBefore {
		t.Fatalf("%d exchanges in HTTP groups after the restore, %d before the backup", got, groupedBefore)
	}
	// Journal accounting is rebuilt in the background after a restore;
	// validation is clean once that has finished.
	var problems []store.Problem
	env.WaitFor("a clean validation after the restore", 30*time.Second, func() bool {
		if err := env.Store().View(func(tx *store.Tx) error {
			var err error
			problems, err = tx.ValidateIndexes(20)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return len(problems) == 0
	})
	// New exchanges are accepted, in the layout the catalog had.
	post("/api/items?n=restored", `{"note":"after the restore"}`)
	known := map[string]bool{}
	for _, id := range before {
		known[id] = true
	}
	var later string
	env.WaitFor("an exchange after the restore", 20*time.Second, func() bool {
		var page contract.ObservationPage
		r := do(t, env, reader, "POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", RouteIDs: []string{"api"}, Limit: 50})
		json.Unmarshal(r.body, &page)
		for _, o := range page.Observations {
			if !known[o.EvidenceID] && o.Kind == contract.KindHTTPTransaction {
				later = o.EvidenceID
			}
		}
		return later != ""
	})
	if got := inGroups([]string{later}); (got == 1) != grouped {
		t.Fatalf("an exchange after the restore: in an HTTP group %v, layout grouped %v", got == 1, grouped)
	}
	// A match handle of a restored exchange still opens: a control can be
	// previewed from it (in the grouped layout the handle exists only in the
	// exchange's restored group).
	var feats contract.FeaturePage
	json.Unmarshal(do(t, env, env.Tokens["defender"], "POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: []string{unheld}}).body, &feats)
	if len(feats.Features) != 1 || feats.Features[0].Path.Handle == "" {
		t.Fatalf("features of a restored exchange: %+v", feats)
	}
	if r := do(t, env, env.Tokens["defender"], "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web",
		Deny: &contract.RequestPredicate{Route: &contract.RouteSelector{PathHandle: feats.Features[0].Path.Handle}}}); r.status != 200 {
		t.Fatalf("preview from a restored exchange's handle: %d %s", r.status, r.body)
	}
	// The restored evidence still ends: its periods pass, the unheld
	// exchange answers as expired evidence, its group is collected, and the
	// held exchange stays whole, with its body.
	var groupOfUnheld string
	if grouped {
		if err := env.Store().View(func(tx *store.Tx) error {
			g, err := tx.EvidenceGroupFor(unheld)
			if g != nil {
				groupOfUnheld = g.ID
			}
			return err
		}); err != nil || groupOfUnheld == "" {
			t.Fatalf("the unheld exchange has no group after the restore: %v", err)
		}
	}
	offset.Store(int64(10 * time.Minute))
	env.WaitFor("expiry of the unheld exchange after the restore", 90*time.Second, func() bool {
		return do(t, env, reader, "GET", "/v1/observations/"+unheld, nil).status == 410
	})
	if grouped {
		env.WaitFor("collection of the restored group", 60*time.Second, func() bool {
			done := false
			if err := env.Store().View(func(tx *store.Tx) error {
				g, err := tx.EvidenceGroup(groupOfUnheld)
				done = g != nil && g.DerivedRetiredAt != nil && g.RawCollected && g.DerivedCollected
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return done
		})
	}
	got := view(held)
	for _, name := range []string{"observation", "features", "request body"} {
		if got[name][:3] != "200" {
			t.Fatalf("the held exchange after its restored group was retired, %s: %s", name, clip(got[name]))
		}
	}
	if got["request body"] != views[held]["request body"] || !sameRawAccess(views[held]["raw"], got["raw"]) {
		t.Fatal("the held exchange's record or body changed through the restore and the retirement of its group")
	}
	if err := env.Store().View(func(tx *store.Tx) error {
		problems, err := tx.ValidateIndexes(20)
		for _, p := range problems {
			t.Errorf("validation after retirement of the restored evidence: %s %s: %s", p.Check, p.Subject, p.Detail)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func clip(s string) string {
	if len(s) > 600 {
		return s[:600] + "…"
	}
	return s
}

// sameRawAccess compares two raw access answers by status and record bytes.
func sameRawAccess(a, b string) bool {
	if a[:3] != b[:3] {
		return false
	}
	var x, y struct {
		Record json.RawMessage `json:"record"`
	}
	if json.Unmarshal([]byte(a[4:]), &x) != nil || json.Unmarshal([]byte(b[4:]), &y) != nil {
		return false
	}
	return len(x.Record) != 0 && bytes.Equal(x.Record, y.Record)
}
