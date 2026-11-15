package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// The expiry scenario of the E11 differential suite: the same exchanges,
// one of them held, are taken through the end of the raw period and then of
// the derived period under a retention policy, and everything a client can
// observe is compared at each stage. The held exchange must stay readable
// throughout; the others must answer exactly as ordinary expired evidence.
func layoutExpiryOptions(groupedHTTP bool, offset *atomic.Int64) testenv.Options {
	if layoutSealedRuntime() {
		// The release runtime: sealed-group custody on PostgreSQL, with the
		// metadata lifecycle that runtime requires.
		return testenv.Options{InlineCommit: true, GroupedHTTP: groupedHTTP, Archive: "local", Catalog: "postgresql", CustodyRuntime: platform.SealedCustodyV1,
			PlatformClock: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) },
			GroupRetention: &store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "routine", CustodyOverdueNanos: int64(10 * time.Minute),
				BucketSeconds: 300, RawSeconds: 3600, DerivedSeconds: 10800, JournalSeconds: 86400, HistorySeconds: 86400, Slots: 256, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 256},
			Metadata:    &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 86400, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20}},
			ArchiveTune: func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 1 }}
	}
	return testenv.Options{InlineCommit: true, GroupedHTTP: groupedHTTP, Archive: "local",
		PlatformClock:  func() time.Time { return time.Now().Add(time.Duration(offset.Load())) },
		GroupRetention: &store.GroupRetention{BucketSeconds: 300, RawSeconds: 3600, DerivedSeconds: 10800, JournalSeconds: 86400, HistorySeconds: 86400, Slots: 256, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20},
		ArchiveTune:    func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 1 }}
}

func layoutExpiryScenario(t *testing.T, grouped bool) *layoutTranscript {
	t.Helper()
	var offset atomic.Int64
	opts := layoutExpiryOptions(grouped, &offset)
	env, reader, defender := setup(t, opts)
	tr := &layoutTranscript{}
	captureLayoutFailure(t, env, opts, tr)
	record := func(name string, r reply) reply {
		tr.add(apiEntry(t, name, r))
		return r
	}
	var issued contract.IssuedCredential
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian}, &issued); err != nil {
		t.Fatal(err)
	}
	for _, g := range []contract.GrantSpec{
		{Principal: issued.Principal.PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: constraints()},
		{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapEvidenceHold}, Constraints: constraints()},
	} {
		if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", g, nil); err != nil {
			t.Fatal(err)
		}
	}
	custodian := caller{t, env.PlatformURL(), issued.Token}
	var policyRevision uint64
	env.WaitFor("the gateway to apply the published policy set", 15*time.Second, func() bool {
		policyRevision, _ = env.Gateway.Executor.Installed()
		return policyRevision >= 1
	})
	requests := []string{`POST={"k":"held-body"} /upload`, `POST={"k":"gone-body"} /upload`, "/api/search?q=one", "/api/items/2"}
	var ids []string
	for i, p := range requests {
		postLayoutRequest(t, env, p)
		ids = env.WaitTransactions(i+1, 15*time.Second)
	}
	held, gone := ids[0], ids[1]
	if err := env.Store().View(func(tx *store.Tx) error {
		for i, id := range ids {
			native, err := tx.RecordUsesNativeGroup(id)
			if err != nil {
				return err
			}
			if native != grouped {
				t.Fatalf("exchange %d: stored in a native group = %v, layout under test grouped = %v", i, native, grouped)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A group's periods run from its sealing, a record's from its
	// observation: grouped evidence is kept at least as long as ordinary
	// evidence and up to one bucket (plus sealing) longer, never shorter.
	// Under sealed custody a grouped exchange is also archived only once its
	// group has closed, where an ordinary one is archived within the
	// segment age. The scenario lets the bucket end first, so both layouts
	// are archived, and past the same period, at each stage.
	// Six minutes: past the five-minute bucket, inside the ten-minute bound
	// after which pending custody is reported overdue.
	offset.Store(int64(6 * time.Minute))
	if grouped {
		env.WaitFor("the HTTP group to seal", 30*time.Second, func() bool {
			sealed := false
			if err := env.Store().View(func(tx *store.Tx) error {
				g, err := tx.EvidenceGroupFor(ids[0])
				sealed = g != nil && g.SealedAt != nil
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return sealed
		})
	}

	// Every exchange has its archived copy before anything expires, so the
	// custody events are complete and in a fixed order.
	env.WaitFor("archive commitment of every exchange", 30*time.Second, func() bool {
		for _, id := range ids {
			if custodyOf(t, reader, id).Archive.State != contract.ArchiveCommitted {
				return false
			}
		}
		return true
	})
	var scope contract.RetentionScope
	custodian.do("GET", "/v1/retention/scope?target=demo-web", nil).into(t, &scope)
	var plan contract.RetentionPlan
	custodian.do("POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: 3600, DerivedSeconds: 10800, Scope: scope}}).into(t, &plan)
	if plan.State != "applicable" {
		t.Fatalf("retention plan %+v", plan)
	}
	if r := custodian.do("PUT", "/v1/retention/policies/demo-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "differential"}); r.Status != 200 {
		t.Fatalf("apply retention: %d %s", r.Status, r.Body)
	}
	record("hold", defender.do("POST", "/v1/holds", contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{held}, Reason: "differential hold", IdempotencyKey: "differential-hold-1"}))

	observe := func(stage string) {
		t.Helper()
		record(stage+": observations", reader.do("POST", "/v1/observations/query", contract.ObservationQuery{Target: "demo-web", Limit: 50}))
		record(stage+": features", reader.do("POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: ids}))
		for i, id := range ids {
			name := fmt.Sprintf("%s: exchange %d ", stage, i)
			record(name+"observation", reader.do("GET", "/v1/observations/"+id, nil))
			before := time.Now()
			custody := record(name+"custody", reader.do("GET", "/v1/evidence/"+id+"/custody", nil))
			if custody.Status == 200 {
				checkPendingSeconds(t, name+"custody", custody.Body, before, time.Now())
			}
			access := record(name+"raw access", reader.do("POST", "/v1/evidence/"+id+"/access", contract.RawAccessRequest{Reason: "differential " + stage}))
			if access.Status == 200 {
				var raw contract.RawEvidence
				access.into(t, &raw)
				for _, b := range raw.BodyURLs {
					tr.add(bodyEntry(t, name+"body "+b.Part, reader.do("GET", b.Path, nil), b.Size))
				}
				if raw.Record.HTTP != nil && raw.Record.HTTP.RequestID != "" {
					record(name+"transaction", reader.do("GET", "/v1/transactions/"+raw.Record.HTTP.RequestID+"?target=demo-web", nil))
				}
			} else {
				// An expired record's bodies answer with an error, not bytes.
				record(name+"request body of an unreadable record", reader.do("GET", "/v1/evidence/"+id+"/body/request_body", nil))
			}
		}
	}
	observe("fresh")

	offset.Store(int64(2 * time.Hour))
	env.WaitFor("raw expiry of the unheld exchanges", 60*time.Second, func() bool {
		for _, id := range ids[1:] {
			if reader.do("POST", "/v1/evidence/"+id+"/access", contract.RawAccessRequest{Reason: "wait"}).code() != contract.ErrEvidenceExpired {
				return false
			}
		}
		return true
	})
	observe("after the raw period")

	offset.Store(int64(4 * time.Hour))
	env.WaitFor("derived expiry of the unheld exchanges", 60*time.Second, func() bool {
		for _, id := range ids[1:] {
			if reader.do("GET", "/v1/observations/"+id, nil).code() != contract.ErrEvidenceExpired {
				return false
			}
		}
		return true
	})
	observe("after the derived period")
	if r := reader.do("GET", "/v1/observations/"+held, nil); r.Status != 200 {
		t.Fatalf("the held exchange's projection after the derived period: %d %s", r.Status, r.Body)
	}
	_ = gone
	// The status counts deletion intents by state. The two layouts differ
	// here in one documented way: a held exchange of a group is kept as its
	// own protected archive copy, so once the group's other members have
	// expired the group's archive segment has nothing left to keep and is
	// deleted, by a deletion intent of kind "segment". In the ordinary
	// layout the held exchange is still in the shared segment, which stays,
	// so there is no such intent. Depending on when the status is read, that
	// one intent is absent, in flight ("dispatched") or finished ("done"),
	// which made this comparison fail in about one run in twenty. Record
	// expiry is what the layouts must agree on: wait until no intent is in
	// flight, check the segment intents on their own, and compare the status
	// without them.
	env.WaitFor("no deletion intent planned or in flight", 30*time.Second, func() bool {
		var pol contract.RetentionPolicy
		r := custodian.do("GET", "/v1/retention/policies/demo-web", nil)
		return r.Status == 200 && json.Unmarshal(r.Body, &pol) == nil && pol.Status.Planned == 0 && pol.Status.Dispatched == 0
	})
	statusReply := custodian.do("GET", "/v1/retention/policies/demo-web", nil)
	segmentsDone, segmentsOther := 0, 0
	if err := env.Store().View(func(tx *store.Tx) error {
		return tx.ForEach("deletion_intents", "", "", func(_ string, raw []byte) error {
			var in struct{ Kind, State string }
			if err := json.Unmarshal(raw, &in); err != nil {
				return err
			}
			if in.Kind == "segment" {
				if in.State == contract.IntentDone {
					segmentsDone++
				} else {
					segmentsOther++
				}
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if segmentsOther != 0 || segmentsDone > 1 || !grouped && segmentsDone != 0 {
		t.Fatalf("archive segment deletions: %d done, %d in another state (grouped layout %v)", segmentsDone, segmentsOther, grouped)
	}
	var statusDoc map[string]any
	if err := json.Unmarshal(statusReply.Body, &statusDoc); err != nil {
		t.Fatal(err)
	}
	counts, _ := statusDoc["status"].(map[string]any)
	done, ok := counts["done"].(float64)
	if !ok || int(done) < segmentsDone {
		t.Fatalf("retention status %s with %d finished segment deletions", statusReply.Body, segmentsDone)
	}
	counts["done"] = done - float64(segmentsDone)
	adjusted, err := json.Marshal(statusDoc)
	if err != nil {
		t.Fatal(err)
	}
	statusReply.Body = adjusted
	record("retention policy status", statusReply)
	for _, types := range []string{"observation.recorded", "custody.changed"} {
		_, r := readEvents(reader, "", "&types="+types)
		record("events "+types, r)
	}
	// Whatever a client reads without naming types: no event type that
	// ordinary HTTP expiry does not produce may appear.
	_, all := readEvents(reader, "", "&limit=500")
	record("events, default types", all)
	// The one intended difference in what a client sees. Under sealed
	// custody a protected exchange is copied out of its group before the
	// group's raw data goes, and that copy is re-archived on its own: its
	// custody gains a revision ("isolated protected archive copy") with a
	// new segment, announced by one more custody.changed event. An ordinary
	// held record is not touched. The difference is asserted here, exactly,
	// and then taken out of both transcripts so everything else is compared.
	isolated := scrubProtectedCopy(tr, held)
	wantRevisions, wantEvents := 0, 0
	if grouped && layoutSealedRuntime() {
		// One revision in each of the two later custody reads of the held
		// exchange; one event in each of the two event reads that carry it.
		wantRevisions, wantEvents = 2, 2
	}
	if isolated.revisions != wantRevisions || isolated.events != wantEvents {
		t.Fatalf("protected-copy difference: %d custody revisions and %d events, want %d and %d", isolated.revisions, isolated.events, wantRevisions, wantEvents)
	}
	tr.finish(t)
	return tr
}

const isolatedCopyReason = "isolated protected archive copy"

type protectedCopyDifference struct{ revisions, events int }

// scrubProtectedCopy removes the protected-copy revision and event from a
// transcript and counts them. Because the extra event shifts every later
// journal position, positions (sequence, event id, head, cursor) are dropped
// from the event reads of this scenario on both sides; the order of events
// is still compared. The held exchange's archive location after its copy is
// dropped from its custody documents for the same reason.
func scrubProtectedCopy(tr *layoutTranscript, held string) protectedCopyDifference {
	var d protectedCopyDifference
	for i := range tr.raw {
		entry, ok := tr.raw[i].decoded.(map[string]any)
		if !ok {
			continue
		}
		body, ok := entry["body"].(map[string]any)
		if !ok {
			continue
		}
		if events, ok := body["events"].([]any); ok {
			kept := events[:0:0]
			for _, e := range events {
				ev, _ := e.(map[string]any)
				data, _ := ev["data"].(map[string]any)
				if data != nil && data["reason"] == isolatedCopyReason && data["evidence_id"] == held {
					d.events++
					continue
				}
				delete(ev, "sequence")
				delete(ev, "event_id")
				kept = append(kept, e)
			}
			body["events"] = kept
			delete(body, "head_sequence")
			delete(body, "next_cursor")
			continue
		}
		if body["evidence_id"] != held {
			continue
		}
		history, ok := body["history"].([]any)
		if !ok {
			continue
		}
		kept := history[:0:0]
		for _, h := range history {
			rev, _ := h.(map[string]any)
			if rev != nil && rev["reason"] == isolatedCopyReason {
				d.revisions++
				continue
			}
			kept = append(kept, h)
		}
		body["history"] = kept
		if archive, ok := body["archive"].(map[string]any); ok {
			// Where the held exchange's archived copy is: its own segment
			// after the copy, the shared one otherwise.
			delete(archive, "segment_id")
			delete(archive, "object_version_id")
			delete(archive, "committed_at")
		}
	}
	return d
}

// postLayoutRequest sends one scenario request ("POST=<body> <path>" posts
// exactly that body).
func postLayoutRequest(t *testing.T, env *testenv.Env, p string) {
	t.Helper()
	if len(p) > 5 && p[:5] == "POST=" {
		for i := 5; i < len(p); i++ {
			if p[i] == ' ' {
				resp, err := httpClient.Post(env.GatewayURL()+p[i+1:], "application/json", strings.NewReader(p[5:i]))
				if err != nil {
					t.Fatal(err)
				}
				// Read to the end so the connection always returns to the
				// pool: the next request then reuses it in both runs, and
				// the recorded connections compare equal.
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return
			}
		}
	}
	traffic(t, env, p)
}

func TestHTTPLayoutDifferentialExpiry(t *testing.T) {
	first := layoutExpiryScenario(t, false)
	second := layoutExpiryScenario(t, os.Getenv("SENTRY_E11_GROUPED_HTTP") == "1")
	if out := os.Getenv("SENTRY_E11_DIFFERENTIAL_OUT"); out != "" {
		writeLayoutTranscript(t, out, first)
		writeLayoutTranscript(t, out+".second", second)
	}
	compareLayoutTranscripts(t, first, second)
}
