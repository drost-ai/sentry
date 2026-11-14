package retention_test

import (
	"fmt"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

// Queries by time must return one ordered sequence whatever mixture of
// ordinary and grouped exchanges the catalog holds: ordinary records from
// before the catalog was marked, grouped ones, ordinary ones admitted after
// admission was switched off again, records with equal timestamps on both
// sides, and several HTTP groups. Paging must neither skip nor repeat, with
// admission on and after reopening with it off.
func TestObservationQueriesAcrossOrdinaryAndGroupedExchanges(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 3600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 600, DerivedSeconds: 600, JournalSeconds: 3600, HistorySeconds: 3600, Slots: 128, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	type admitted struct {
		id      string
		at      time.Time
		grouped bool
	}
	var all []admitted
	admit := func(n int, step time.Duration) {
		t.Helper()
		for range n {
			at := e.now()
			id := e.commitComposed(fmt.Sprintf("/api/items/%d", len(all)), []byte(fmt.Sprintf("body %d", len(all))))
			all = append(all, admitted{id: id, at: at, grouped: e.groupedHTTP})
			e.advance(step)
		}
	}
	mode := func(grouped bool) {
		t.Helper()
		e.groupedHTTP = grouped
		e.reopen()
	}
	admit(3, time.Second)       // ordinary, catalog not yet marked
	mode(true)                  //
	admit(3, time.Second)       // first HTTP group
	admit(2, 0)                 // equal timestamps inside a group
	mode(false)                 //
	admit(2, 0)                 // ordinary, same timestamp as the two before
	e.advance(time.Second)      //
	admit(2, time.Second)       // ordinary after admission was switched off
	mode(true)                  //
	e.advance(12 * time.Second) // a new bucket: a second HTTP group
	admit(4, time.Second)       //
	e.advance(12 * time.Second) //
	admit(2, 0)                 // a third group, equal timestamps
	mode(false)                 //
	admit(1, time.Second)       // the newest record is ordinary

	groups := map[string]bool{}
	if err := e.st.View(func(tx *store.Tx) error {
		for i, a := range all {
			g, err := tx.EvidenceGroupFor(a.id)
			if err != nil {
				return err
			}
			if (g != nil) != a.grouped {
				t.Fatalf("fixture: record %d grouped %v, admitted with grouping %v", i, g != nil, a.grouped)
			}
			if g != nil {
				groups[g.ID] = true
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(groups) < 3 {
		t.Fatalf("fixture: %d HTTP groups, want at least three", len(groups))
	}
	// Expected order: observed_at, then evidence id (the index key order).
	want := make([]admitted, len(all))
	copy(want, all)
	sort.SliceStable(want, func(i, j int) bool {
		if !want[i].at.Equal(want[j].at) {
			return want[i].at.Before(want[j].at)
		}
		return want[i].id < want[j].id
	})
	wantIDs := func(keep func(admitted) bool) []string {
		var out []string
		for _, a := range want {
			if keep == nil || keep(a) {
				out = append(out, a.id)
			}
		}
		return out
	}
	page := func(q store.ObservationScan) []string {
		t.Helper()
		var got []string
		for range 100 {
			obs, next, _, err := e.st.QueryObservations(q)
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range obs {
				got = append(got, o.EvidenceID)
			}
			if next == "" {
				return got
			}
			q.After = next
		}
		t.Fatal("paging did not end")
		return nil
	}
	since, until := all[4].at, all[13].at
	check := func(when string) {
		t.Helper()
		for _, limit := range []int{1, 2, 3, 5, 100} {
			if got := page(store.ObservationScan{Target: e.binding.Target, Limit: limit, ScanLimit: 1000}); !slices.Equal(got, wantIDs(nil)) {
				t.Fatalf("%s, page size %d:\n got %v\nwant %v", when, limit, got, wantIDs(nil))
			}
			window := wantIDs(func(a admitted) bool { return !a.at.Before(since) && !a.at.After(until) })
			if got := page(store.ObservationScan{Target: e.binding.Target, Limit: limit, ScanLimit: 1000, Since: &since, Until: &until}); !slices.Equal(got, window) {
				t.Fatalf("%s, window, page size %d:\n got %v\nwant %v", when, limit, got, window)
			}
			// A scan limit smaller than the result still pages completely.
			if got := page(store.ObservationScan{Target: e.binding.Target, Limit: 100, ScanLimit: limit}); !slices.Equal(got, wantIDs(nil)) {
				t.Fatalf("%s, scan limit %d:\n got %v\nwant %v", when, limit, got, wantIDs(nil))
			}
		}
		// Another target sees nothing.
		if got := page(store.ObservationScan{Target: "other-target", Limit: 10, ScanLimit: 1000}); len(got) != 0 {
			t.Fatalf("%s: another target saw %v", when, got)
		}
		for _, a := range all {
			if o, found, err := e.st.Observation(a.id); err != nil || !found || !o.ObservedAt.Equal(a.at) {
				t.Fatalf("%s: observation %s by id: found %v at %v, want %v (%v)", when, a.id, found, o.ObservedAt, a.at, err)
			}
		}
	}
	check("admission off")
	mode(true)
	check("reopened with admission on")
	mode(false)
	check("reopened with admission off")
}

// One transaction never spans the two layouts: a record whose request ID
// already has a transaction row (an open stage published earlier, which is
// always ordinary) stays ordinary, together with its transaction row.
func TestRequestWithAnExistingTransactionStaysOrdinary(t *testing.T) {
	e := newEnv(t)
	e.groupedHTTP = true
	e.journal = store.JournalLimits{RetainSeconds: 3600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 600, DerivedSeconds: 600, JournalSeconds: 3600, HistorySeconds: 3600, Slots: 128, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	const staged, single = "rq_aaaaaaaaaaaaaaaaaaaaaaaaaa", "rq_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	where := func(id, requestID string) (grouped bool, txGroup string) {
		t.Helper()
		if err := e.st.View(func(tx *store.Tx) error {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			grouped = g != nil
			txGroup, err = tx.RowNativeGroup("transactions", e.binding.Target+"\x00"+requestID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return grouped, txGroup
	}
	commit := func(requestID, stage string) string {
		t.Helper()
		e.seq++
		rec := record(e.binding, e.epoch, e.seq, e.now(), "/api/items/1", nil)
		rec.Blobs = nil
		rec.HTTP.RequestID, rec.HTTP.StreamSeq, rec.HTTP.Stage = requestID, 1, stage
		rec.HTTP.Request.Body = rec.HTTP.Response.Body
		receipt, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
		if err != nil {
			t.Fatalf("commit %s stage %q: %v", requestID, stage, err)
		}
		return receipt.EvidenceID
	}
	// A single-record exchange with a request ID is grouped, row included.
	if grouped, txGroup := where(commit(single, ""), single); !grouped || txGroup == "" {
		t.Fatalf("fixture: a single-record exchange must be grouped with its transaction row: %v %q", grouped, txGroup)
	}
	// An open stage is ordinary; a later stage-less record for the same
	// request closes that transaction and must stay ordinary as well.
	if grouped, txGroup := where(commit(staged, "open"), staged); grouped || txGroup != "" {
		t.Fatalf("an open-stage record was grouped: %v %q", grouped, txGroup)
	}
	closing := commit(staged, "")
	if grouped, txGroup := where(closing, staged); grouped || txGroup != "" {
		t.Fatalf("a record closing an ordinary transaction went to a group: record grouped %v, transaction row in %q", grouped, txGroup)
	}
	entry, err := e.st.Transaction(e.binding.Target, staged)
	if err != nil || entry == nil || entry.FinalEvidenceID != closing {
		t.Fatalf("the ordinary transaction was not closed by its record: %+v %v", entry, err)
	}
}
