package retention_test

import (
	"bytes"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// The grouped HTTP layout is incomplete: only the record, its envelope and
// its custody rows are in the group. Until HTTP retirement and exception
// copying exist, nothing may retire such a group or any row of its members,
// however long the catalog runs, and whether or not admission is still on.
func TestIncompleteGroupedHTTPLayoutIsNeverRetired(t *testing.T) {
	e := newEnv(t)
	e.groupedHTTP = true
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	bodies := map[string][]byte{}
	var grouped []string
	for i := range 3 {
		body := []byte(fmt.Sprintf("grouped body %d", i))
		id := e.commitInline(fmt.Sprintf("/api/items/%d", i), body)
		bodies[id] = body
		grouped = append(grouped, id)
	}
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range grouped {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			if g == nil || g.Kind != store.GroupKindHTTP {
				t.Fatalf("fixture: %s was not admitted to an HTTP group: %+v", id, g)
			}
			group = g.ID
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	intact := func(when string) {
		t.Helper()
		for _, id := range grouped {
			if _, found, err := e.st.Observation(id); err != nil || !found {
				t.Fatalf("%s: observation of %s: found %v, %v", when, id, found, err)
			}
			if _, _, err := e.st.RawRecord(id); err != nil {
				t.Fatalf("%s: raw record of %s: %v", when, id, err)
			}
			r, err := e.st.OpenBody(id, contract.PartRequestBody)
			if err != nil {
				t.Fatalf("%s: body of %s: %v", when, id, err)
			}
			got, err := io.ReadAll(r)
			r.Close()
			if err != nil || !bytes.Equal(got, bodies[id]) {
				t.Fatalf("%s: body of %s changed: %q %v", when, id, got, err)
			}
			if err := e.st.View(func(tx *store.Tx) error {
				if tomb, err := tx.RecordTombstone(id); err != nil || tomb != nil {
					t.Fatalf("%s: %s has a tombstone: %+v %v", when, id, tomb, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Every maintenance path, far beyond both periods, repeatedly.
	maintain := func(when string) {
		t.Helper()
		lease, err := work.Acquire(e.st, "group-retention", "group-fence-test", 365*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for range 4 {
			e.archiveAll()
			e.advance(10 * time.Minute)
			e.run()
			for range 4 {
				if _, err := e.ret.GroupStep(ctx, lease, ""); err != nil {
					t.Fatalf("%s: group step: %v", when, err)
				}
			}
			if err := e.st.Update(func(tx *store.Tx) error {
				for _, retire := range []func() (store.GroupRetirement, error){
					func() (store.GroupRetirement, error) {
						return tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
					},
					func() (store.GroupRetirement, error) {
						return tx.RetireEvidenceGroupForPolicy(group, 1, 1, func(*store.Tx) error { return nil })
					},
				} {
					out, err := retire()
					if err != nil {
						return err
					}
					if out.Deferred != store.DeferredHTTPLayoutIncomplete || out.Raw != 0 || out.Derived != 0 {
						t.Fatalf("%s: an HTTP group was not fenced from retirement: %+v", when, out)
					}
				}
				g, err := tx.EvidenceGroup(group)
				if err != nil {
					return err
				}
				if g == nil || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
					t.Fatalf("%s: the HTTP group was retired: %+v", when, g)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			intact(when)
		}
		// The group is closed, sealed and past both periods: only the
		// fence stands between it and retirement.
		if err := e.st.View(func(tx *store.Tx) error {
			g, err := tx.EvidenceGroup(group)
			if err != nil {
				return err
			}
			if g == nil || !g.Closed || g.SealedAt == nil || !e.now().After(g.SealedAt.Add(2*time.Minute)) {
				t.Fatalf("%s: fixture: the group must be sealed and overdue: closed %v sealed %v pending custody %d now %v", when, g.Closed, g.SealedAt, g.PendingCustody, e.now())
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	maintain("admission on")

	// Turning admission off does not remove the groups already stored.
	e.groupedHTTP = false
	e.reopen()
	maintain("reopened with admission off")
	ordinary := e.commitInline("/api/items/after", []byte("ordinary body"))
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ordinary)
		if err != nil || g != nil {
			t.Fatalf("a record admitted with the switch off went to a group: %+v %v", g, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The ordinary record still expires under the same maintenance, so the
	// fence is not a side effect of retention being idle.
	maintain("ordinary records still expire")
	if err := e.st.View(func(tx *store.Tx) error {
		tomb, err := tx.RecordTombstone(ordinary)
		if err != nil || tomb == nil || tomb.DerivedExpiredAt == nil {
			t.Fatalf("the ordinary record did not expire while the fence held: %+v %v", tomb, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
