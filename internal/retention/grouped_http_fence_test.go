package retention_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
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
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	bodies := map[string][]byte{}
	var grouped []string
	for i := range 3 {
		body := []byte(fmt.Sprintf("grouped body %d", i))
		id := e.commitComposed(fmt.Sprintf("/api/items/%d", i), body)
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
	ordinary := e.commitComposed("/api/items/after", []byte("ordinary body"))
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

// The fence is what prevents the retirement, not some other unmet condition.
// The group is sealed, its custody is complete, no consumer holds it and it
// is far past its raw period. With the fence, nothing retires. With the fence
// bypassed (a qualification hook), the same call on the same state performs
// a real raw retirement. That is exactly the loss the fence prevents: the
// members' envelopes are gone while their ordinary projections and bodies
// would be left behind without a lifecycle.
func TestHTTPRetirementFenceIsWhatPreventsRetirement(t *testing.T) {
	e := newEnv(t)
	bypass := false
	e.groupedHTTP = true
	e.storeFaults = &store.Faults{BypassHTTPRetirementFence: func(string) bool { return bypass }}
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 120, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, 2*time.Minute))
	var ids []string
	for i := range 3 {
		ids = append(ids, e.commitComposed(fmt.Sprintf("/api/items/%d", i), []byte(fmt.Sprintf("body %d", i))))
	}
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil || g == nil || g.Kind != store.GroupKindHTTP {
			t.Fatalf("fixture: not an HTTP group: %+v %v", g, err)
		}
		group = g.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	lease, err := work.Acquire(e.st, "group-retention", "group-fence-proof", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		e.archiveAll()
		e.advance(10 * time.Minute)
		for range 4 {
			if _, err := e.ret.GroupStep(ctx, lease, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	retire := func() (out store.GroupRetirement, g *store.EvidenceGroup) {
		t.Helper()
		if err := e.st.Update(func(tx *store.Tx) error {
			var err error
			if out, err = tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil }); err != nil {
				return err
			}
			g, err = tx.EvidenceGroup(group)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out, g
	}
	out, g := retire()
	if g == nil || !g.Closed || g.SealedAt == nil || g.PendingCustody != 0 || !e.now().After(g.SealedAt.Add(time.Duration(cfg.RawSeconds)*time.Second)) {
		t.Fatalf("fixture: every other retirement condition must be met: %+v", g)
	}
	if out.Deferred != store.DeferredHTTPLayoutIncomplete || out.Raw != 0 || g.RawRetiredAt != nil {
		t.Fatalf("the fence did not hold a group that is otherwise due: %+v", out)
	}
	for _, id := range ids {
		if _, _, err := e.st.RawRecord(id); err != nil {
			t.Fatalf("raw record of %s behind the fence: %v", id, err)
		}
	}
	bypass = true
	out, g = retire()
	if out.Deferred != "" && out.Raw == 0 {
		t.Fatalf("without the fence another condition still deferred the group (%q): the fixture does not prove the fence is what prevents retirement", out.Deferred)
	}
	if out.Raw != uint64(len(ids)) || g == nil || g.RawRetiredAt == nil {
		t.Fatalf("without the fence the due group must actually retire its raw data: %+v retired at %v", out, g.RawRetiredAt)
	}
	t.Logf("with the fence bypassed the same call retired the raw data of %d members; their ordinary observations and bodies were left without a lifecycle", out.Raw)
}

// commitComposed commits a record with its body in one transaction, as the
// inline commit composition does. Only such a record can take its body rows
// into an HTTP group.
func (e *env) commitComposed(uri string, body []byte) string {
	e.t.Helper()
	e.seq++
	rec := record(e.binding, e.epoch, e.seq, e.now(), uri, body)
	res, err := e.st.CommitRecordsWithInline(e.binding, []*contract.ProducerRecord{rec},
		[]store.InlineBlob{{Epoch: e.epoch, Seq: e.seq, Part: contract.PartRequestBody, SHA256: sum(body), Data: body}}, []int{0}, e.ing.Project)
	if err != nil || len(res) != 1 || res[0].Err != nil {
		e.t.Fatalf("composed commit: %v %+v", err, res)
	}
	return res[0].Receipt.EvidenceID
}

// A body staged before its record's commit, or held as a file, keeps the
// whole record on the ordinary path even with admission on: its blob rows
// already exist as ordinary rows.
func TestRecordWithAnEarlierStagedBodyStaysOrdinary(t *testing.T) {
	e := newEnv(t)
	e.groupedHTTP = true
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	composed := e.commitComposed("/api/items/composed", []byte("composed body"))
	stagedEarlier := e.commitInline("/api/items/staged", []byte("catalog body staged in an earlier transaction"))
	fileBacked := e.commit("/api/items/file", bytes.Repeat([]byte("file body "), store.CatalogBodyMax/8))
	if err := e.st.View(func(tx *store.Tx) error {
		for id, want := range map[string]bool{composed: true, stagedEarlier: false, fileBacked: false} {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			if (g != nil) != want {
				t.Fatalf("%s grouped %v, want %v", id, g != nil, want)
			}
			blobs, err := tx.BlobRowGroups(id)
			if err != nil {
				return err
			}
			for part, where := range blobs {
				if want && where != [3]string{g.DerivedID(), g.RawID(), g.DerivedID()} {
					t.Fatalf("composed record: blob rows of %s in %q", part, where)
				}
				if !want && where != [3]string{} {
					t.Fatalf("an ordinary record has blob rows of %s in a group: %q", part, where)
				}
			}
			if len(blobs) != 1 {
				t.Fatalf("%s: %d body parts", id, len(blobs))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{composed: "composed body", stagedEarlier: "catalog body staged in an earlier transaction"} {
		r, err := e.st.OpenBody(id, contract.PartRequestBody)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || string(got) != want {
			t.Fatalf("body of %s: %q %v", id, got, err)
		}
	}
}

// Backup does not understand HTTP groups (it reads HTTP rows and blob
// digests from their ordinary locations only), so on a catalog marked as one
// that may hold them it must refuse, not write an incomplete copy that looks
// complete. The refusal follows the durable marker: it holds with admission
// off, and it leaves nothing behind. An unmarked catalog is unaffected.
func TestBackupIsRefusedOnACatalogThatMayHoldHTTPGroups(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.commitComposed("/api/items/before", []byte("ordinary body"))
	backup := func(name string) error {
		dir := filepath.Join(t.TempDir(), name)
		_, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st}, dir)
		if err != nil {
			if entries, statErr := os.ReadDir(dir); statErr == nil && len(entries) > 0 {
				t.Fatalf("a refused backup left %d entries behind", len(entries))
			}
		}
		return err
	}
	if err := backup("unmarked"); err != nil {
		t.Fatal("backup of a catalog that never enabled the prototype:", err)
	}
	e.groupedHTTP = true
	e.reopen()
	// Marked at open, before any HTTP group exists.
	if err := backup("marked-empty"); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("backup of a marked catalog without groups:", err)
	}
	e.commitComposed("/api/items/grouped", []byte("grouped body"))
	if err := backup("marked"); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("backup of a catalog holding an HTTP group:", err)
	}
	e.groupedHTTP = false
	e.reopen()
	if err := backup("admission-off"); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("backup after reopening with admission off:", err)
	}
	if err := e.st.Snapshot(ctx, func(*store.Tx, catalog.Tx, []string) error {
		t.Fatal("a snapshot of a marked catalog reached its reader")
		return nil
	}); !errors.Is(err, store.ErrHTTPGroupsUnsupported) {
		t.Fatal("snapshot after reopening with admission off:", err)
	}
}
