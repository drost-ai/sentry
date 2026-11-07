package archive_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestIndexedAssignmentBoundsRecordsBeforePublishingNextCursor(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256})
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}); err != nil {
		t.Fatal(err)
	}
	ids := sensorArchiveRecords(t, e, 1024)
	e.advance(2 * time.Second)
	stop := errors.New("stop before the second assignment transaction")
	var scans int
	e.ar.Faults = &archive.Faults{
		AfterIndexedScan: func() error {
			scans++
			if scans == 2 {
				return stop
			}
			return nil
		},
		AfterSeal: func() error { return errors.New("keep the assigned segment pending for inspection") },
	}
	if err := e.step(e.lease("bounded-assignment")); !errors.Is(err, stop) {
		t.Fatal("second assignment boundary not exercised", err)
	}
	var assigned int
	if err := e.st.View(func(tx *store.Tx) error {
		archive.PrefetchCustody(tx, ids)
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c != nil && c.SegmentID != "" {
				assigned++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if assigned != 256 {
		t.Fatalf("one assignment transaction published %d records, want256", assigned)
	}
	// A failed second page must not advance the durable cursor. A new
	// process resumes every member, including the first unconsumed key.
	e.reopen()
	lease := e.lease("restarted-assignment")
	for range 8 {
		if err := e.step(lease); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		archive.PrefetchCustody(tx, ids)
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchiveCommitted || c.VersionID == "" {
				t.Fatal("assignment cursor lost a member", id, c)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
