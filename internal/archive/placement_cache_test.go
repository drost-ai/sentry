package archive_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestPlacementCacheLearnsOnlyCommittedAssignmentAndRetiresAfterCommit(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, IndexedWork: true})
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}); err != nil {
		t.Fatal(err)
	}
	e.ar.EnablePlacementHintsExperiment()
	ids := sensorArchiveRecords(t, e, 32)
	pause := errors.New("pause after durable seal")
	e.ar.Faults = &archive.Faults{AfterSeal: func() error { return pause }}
	e.advance(2 * time.Second)
	lease := e.lease("placement-test")
	// Indexed work records the failure and schedules its retry; Step itself
	// continues other work. Confirm the durable sealed state directly.
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	sealed := 0
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("archive_segments", "", "", func(_ string, raw []byte) error {
			var seg archive.Segment
			if err := json.Unmarshal(raw, &seg); err != nil {
				return err
			}
			if seg.State == archive.StateSealed {
				sealed++
			}
			return nil
		})
	}); err != nil || sealed != 1 {
		t.Fatal("seal fault not retained", sealed, err)
	}
	info := e.ar.PlacementHintsInfo()
	if info["records"].(int) != len(ids) || info["hits"].(uint64) == 0 {
		t.Fatal("verified assignment not reused", info)
	}
	e.ar.Faults = nil
	e.advance(3 * time.Second)
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchiveCommitted {
				t.Error("false/missing commitment", id)
			}
		}
		return tx.ValidateJournalAccounting()
	}); err != nil {
		t.Fatal(err)
	}
	info = e.ar.PlacementHintsInfo()
	if info["records"].(int) != 0 || info["segments"].(int) != 0 {
		t.Fatal("completed placement metadata retained", info)
	}
}
