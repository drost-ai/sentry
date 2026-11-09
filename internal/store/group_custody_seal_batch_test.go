package store

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestCustodySealBatchBoundsTotalPagesAndPublishesEveryRoot(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	cfg.MaxRecords = 100000
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	commitSensor(t, s, 1) // enroll once; remaining fixture uses real batched admission
	admit := func(first, last uint64) {
		t.Helper()
		for seq := first; seq <= last; {
			var records []*contract.SensorRecord
			for len(records) < 64 && seq <= last {
				records = append(records, layoutSensorRecord(seq))
				seq++
			}
			out, err := s.CommitSensorRecords(layoutSensor, records, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range out {
				if r.Err != nil {
					t.Fatal(r.Err)
				}
			}
		}
	}
	closeGroups := func() {
		t.Helper()
		now = now.Add(2 * time.Second)
		for range 2 {
			if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
				t.Fatal(err)
			}
		}
	}
	admit(2, 1025)
	closeGroups()
	admit(1026, 2050)
	closeGroups()
	var groups []string
	if err := s.View(func(tx *Tx) error {
		for _, seq := range []uint64{1, 1026} {
			g, err := tx.EvidenceGroupFor(layoutSensorRecord(seq).Identity.EvidenceID())
			if err != nil {
				return err
			}
			if g.Count != 1025 {
				t.Fatal("fixture must have five pages in EACH group", g.Count)
			}
			groups = append(groups, g.ID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := s.commits.Load()
	if err := s.SealGroupsCustody(context.Background(), groups); err != nil {
		t.Fatal(err)
	}
	// Five + five pages catches an accidental eight-pages-PER-GROUP loop;
	// nine + one would use two transactions even with that broken bound.
	if commits := s.commits.Load() - before; commits != 2 {
		t.Fatal("ten pages must pay two total-eight-page transactions", commits)
	}
	if err := s.View(func(tx *Tx) error {
		for _, id := range groups {
			h, err := tx.GroupCustodySeal(id)
			if err != nil {
				return err
			}
			members, err := tx.GroupCustodyMembers(id, h.Count, h.Count)
			if err != nil {
				return err
			}
			if len(members) != 1 || members[0].Ordinal != h.Count {
				t.Fatal("incomplete root visible", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before = s.commits.Load()
	if err := s.SealGroupsCustody(context.Background(), groups); err != nil {
		t.Fatal(err)
	}
	if s.commits.Load() != before {
		t.Fatal("retry rewrote already authenticated roots")
	}
}
