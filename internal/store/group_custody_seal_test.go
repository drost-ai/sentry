package store

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func sealedMembershipFixture(t *testing.T, count int) (*Store, string, []string) {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	cfg.MaxRecords = max(1000, count+1)
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 1; i <= count; i++ {
		ids = append(ids, commitSensor(t, s, uint64(i)))
	}
	var id string
	if err := s.View(func(tx *Tx) error {
		var row recordEntry
		_, err := tx.readRecordEntry(ids[0], &row)
		id = row.Group
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	return s, id, ids
}
func TestCustodySealCompleteMembershipAndBoundedStages(t *testing.T) {
	s, id, ids := sealedMembershipFixture(t, 257)
	p, err := s.prepareGroupCustodySeal(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.pages) != 2 {
		t.Fatal("wrong complete pages", len(p.pages))
	}
	if err := s.View(func(tx *Tx) error {
		_, err := tx.GroupCustodySeal(id)
		if !errors.Is(err, ErrIntegrity) {
			t.Fatal("missing seal accepted", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	abort := errors.New("abort staged write")
	if err := s.Update(func(tx *Tx) error {
		if _, err := tx.stageCustodySeal(p); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.activateCustodySeal(p) }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("uncommitted stage activated", err)
	}
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal("retry", err)
	}
	if err := s.View(func(tx *Tx) error {
		members, err := tx.GroupCustodyMembers(id, 250, 257)
		if err != nil {
			return err
		}
		if len(members) != 8 {
			t.Fatal("missing members")
		}
		for i, m := range members {
			if m.EvidenceID != ids[i+249] || m.Ordinal != uint64(i+250) {
				t.Fatal("wrong exact membership", m)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func TestCustodySealRejectsChangedValuesAndOverlay(t *testing.T) {
	s, id, ids := sealedMembershipFixture(t, 3)
	p, err := s.prepareGroupCustodySeal(id)
	if err != nil {
		t.Fatal(err)
	}
	abort := errors.New("rollback")
	if err := s.Update(func(tx *Tx) error {
		var row recordEntry
		_, err := tx.readRecordEntry(ids[0], &row)
		if err != nil {
			return err
		}
		row.Kind = "wrong"
		if err := tx.Put(bucketRecords, ids[0], row); err != nil {
			return err
		}
		if _, err := tx.stageCustodySeal(p); !errors.Is(err, catalog.ErrGroupChanged) {
			t.Fatal("overlay was certified", err)
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		raw, err := native.GetGroup(id+"_d", bucketRecords, []byte(ids[0]))
		if err != nil {
			return err
		}
		var row recordEntry
		if err := json.Unmarshal(raw, &row); err != nil {
			return err
		}
		row.Kind = "wrong"
		raw, _ = json.Marshal(row)
		return native.PutGroup(id+"_d", bucketRecords, []byte(ids[0]), raw)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { _, err := tx.stageCustodySeal(p); return err }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("stale record values certified", err)
	}
	if _, err := s.prepareGroupCustodySeal(id); !errors.Is(err, ErrIntegrity) {
		t.Fatal("corrupt header reauthenticated", err)
	}
}
func TestCustodySealRejectsOrdinalHoleAndPageCorruption(t *testing.T) {
	s, id, ids := sealedMembershipFixture(t, 3)
	if err := s.Update(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return native.DeleteGroupKey(id+"_d", bucketRecords, []byte(ids[1]))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.prepareGroupCustodySeal(id); !errors.Is(err, ErrIntegrity) {
		t.Fatal("ordinal hole accepted", err)
	}
	s2, id2, _ := sealedMembershipFixture(t, 3)
	if err := s2.SealGroupCustody(context.Background(), id2); err != nil {
		t.Fatal(err)
	}
	if err := s2.Update(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(id2)
		if err != nil {
			return err
		}
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return native.PutGroup(id2+"_d", custodyMemberPages, []byte(pageKey(h.MAC, 0)), []byte("[]"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s2.View(func(tx *Tx) error { _, err := tx.GroupCustodyMembers(id2, 1, 1); return err }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("altered page accepted", err)
	}
}

func TestCustodySealNinePagesSurviveInterruptedBoundedStages(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	cfg.MaxRecords = 5000
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	first := commitSensor(t, s, 1)
	for start := 2; start <= 2049; start += 64 {
		var recs []*contract.SensorRecord
		for n := start; n < min(start+64, 2050); n++ {
			recs = append(recs, layoutSensorRecord(uint64(n)))
		}
		out, err := s.CommitSensorRecords(layoutSensor, recs, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range out {
			if r.Err != nil {
				t.Fatal(r.Err)
			}
		}
	}
	var id string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(first)
		if err != nil {
			return err
		}
		id = g.ID
		if g.Count != 2049 {
			t.Fatal("wrong fixture count", g.Count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.prepareGroupCustodySeal(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.pages) != 9 {
		t.Fatal("wrong page boundary", len(p.pages))
	}
	cost, err := s.UpdateCost(func(tx *Tx) error {
		done, err := tx.stageCustodySeal(p)
		if done {
			t.Fatal("first stage exceeded eight pages")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if cost.Writes != 9 {
		t.Fatal("first stage did not write exactly8pages+progress", cost)
	}
	t.Logf("first_stage_held=%s first_stage_keys=%d", cost.Hold, cost.Writes)
	if err := s.Update(func(tx *Tx) error { return tx.activateCustodySeal(p) }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("incomplete root activated", err)
	}
	abort := errors.New("interrupt second stage")
	if err := s.Update(func(tx *Tx) error {
		done, err := tx.stageCustodySeal(p)
		if err != nil {
			return err
		}
		if !done {
			t.Fatal("last stage not ready")
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.activateCustodySeal(p) }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("rolled-back final page activated", err)
	}
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal("resumed seal", err)
	}
	if err := s.View(func(tx *Tx) error {
		m, err := tx.GroupCustodyMembers(id, 2049, 2049)
		if err != nil {
			return err
		}
		if len(m) != 1 || m[0].Ordinal != 2049 {
			t.Fatal("last page missing")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
