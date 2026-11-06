package store

import (
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func testGroupRetention() GroupRetention {
	return GroupRetention{JournalSeconds: 10, HistorySeconds: 10, BucketSeconds: 1, RawSeconds: 2, DerivedSeconds: 3, Slots: 64, MaxRecords: 100, MaxSources: 4, MaxProtectedRecords: 32, MaxProtectedBytes: 4 << 20}
}
func TestSensorAdmissionGroupsSealWithoutLateJoins(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id1 := commitSensor(t, s, 1)
	id2 := commitSensor(t, s, 2)
	var first string
	if err := s.View(func(tx *Tx) error {
		var row recordEntry
		_, err := tx.readRecordEntry(id1, &row)
		first = row.Group
		if first == "" {
			t.Fatal("ungrouped sensor")
		}
		g, err := tx.EvidenceGroup(first)
		if err != nil {
			return err
		}
		if g.Count != 2 || len(g.Sources) != 1 || g.Sources[sourceBoundsKey(row.Identity)].Count != 2 {
			t.Fatalf("bad summary %+v", g)
		}
		n, _ := tx.nativeGroups()
		if v, err := n.GetGroup(g.RawID(), bucketEnvelopes, []byte(id1)); err != nil || len(v) == 0 {
			t.Fatal("raw placement", err)
		}
		if v, err := tx.btx.Get(bucketRecords, []byte(id1)); err != nil || v != nil {
			t.Fatal("record escaped physical group", err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	id3 := commitSensor(t, s, 3)
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(first)
		if err != nil {
			return err
		}
		if !g.Closed || g.Count != 2 {
			t.Fatal("old group not immutable", g)
		}
		var row recordEntry
		_, err = tx.readRecordEntry(id3, &row)
		if row.Group == first {
			t.Fatal("late join")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	results, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(1)}, nil)
	if err != nil || len(results) != 1 || !results[0].Receipt.Duplicate {
		t.Fatal("duplicate receipt", results, err)
	}
	if string(envelopeOf(t, s, id1)) == "" || string(envelopeOf(t, s, id2)) == "" {
		t.Fatal("capture lost")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close()
	if s.GroupRetention() == nil {
		t.Fatal("restart silently disabled grouping")
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(first)
		if err != nil {
			return err
		}
		if g.Count != 2 {
			t.Fatal("duplicate refreshed membership")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func TestSensorGroupRejectedBatchMemberRollsBackMembership(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	hook := func(tx *Tx, rec *contract.SensorRecord, id string, obs *contract.SensorObservation) error {
		return contract.Errorf(contract.ErrInvalidRequest, "reject after allocating group")
	}
	results, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(2)}, []SensorHook{hook})
	if err != nil || results[0].Err == nil {
		t.Fatal(results, err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		if g.Count != 1 {
			t.Fatalf("rejected member counted %+v", g)
		}
		var groups []catalog.GroupState
		native, _ := tx.nativeGroups()
		groups, err = native.Groups(true)
		if len(groups) != 3 {
			t.Fatal("rejected group leaked", groups)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGroupRetirementExtractsOwnersAndFencesReplay(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2), commitSensor(t, s, 3)}
	var gid string
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		gid = g.ID
		if err := tx.ProtectGroupEvidence(ids[1], "hold", "owner-a", true); err != nil {
			return err
		}
		if err := tx.ProtectGroupEvidence(ids[1], "preservation", "owner-b", true); err != nil {
			return err
		}
		if err := tx.ProtectGroupEvidence(ids[2], "incident", "citation", false); err != nil {
			return err
		}
		return tx.ReleaseGroupEvidence(ids[1], "hold", "owner-a")
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	// Settlement names only already committed identities and is durable before
	// removing their ID mappings. It is independent of wall-clock expiry.
	req := settlement(3, "group-settle", s.Incarnation())
	req.Epoch = layoutEpoch
	if _, err := s.Settle(layoutSensor, req); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Second)
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil })
		if out.Raw != 3 || out.Derived != 3 {
			t.Fatalf("retirement incomplete %+v %v", out, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw(bucketRecords, ids[0]) != nil {
			t.Fatal("ordinary ID mapping survived")
		}
		raw, err := tx.RecordEnvelope(ids[1])
		if err != nil || len(raw) == 0 {
			t.Fatal("other owner's raw lost", err)
		}
		if _, err := tx.RecordEnvelope(ids[2]); !errors.Is(err, ErrExpired) {
			t.Fatal("citation kept raw or lost expiry", err)
		}
		obs, found, err := tx.SensorObservation(ids[2])
		if err != nil || !found || obs.EvidenceID != ids[2] {
			t.Fatal("citation lost derived", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []bool{true, false} {
		if err := s.CollectEvidenceGroup(context.Background(), gid, raw, func(*Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	results, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(1)}, nil)
	if err != nil || results[0].Err == nil {
		t.Fatal("retired record resurrected", results, err)
	}
	if len(envelopeOf(t, s, ids[1])) == 0 {
		t.Fatal("physical drop lost exception")
	}
}
func TestGroupRetirementRechecksPendingWorkOwnerAndPolicy(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var gid string
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		gid = g.ID
		return tx.GroupCustodyTransition(id, false, true)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	sealTestEvidenceGroups(s)
	now = now.Add(4 * time.Second)
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil })
		if out.Deferred != "pending_custody" {
			t.Fatal(out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.GroupCustodyTransition(id, true, false) }); err != nil {
		t.Fatal(err)
	}
	stale := errors.New("old worker")
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return stale })
		return err
	}); !errors.Is(err, stale) {
		t.Fatal(err)
	}
	longer := testGroupRetention()
	longer.RawSeconds = 20
	longer.DerivedSeconds = 20
	longer.Slots = 64
	if err := s.ConfigureEvidenceGroups(longer); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil })
		if out.Deferred != "raw_period" {
			t.Fatal("stale period used", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(envelopeOf(t, s, id)) == 0 {
		t.Fatal("deferred data lost")
	}
}

func TestCitationBetweenRawAndDerivedRetirementIsExtracted(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	c := testGroupRetention()
	c.RawSeconds = 2
	c.DerivedSeconds = 6
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var gid string
	s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		gid = g.ID
		return nil
	})
	now = now.Add(2 * time.Second)
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil })
		if out.Raw != 1 || out.Derived != 0 {
			t.Fatal(out, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ProtectGroupEvidence(id, "incident", "late-citation", false) }); err != nil {
		t.Fatal(err)
	}
	req := settlement(1, "late-settle", s.Incarnation())
	req.Epoch = layoutEpoch
	if _, err := s.Settle(layoutSensor, req); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Second)
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil })
		if out.Derived != 1 {
			t.Fatal(out, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CollectEvidenceGroup(context.Background(), gid, false, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		obs, found, err := tx.SensorObservation(id)
		if !found || obs.EvidenceID != id {
			t.Fatal("late citation lost", err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
func TestGroupedBackupVerificationIncludesSealedEnvelopes(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	check, err := s.VerifyPayloads(context.Background(), s.db, s.BlobDir())
	if err != nil || check.Err() != nil || check.GroupEnvelopes != 1 {
		t.Fatal(check, err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw(bucketEnvelopes, id, []byte("corrupt")) }); err != nil {
		t.Fatal(err)
	}
	check, err = s.VerifyPayloads(context.Background(), s.db, s.BlobDir())
	if err != nil || check.Err() == nil || check.CorruptCount != 1 {
		t.Fatal("group payload corruption escaped backup check", check, err)
	}
}

func sealTestEvidenceGroups(s *Store) error {
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(16); return err }); err != nil {
			return err
		}
	}
	return nil
}

func TestClosedGroupAnchorWaitsForPublishingCommit(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	c := testGroupRetention()
	c.MaxRecords = 1
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	commitSensor(t, s, 1)
	hook := func(tx *Tx, rec *contract.SensorRecord, id string, obs *contract.SensorObservation) error {
		if rec.Identity.Sequence == 4 {
			now = now.Add(100 * time.Second)
		}
		return nil
	}
	records := []*contract.SensorRecord{layoutSensorRecord(2), layoutSensorRecord(3), layoutSensorRecord(4)}
	results, err := s.CommitSensorRecords(layoutSensor, records, []SensorHook{hook})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	committedAt := now
	var gid string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(records[0].Identity.EvidenceID())
		if err != nil {
			return err
		}
		gid = g.ID
		if !g.Closed || g.SealedAt != nil {
			t.Fatal("group anchored inside publishing transaction", g)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(gid)
		if err != nil {
			return err
		}
		if g.SealedAt == nil || g.SealedAt.Before(committedAt) {
			t.Fatal("retention predates publication", g.SealedAt, committedAt)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := s.Update(func(tx *Tx) error {
		out, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil })
		if out.Raw != 0 || out.Deferred != "raw_period" {
			t.Fatal("evidence expired before its promised period", out, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedCopyOwnerTransferRemainsBudgetedAfterGroupHistory(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	c := testGroupRetention()
	c.JournalSeconds = 1
	c.HistorySeconds = 1
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var gid string
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		gid = g.ID
		return tx.ProtectGroupEvidence(id, "hold", "first", true)
	}); err != nil {
		t.Fatal(err)
	}
	req := settlement(1, "transfer-settle", s.Incarnation())
	req.Epoch = layoutEpoch
	if _, err := s.Settle(layoutSensor, req); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Second)
	if err := s.Update(func(tx *Tx) error { _, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil }); return err }); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []bool{true, false} {
		if err := s.CollectEvidenceGroup(context.Background(), gid, raw, func(*Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.ProtectGroupEvidence(id, "hold", "second", true); err != nil {
			return err
		}
		return tx.ReleaseGroupEvidence(id, "hold", "first")
	}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		now = now.Add(2 * time.Second)
		if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *Tx) error {
		done, err := tx.RetireGroupHistory(gid, func(*Tx) error { return nil })
		if !done {
			t.Fatal("summary did not expire")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.ProtectGroupEvidence(id, "hold", "third", true); err != nil {
			return err
		}
		return tx.ReleaseGroupEvidence(id, "hold", "second")
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		var used groupProtectionUsage
		if _, err := tx.Get(groupProtectedUsage, "current", &used); err != nil {
			return err
		}
		if used.Records != 1 || used.Bytes == 0 {
			t.Fatal("ownership transfer escaped budget", used)
		}
		raw, err := tx.GroupNeedsRaw(id)
		if !raw {
			t.Fatal("remaining owner not protected")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ReleaseGroupEvidence(id, "hold", "third") }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.ProtectGroupEvidence(id, "hold", "new-owner", true) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		var used groupProtectionUsage
		_, err := tx.Get(groupProtectedUsage, "current", &used)
		if used.Records != 1 {
			t.Fatal("reprotected copy escaped budget", used)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
func TestGroupRetirementRefusesUnverifiedProtectedEnvelope(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var gid string
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		gid = g.ID
		if err := tx.ProtectGroupEvidence(id, "hold", "owner", true); err != nil {
			return err
		}
		return tx.PutRaw(bucketEnvelopes, id, []byte("corrupt"))
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Second)
	if err := s.Update(func(tx *Tx) error { _, err := tx.RetireEvidenceGroup(gid, func(*Tx) error { return nil }); return err }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("corrupt copy accepted", err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(gid)
		if err != nil {
			return err
		}
		if g.RawRetiredAt != nil || g.RawCollected {
			t.Fatal("failed copy allowed retirement")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGroupedRecordMetadataCannotPointAtAnotherPhysicalGroup(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	if err := s.Update(func(tx *Tx) error {
		var row recordEntry
		if found, err := tx.Get(bucketRecords, id, &row); err != nil {
			return err
		} else if !found {
			return ErrIntegrity
		}
		row.Group = "eg_000000000000ffff"
		return tx.Put(bucketRecords, id, row)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.RecordFacts(id); return err }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("group binding not checked", err)
	}
}
