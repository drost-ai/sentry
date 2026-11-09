package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Native admission currently writes split envelopes. Construct the shared
// representation explicitly BEFORE sealing to test supported reference/GC
// boundaries without pretending a feature flag selected a different format.
func TestNativeSharedFilePhysicalCollectionPreservesLiveSeals(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	cfg.MaxRecords = 1
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	commitSensor(t, s, 1)
	ids := []string{commitSensor(t, s, 2), commitSensor(t, s, 3)}
	var values []sharedCipherMember
	var groups []string
	if err := s.View(func(tx *Tx) error {
		for _, id := range ids {
			var r recordEntry
			_, err := tx.readRecordEntry(id, &r)
			if err != nil {
				return err
			}
			groups = append(groups, r.Group)
			values = append(values, sharedCipherMember{id, bytes.Clone(tx.GetRaw(bucketEnvelopes, id))})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	file, err := s.prepareSharedFile(layoutSensor.Target, values)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		for i, id := range ids {
			var row recordEntry
			_, err := tx.readRecordEntry(id, &row)
			if err != nil {
				return err
			}
			if err := tx.Delete(bucketEnvelopes, id); err != nil {
				return err
			}
			if err := tx.putSharedRecord(row, &preparedSharedSlot{file, i}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	file.release()
	now := s.Now().Add(3 * time.Second)
	s.clock = func() time.Time { return now }
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range groups {
		if err := s.SealGroupCustody(context.Background(), g); err != nil {
			t.Fatal(err)
		}
		claim, err := s.PrepareCustodyClaim(context.Background(), g, contract.NewID("sg"), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(claim, func(*Tx) error { return nil }) }); err != nil {
			t.Fatal(err)
		}
		p, err := s.PrepareCustodyPublication(context.Background(), CustodyObjectProof{Segment: claim.segment, ObjectVersion: "test-object", ObjectSHA256: strings.Repeat("a", 64), ManifestVersion: "test-manifest", ManifestSHA256: strings.Repeat("b", 64)}, []CustodyClaimReference{claim.Reference()})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *Tx) error {
			return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
	}
	wakes := 0
	s.AddGroupPayloadWork(func(*Tx, string) error { wakes++; return nil })
	evict := func(g string) {
		t.Helper()
		if err := s.Update(func(tx *Tx) error {
			why, err := tx.EvictNativeGroupRaw(g, func(*Tx) error { return nil })
			if err == nil && why != "" {
				t.Fatal(why)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	evict(groups[0])
	if wakes != 1 {
		t.Fatal("logical eviction lost one group resource handoff", wakes)
	}
	if done, report, err := s.CollectSharedFile(context.Background(), file.facts.ID, func(*Tx) error { return nil }); err != nil || done || !report.WaitingNative || report.RelocatedMembers != 0 {
		t.Fatal("live immutable base was relocated or polled", done, report, err)
	}
	if err := s.View(func(tx *Tx) error {
		for _, g := range groups {
			if _, err := tx.GroupCustodySeal(g); err != nil {
				return err
			}
		}
		var problems []Problem
		if err := tx.validateEnvelopes(func(p Problem) error { problems = append(problems, p); return nil }); err != nil {
			return err
		}
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		return nil
	}); err != nil {
		t.Fatal("virtual raw availability invalidated native proof", err)
	}
	evict(groups[1])
	if wakes != 2 {
		t.Fatal("remaining group did not wake physical resource", wakes)
	}
	if done, report, err := s.CollectSharedFile(context.Background(), file.facts.ID, func(*Tx) error { return nil }); err != nil || !done || report.RemovedCipherBytes == 0 {
		t.Fatal("all-dead file not physically reclaimed", done, report, err)
	}
	if _, err := os.Stat(s.blobPath(file.facts.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ciphertext remains", err)
	}
	for _, g := range groups {
		if err := s.Update(func(tx *Tx) error {
			more, err := tx.WakeGroupSharedFiles(g, 8)
			if more {
				t.Fatal("unexpected unbounded resource work")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.View(func(tx *Tx) error {
		return tx.ForEach(groupSharedFiles, "", "", func(string, []byte) error { t.Fatal("finished resource edge remains"); return nil })
	}); err != nil {
		t.Fatal(err)
	}
}
