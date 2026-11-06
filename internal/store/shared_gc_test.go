package store

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func sharedBatchForCollection(t *testing.T, s *Store) (string, []*contract.SensorRecord) {
	t.Helper()
	commitSensor(t, s, 1)
	s.sharedPayloads = true
	records := []*contract.SensorRecord{layoutSensorRecord(2), layoutSensorRecord(3), layoutSensorRecord(4)}
	out, err := s.CommitSensorRecords(layoutSensor, records, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	var id string
	if err := s.View(func(tx *Tx) error {
		var e recordEntry
		_, err := tx.readRecordEntry(records[0].Identity.EvidenceID(), &e)
		if err == nil {
			id = e.SharedEnvelope.FileID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id, records
}
func expireSharedMember(t *testing.T, s *Store, rec *contract.SensorRecord) {
	t.Helper()
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.ExpireRaw(rec.Identity.EvidenceID(), "controlled member retirement")
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
func TestSharedCollectionRelocatesLiveMembersAndPhysicallyReclaimsOldFile(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	old, records := sharedBatchForCollection(t, s)
	expireSharedMember(t, s, records[0])
	expireSharedMember(t, s, records[1])
	done, report, err := s.CollectSharedFile(context.Background(), old, func(*Tx) error { return nil })
	if err != nil || !done || report.RelocatedMembers != 1 || report.RemovedCipherBytes == 0 {
		t.Fatal("compaction did not complete", done, report, err)
	}
	if _, err := os.Stat(s.blobPath(old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old file not physically reclaimed", err)
	}
	got, _, err := s.RawSensorRecord(records[2].Identity.EvidenceID())
	if err != nil || !reflect.DeepEqual(got, records[2]) {
		t.Fatal("surviving member changed", got, err)
	}
	for _, r := range records[:2] {
		if _, _, err := s.RawSensorRecord(r.Identity.EvidenceID()); !errors.Is(err, ErrExpired) {
			t.Fatal("compaction resurrected expired member", err)
		}
	}
}
func TestSharedCollectionCannotUndoExpiryDuringPreparation(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	old, records := sharedBatchForCollection(t, s)
	expireSharedMember(t, s, records[0])
	s.faults = &Faults{BeforeSharedRebind: func() error {
		for _, r := range records[1:] {
			expireSharedMember(t, s, r)
		}
		return nil
	}}
	done, _, err := s.CollectSharedFile(context.Background(), old, func(*Tx) error { return nil })
	if err != nil || done {
		t.Fatal("changed membership was not replanned", done, err)
	}
	s.faults = nil
	done, _, err = s.CollectSharedFile(context.Background(), old, func(*Tx) error { return nil })
	if err != nil || !done {
		t.Fatal("current membership did not settle", done, err)
	}
	for _, r := range records {
		if _, _, err := s.RawSensorRecord(r.Identity.EvidenceID()); !errors.Is(err, ErrExpired) {
			t.Fatal("retired member was republished", err)
		}
	}
}
func TestSharedCollectionRequiresCurrentPublicationAuthority(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	old, records := sharedBatchForCollection(t, s)
	expireSharedMember(t, s, records[0])
	denied := errors.New("current role withdrawn")
	done, _, err := s.CollectSharedFile(context.Background(), old, func(*Tx) error { return denied })
	if done || !errors.Is(err, denied) {
		t.Fatal("stale collection committed", done, err)
	}
	if _, err := os.Stat(s.blobPath(old)); err != nil {
		t.Fatal("denied collection removed source", err)
	}
	if got, _, err := s.RawSensorRecord(records[1].Identity.EvidenceID()); err != nil || !reflect.DeepEqual(got, records[1]) {
		t.Fatal("denied move damaged data", got, err)
	}
}
func TestSharedCollectionRecoversUncertainUnlinkAfterRestart(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	old, records := sharedBatchForCollection(t, s)
	expireSharedMember(t, s, records[0])
	failure := errors.New("directory barrier interrupted")
	s.faults = &Faults{AfterSharedUnlink: func() error { return failure }}
	done, _, err := s.CollectSharedFile(context.Background(), old, func(*Tx) error { return nil })
	if done || !errors.Is(err, failure) {
		t.Fatal("uncertain deletion reported success", done, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close()
	done, _, err = s.CollectSharedFile(context.Background(), old, func(*Tx) error { return nil })
	if err != nil || !done {
		t.Fatal("deletion did not recover", done, err)
	}
	for _, r := range records[1:] {
		if got, _, err := s.RawSensorRecord(r.Identity.EvidenceID()); err != nil || !reflect.DeepEqual(got, r) {
			t.Fatal("restart lost relocated member", got, err)
		}
	}
}
