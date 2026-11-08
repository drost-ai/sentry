package store

import (
	"context"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestCertifiedIdentityKeysIncludeActualOrphanCustody(t *testing.T) {
	s, _, groups := keyFilterFixture(t)
	certifyKeyGroups(t, s, groups)
	id := layoutSensorRecord(999).Identity.EvidenceID()
	value := []byte("orphan custody integrity fixture")
	if err := s.Update(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return native.PutGroup(groups[0]+"_d", "custody", []byte(id), value)
	}); err != nil {
		t.Fatal(err)
	}
	read := func() {
		t.Helper()
		if err := s.View(func(tx *Tx) error {
			if string(tx.GetRaw("custody", id)) != string(value) {
				t.Fatal("custody key hidden because its record is absent")
			}
			if tx.GetRaw(bucketRecords, id) != nil {
				t.Fatal("custody membership invented a record")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	read() // changed custody membership must first fall back
	p, err := s.PrepareGroupKeyFilter(context.Background(), groups[0])
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	if p.head.Keys < 2 {
		t.Fatal("certificate omitted actual custody-only key")
	}
	if err := s.PublishGroupKeyFilter(p, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	read() // a union certificate must still discover the orphan
	missing := (contract.EvidenceIdentity{Installation: s.Installation(), Target: layoutSensor.Target, Producer: layoutSensor.Producer, Epoch: layoutEpoch, Sequence: 10000}).EvidenceID()
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw("custody", missing) != nil {
			t.Fatal("false-positive membership invented custody")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
