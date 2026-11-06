package store

import (
	"context"
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
	"testing"
	"time"
)

func TestGroupSlotPressureRefusesProducerAndKeepsControlJournal(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	c := testGroupRetention()
	c.Slots = 16
	c.MaxRecords = 1
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	if err := appendJournal(s, contract.EventGrantChanged, 64); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		for i := 0; i < 15; i++ {
			id := fmt.Sprintf("pressure_%02d", i)
			if err := tx.CreateCatalogGroup(id); err != nil {
				return err
			}
			restore, err := tx.RouteGroup(id, bucketSensorIndex)
			if err != nil {
				return err
			}
			err = tx.PutRaw(bucketSensorIndex, id, []byte("capacity"))
			restore()
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := appendJournal(s, contract.EventObservationRecorded, 64); !retryableJournalError(err) {
		t.Fatal("producer did not retain outbox at capacity", err)
	}
	for range 3 {
		if err := appendJournal(s, contract.EventGrantChanged, 64); err != nil {
			t.Fatal("control blocked by telemetry slots", err)
		}
	}
	now = now.Add(time.Minute)
	if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	if err := appendJournal(s, contract.EventGrantChanged, 64); err != nil {
		t.Fatal("idle maintenance stranded control journal", err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup("pressure_00") }); err != nil {
		t.Fatal(err)
	}
	if err := s.PhysicalGroupDrop(context.Background(), "pressure_00", func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	if err := appendJournal(s, contract.EventGrantChanged, 64); err != nil {
		t.Fatal("control journal could not rotate after repair", err)
	}
}
