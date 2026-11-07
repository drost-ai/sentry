package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Existing journal capacity costs no slot. A producer must still preserve the
// control reserve when its next event actually requires a new physical group.
func TestHTTPJournalAppendChargesOnlyActualSlotGrowth(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	c := testGroupRetention()
	c.Slots = 16
	c.MaxRecords = 2
	if err := s.ConfigureEvidenceGroups(c); err != nil {
		t.Fatal(err)
	}
	if err := appendJournal(s, contract.EventGrantChanged, 64); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		for i := 0; i < 7; i++ {
			id := fmt.Sprintf("occupied_%02d", i)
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
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	record := makeRecord(epoch, 1, "/http-at-reserve", nil, nil, nil)
	if _, err := s.CommitRecord(binding, record, project); err != nil {
		t.Fatalf("HTTP append to an open journal needs no new slot: %v", err)
	}
	if err := s.View(func(tx *Tx) error {
		used, _, capacity, err := tx.GroupStorageUsage()
		if err == nil && (used != 8 || capacity != 16) {
			t.Fatalf("append allocated a physical slot: used%d capacity%d", used, capacity)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	head := s.JournalHead()
	record = makeRecord(epoch, 2, "/needs-journal-rotation", nil, nil, nil)
	if _, err := s.CommitRecord(binding, record, project); !retryableJournalError(err) {
		t.Fatalf("producer consumed control-reserved slot: %v", err)
	}
	if s.JournalHead() != head {
		t.Fatal("refused allocation published an event")
	}
	if err := appendJournal(s, contract.EventGrantChanged, 64); err != nil {
		t.Fatalf("control cannot use its reserved allocation: %v", err)
	}
}
