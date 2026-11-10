package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestNativeCustodyQueuePageKeepsOrderBoundsAndValidatesEveryDescriptor(t *testing.T) {
	s, first, _ := sealedMembershipFixture(t, 3)
	now := s.clock().Add(2 * time.Second)
	s.clock = func() time.Time { return now }
	nextRecord := commitSensor(t, s, 4)
	var second string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(nextRecord)
		if err == nil {
			second = g.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatal("fixture did not create another actual admission")
	}
	now = now.Add(2 * time.Second)
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	groups, err := s.NativeCustodyQueueGroupsAfter(ctx, true, "", 64)
	if err != nil || len(groups) != 2 || groups[0].ID != first || groups[1].ID != second {
		t.Fatal("queue order/completeness changed", groups, err)
	}
	groups, err = s.NativeCustodyQueueGroupsAfter(ctx, true, first, 1)
	if err != nil || len(groups) != 1 || groups[0].ID != second {
		t.Fatal("exclusive cursor/limit changed", groups, err)
	}
	groups, err = s.NativeCustodyQueueGroupsAfter(ctx, true, second, 64)
	if err != nil || len(groups) != 0 {
		t.Fatal("exclusive final cursor repeated a group", groups, err)
	}
	// A missing descriptor later in the requested page must still refuse the
	// page; batching cannot silently publish a successful healthy prefix.
	if err := s.Update(func(tx *Tx) error { return tx.Delete(evidenceGroups, second) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NativeCustodyQueueGroupsAfter(ctx, true, "", 64); !errors.Is(err, ErrIntegrity) {
		t.Fatal("missing page member silently omitted", err)
	}
	groups, err = s.NativeCustodyQueueGroupsAfter(ctx, true, "", 1)
	if err != nil || len(groups) != 1 || groups[0].ID != first {
		t.Fatal("corruption outside bounded page changed selected prefix", groups, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.NativeCustodyQueueGroupsAfter(cancelled, true, "", 1); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled discovery did not stop", err)
	}
}
