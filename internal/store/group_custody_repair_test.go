package store

import (
	"context"
	"testing"
)

func TestNativeOnlineRepairRestoresSealReadyAndOverdueHints(t *testing.T) {
	s, group, _ := sealedMembershipFixture(t, 3)
	auth := func(*Tx) error { return nil }
	if err := s.Update(func(tx *Tx) error { return tx.Delete(nativeCustodySealQueue, group) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { _, err := tx.RepairNativeCustodyQueues("", 32, auth); return err }); err != nil {
		t.Fatal(err)
	}
	queued, err := s.NativeCustodyQueueGroups(context.Background(), true, 32)
	if err != nil || len(queued) != 1 || queued[0].ID != group {
		t.Fatal("lost seal work was not repaired", queued, err)
	}
	if err := s.SealGroupCustody(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if err := tx.Delete(nativeCustodyReadyQueue, group); err != nil {
			return err
		}
		return tx.Delete(nativeCustodyOverdueQueue, TimeKey(nativeGroupOverdueDue(g))+"\x00"+group)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { _, err := tx.RepairNativeCustodyQueues("", 32, auth); return err }); err != nil {
		t.Fatal(err)
	}
	queued, err = s.NativeCustodyQueueGroups(context.Background(), false, 32)
	if err != nil || len(queued) != 1 || queued[0].ID != group {
		t.Fatal("lost ready work was not repaired", queued, err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if tx.GetRaw(nativeCustodyOverdueQueue, TimeKey(nativeGroupOverdueDue(g))+"\x00"+group) == nil {
			t.Fatal("lost overdue work was not repaired")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
