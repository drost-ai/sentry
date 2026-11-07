package catalogtest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func RunGroupMembership(t *testing.T, factory func(*testing.T) catalog.Backend) {
	b := factory(t)
	defer b.Close()
	ctx := context.Background()
	var birth, prepared catalog.GroupState
	update := func(fn func(catalog.GroupTx, catalog.GroupMembershipTx) error) error {
		return b.Update(ctx, func(tx catalog.Tx) error { return fn(tx.(catalog.GroupTx), tx.(catalog.GroupMembershipTx)) })
	}
	state := func(g catalog.GroupTx) (catalog.GroupState, error) {
		s, found, err := g.GroupState("first")
		if !found {
			return s, fmt.Errorf("test group disappeared")
		}
		return s, err
	}
	if err := update(func(g catalog.GroupTx, m catalog.GroupMembershipTx) error {
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		for _, id := range []string{"first", "second"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
		}
		var err error
		birth, err = state(g)
		if err != nil {
			return err
		}
		if err := g.PutGroup("first", "records", []byte("a"), []byte("original")); err != nil {
			return err
		}
		prepared, err = state(g)
		if err != nil {
			return err
		}
		if prepared.KeyRevision != 1 {
			return fmt.Errorf("new key did not advance revision: %+v", prepared)
		}
		return m.InstallGroupKeyFilter(prepared, []byte("head-one"), []byte{1})
	}); err != nil {
		t.Fatal(err)
	}
	if err := update(func(g catalog.GroupTx, m catalog.GroupMembershipTx) error {
		if err := g.PutGroup("first", "records", []byte("a"), []byte("updated value")); err != nil {
			return err
		}
		current, err := state(g)
		if err != nil {
			return err
		}
		if current.KeyRevision != prepared.KeyRevision || !bytes.Equal(current.KeyFilterHead, []byte("head-one")) {
			return fmt.Errorf("value-only update changed membership: %+v", current)
		}
		return g.PutGroup("first", "records", []byte("b"), []byte("second key"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := update(func(g catalog.GroupTx, m catalog.GroupMembershipTx) error {
		current, err := state(g)
		if err != nil {
			return err
		}
		if current.KeyRevision != 2 || len(current.KeyFilterHead) != 0 {
			return fmt.Errorf("new key kept stale certificate: %+v", current)
		}
		return m.InstallGroupKeyFilter(prepared, []byte("stale"), []byte{1})
	}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("stale preparation published", err)
	}
	abort := errors.New("abort certified publication")
	if err := update(func(g catalog.GroupTx, m catalog.GroupMembershipTx) error {
		current, err := state(g)
		if err != nil {
			return err
		}
		if err := m.InstallGroupKeyFilter(current, []byte("aborted"), []byte{3}); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := update(func(g catalog.GroupTx, m catalog.GroupMembershipTx) error {
		current, err := state(g)
		if err != nil {
			return err
		}
		if len(current.KeyFilterHead) != 0 {
			return fmt.Errorf("aborted head escaped")
		}
		if err := g.DeleteGroupKey("first", "records", []byte("a")); err != nil {
			return err
		}
		before, err := state(g)
		if err != nil {
			return err
		}
		batch := catalog.Batch{}
		for i := range 128 {
			batch.PutBuckets = append(batch.PutBuckets, "records")
			batch.PutKeys = append(batch.PutKeys, []byte(fmt.Sprintf("batch-%04d", i)))
			batch.PutValues = append(batch.PutValues, []byte("value"))
		}
		if err := g.WriteGroupBatch("first", batch); err != nil {
			return err
		}
		after, err := state(g)
		if err != nil {
			return err
		}
		if after.KeyRevision != before.KeyRevision+1 {
			return fmt.Errorf("bulk version updates grew per member: %d -> %d", before.KeyRevision, after.KeyRevision)
		}
		n := 0
		if err := m.ScanGroupRecordKeys("first", func([]byte) error { n++; return nil }); err != nil {
			return err
		}
		if n != 129 {
			return fmt.Errorf("key-only scan lost members: %d", n)
		}
		return g.PutGroup("second", "records", []byte("b"), []byte("duplicate"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		m := tx.(catalog.GroupMembershipTx)
		_, err := m.GetGroupedSubset("records", [][]byte{[]byte("b")}, []string{"first", "second"})
		if !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
			return fmt.Errorf("candidate lookup hid duplicate: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := update(func(g catalog.GroupTx, m catalog.GroupMembershipTx) error {
		if err := g.RetireGroup("first"); err != nil {
			return err
		}
		if err := g.PhysicalDropGroup("first"); err != nil {
			return err
		}
		if err := g.CreateGroup("first"); err != nil {
			return err
		}
		return m.InstallGroupKeyFilter(birth, []byte("old birth"), []byte{1})
	}); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("same-name replacement accepted discarded generation", err)
	}
}
