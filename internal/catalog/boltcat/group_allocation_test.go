package boltcat

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"go.etcd.io/bbolt"
)

func TestGroupAllocationBackfillsLegacyRegistryAtomically(t *testing.T) {
	b, err := Open(filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Update(t.Context(), func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(8); err != nil {
			return err
		}
		for _, id := range []string{"live", "retired"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
		}
		return g.RetireGroup("retired")
	}); err != nil {
		t.Fatal(err)
	}
	// Earlier native formats had these groups but no allocation metadata.
	if err := b.DB().Update(func(tx *bbolt.Tx) error {
		if err := tx.Bucket([]byte(groupData)).Delete([]byte("\x00membership_format")); err != nil {
			return err
		}
		return tx.DeleteBucket([]byte(groupAllocation))
	}); err != nil {
		t.Fatal(err)
	}
	abort := errors.New("abort allocation conversion")
	if err := b.Update(t.Context(), func(tx catalog.Tx) error {
		if err := tx.(catalog.GroupTx).PrepareGroupSlots(8); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := b.DB().View(func(tx *bbolt.Tx) error {
		if tx.Bucket([]byte(groupAllocation)) != nil {
			t.Fatal("aborted conversion published its counter")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(t.Context(), func(tx catalog.Tx) error { return tx.(catalog.GroupTx).PrepareGroupSlots(8) }); err != nil {
		t.Fatal(err)
	}
	if err := b.View(t.Context(), func(tx catalog.Tx) error {
		n, err := tx.(catalog.GroupTx).AllocatedGroupCount()
		if n != 2 {
			t.Fatal("conversion omitted retired occupied slot", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
