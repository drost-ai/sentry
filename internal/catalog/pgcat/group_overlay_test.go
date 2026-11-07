package pgcat

import (
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"testing"
)

func TestGroupOverlayReadPreservesPrecedenceAndRetiredGeneration(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		for _, id := range []string{"overlay_a", "overlay_b"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
		}
		for _, k := range []string{"native", "override", "empty"} {
			if err := g.PutGroup("overlay_a", "records", []byte(k), []byte("native-"+k)); err != nil {
				return err
			}
		}
		if err := g.PutGroup("overlay_b", "records", []byte("foreign"), []byte("foreign")); err != nil {
			return err
		}
		if err := tx.Put("records", []byte("override"), []byte("legacy")); err != nil {
			return err
		}
		return tx.Put("records", []byte("empty"), []byte{})
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		m, err := tx.(catalog.GroupOverlayReader).GetGroupOverlayMany("overlay_a", "records", [][]byte{[]byte("native"), []byte("override"), []byte("empty"), []byte("foreign"), []byte("missing")})
		if err != nil {
			return err
		}
		if len(m) != 3 || string(m["native"].Value) != "native-native" || m["native"].Group != "overlay_a" || string(m["override"].Value) != "legacy" || m["override"].Group != "" || m["empty"].Value == nil || len(m["empty"].Value) != 0 || m["empty"].Group != "" {
			t.Fatalf("wrong merged values: %+v", m)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.(catalog.GroupTx).RetireGroup("overlay_a") }); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		r := tx.(catalog.GroupOverlayReader)
		m, err := r.GetGroupOverlayMany("overlay_a", "records", [][]byte{[]byte("override"), []byte("empty"), []byte("override")})
		if err != nil || len(m) != 2 {
			t.Fatalf("retired group hid complete legacy override: %+v %v", m, err)
		}
		m, err = r.GetGroupOverlayMany("overlay_a", "records", [][]byte{[]byte("override"), []byte("native")})
		if !errors.Is(err, catalog.ErrGroupRetired) || string(m["override"].Value) != "legacy" {
			t.Fatalf("partial override lost retired guard: %+v %v", m, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PhysicalDropGroup("overlay_a"); err != nil {
			return err
		}
		if err := g.CreateGroup("overlay_reused"); err != nil {
			return err
		}
		return g.PutGroup("overlay_reused", "records", []byte("native"), []byte("new generation"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		m, err := tx.(catalog.GroupOverlayReader).GetGroupOverlayMany("overlay_a", "records", [][]byte{[]byte("native")})
		if !errors.Is(err, catalog.ErrGroupMissing) || len(m) != 0 {
			t.Fatalf("old scope read replacement slot: %+v %v", m, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
