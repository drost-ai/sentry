package pgcat

import (
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"testing"
)

func TestReviewMultiNativeUnavailableNeverReadsOrdinary(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("native_dead"); err != nil {
			return err
		}
		if err := g.PutGroup("native_dead", "records", []byte("dead_key"), []byte("native retired bytes")); err != nil {
			return err
		}
		if err := g.RetireGroup("native_dead"); err != nil {
			return err
		}
		if err := raw.Put("records", []byte("dead_key"), []byte{}); err != nil {
			return err
		}
		return raw.Put("records", []byte("legacy_only"), []byte("ordinary bytes"))
	}); err != nil {
		t.Fatal(err)
	}
	pins := 0
	guard := catalog.WithGroupReadGuard(ctx, func(catalog.GroupState) error { pins++; return errors.New("unavailable origin must not be pinned") })
	if err := b.View(guard, func(raw catalog.Tx) error {
		req := map[string][][]byte{"native_dead": {[]byte("dead_key")}, "native_missing": {[]byte("legacy_only")}}
		before := raw.(catalog.GroupWorkReporter).GroupWork().Reads
		got, err := raw.(catalog.MultiGroupBatchReader).GetGroupsMany("records", req)
		if err != nil {
			return err
		}
		if raw.(catalog.GroupWorkReporter).GroupWork().Reads-before != 1 || len(got.Values) != 0 || !errors.Is(got.Unavailable["native_dead"], catalog.ErrGroupRetired) || !errors.Is(got.Unavailable["native_missing"], catalog.ErrGroupMissing) {
			t.Fatal("native unavailable read consulted ordinary storage or hid classification", got)
		}
		overlay, err := raw.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("records", req)
		if err != nil {
			return err
		}
		if len(overlay.Values) != 2 || overlay.Values["dead_key"].Value == nil || len(overlay.Values["dead_key"].Value) != 0 || overlay.Values["dead_key"].Group != "" || string(overlay.Values["legacy_only"].Value) != "ordinary bytes" {
			t.Fatal("overlay/native distinction lost", overlay)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pins != 0 {
		t.Fatal("unavailable resource was admitted", pins)
	}
}
