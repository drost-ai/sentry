package pgcat

import (
	"errors"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestMultiGroupOverlayMatchesCurrentSingleGroupSemantics(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(8); err != nil {
			return err
		}
		for _, id := range []string{"multi_a", "multi_b", "foreign", "retired"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
		}
		for _, id := range []string{"multi_a", "multi_b"} {
			for _, suffix := range []string{"native", "override", "empty"} {
				key := id + "/" + suffix
				if err := g.PutGroup(id, "records", []byte(key), []byte("native-"+key)); err != nil {
					return err
				}
			}
			if err := tx.Put("records", []byte(id+"/override"), []byte("ordinary-"+id)); err != nil {
				return err
			}
			if err := tx.Put("records", []byte(id+"/empty"), []byte{}); err != nil {
				return err
			}
		}
		if err := g.PutGroup("foreign", "records", []byte("wrong-hint"), []byte("foreign value")); err != nil {
			return err
		}
		if err := tx.Put("records", []byte("retired-override"), []byte("retained ordinary")); err != nil {
			return err
		}
		return g.RetireGroup("retired")
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		requests := map[string][][]byte{}
		for _, id := range []string{"multi_a", "multi_b"} {
			for _, suffix := range []string{"native", "override", "empty", "missing"} {
				requests[id] = append(requests[id], []byte(id+"/"+suffix))
			}
		}
		requests["multi_a"] = append(requests["multi_a"], []byte("wrong-hint"), []byte("multi_a/native"))
		requests["retired"] = [][]byte{[]byte("retired-override"), []byte("retired-missing")}
		requests["not_created"] = [][]byte{[]byte("absent")}
		before := tx.(catalog.GroupWorkReporter).GroupWork()
		got, err := tx.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("records", requests)
		if err != nil {
			return err
		}
		after := tx.(catalog.GroupWorkReporter).GroupWork()
		if after.Reads-before.Reads != 4 {
			t.Fatalf("pipeline must count one registry, two native overlays and one ordinary query: %d", after.Reads-before.Reads)
		}
		if !errors.Is(got.Unavailable["retired"], catalog.ErrGroupRetired) || !errors.Is(got.Unavailable["not_created"], catalog.ErrGroupMissing) {
			t.Fatal("unavailable groups hidden", got.Unavailable)
		}
		if len(got.Values) != 7 {
			t.Fatalf("wrong value count: %+v", got.Values)
		}
		if _, found := got.Values["wrong-hint"]; found {
			t.Fatal("hint read escaped its requested group")
		}
		for _, id := range []string{"multi_a", "multi_b"} {
			if string(got.Values[id+"/native"].Value) != "native-"+id+"/native" || got.Values[id+"/native"].Group != id {
				t.Fatal("wrong native result")
			}
			if string(got.Values[id+"/override"].Value) != "ordinary-"+id || got.Values[id+"/override"].Group != "" {
				t.Fatal("ordinary precedence lost")
			}
			if row, found := got.Values[id+"/empty"]; !found || row.Value == nil || len(row.Value) != 0 || row.Group != "" {
				t.Fatal("empty ordinary override lost")
			}
			one, err := tx.(catalog.GroupOverlayReader).GetGroupOverlayMany(id, "records", requests[id])
			if err != nil {
				return err
			}
			for key, want := range one {
				row, found := got.Values[key]
				if !found || row.Group != want.Group || string(row.Value) != string(want.Value) {
					t.Fatal("single/multi mismatch", key)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		_, err := tx.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("records", map[string][][]byte{"multi_a": {[]byte("same")}, "multi_b": {[]byte("same")}})
		if !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
			return fmt.Errorf("ambiguous requested placement accepted: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMultiGroupNativeMatchesExactNativeReads(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(8); err != nil {
			return err
		}
		for _, id := range []string{"native_a", "native_b", "native_dead", "native_foreign"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
		}
		for _, id := range []string{"native_a", "native_b"} {
			if err := g.PutGroup(id, "records", []byte(id), []byte("native/"+id)); err != nil {
				return err
			}
			if err := tx.Put("records", []byte(id), []byte("ordinary/"+id)); err != nil {
				return err
			}
		}
		if err := g.PutGroup("native_foreign", "records", []byte("wrong"), []byte("foreign")); err != nil {
			return err
		}
		if err := tx.Put("records", []byte("legacy-only"), []byte("retained")); err != nil {
			return err
		}
		return g.RetireGroup("native_dead")
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		requests := map[string][][]byte{"native_a": {[]byte("native_a"), []byte("wrong")}, "native_b": {[]byte("native_b")}, "native_dead": {[]byte("legacy-only")}, "native_missing": {[]byte("absent")}}
		before := tx.(catalog.GroupWorkReporter).GroupWork()
		got, err := tx.(catalog.MultiGroupBatchReader).GetGroupsMany("records", requests)
		if err != nil {
			return err
		}
		after := tx.(catalog.GroupWorkReporter).GroupWork()
		if after.Reads-before.Reads != 3 {
			t.Fatal("native pipeline must perform only requested state plus two native SQL reads", after.Reads-before.Reads)
		}
		if len(got.Values) != 2 || !errors.Is(got.Unavailable["native_dead"], catalog.ErrGroupRetired) || !errors.Is(got.Unavailable["native_missing"], catalog.ErrGroupMissing) {
			t.Fatalf("native-only result changed: %+v", got)
		}
		for _, id := range []string{"native_a", "native_b"} {
			exact, err := tx.(catalog.GroupBatchReader).GetGroupMany(id, "records", requests[id])
			if err != nil {
				return err
			}
			if string(got.Values[id].Value) != string(exact[id]) || got.Values[id].Group != id {
				t.Fatal("native pipeline read ordinary or foreign value", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
