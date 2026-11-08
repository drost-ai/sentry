package store

import (
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"testing"
)

func TestReviewMultiNativeOldSnapshotCannotReadReusedPhysicalGeneration(t *testing.T) {
	s := scopedStore(t)
	s.EnableMultiGroupPrefetchExperiment()
	if !s.scopedPhysical {
		t.Skip("actual PostgreSQL scoped physical collection")
	}
	entered := make(chan catalog.GroupState, 1)
	proceed := make(chan struct{})
	done := make(chan error, 1)
	release := closeOnce(proceed)
	defer release()
	go func() {
		done <- s.db.View(t.Context(), func(raw catalog.Tx) error {
			state, found, err := raw.(catalog.GroupTx).GroupState("reader_scope")
			if err != nil {
				return err
			}
			if !found {
				return catalog.ErrGroupMissing
			}
			entered <- state
			<-proceed
			got, err := raw.(catalog.MultiGroupBatchReader).GetGroupsMany("sensor_index", map[string][][]byte{"reader_scope": {[]byte("key")}})
			if len(got.Values) != 0 || !errors.Is(err, errNativeSnapshotExpired) {
				t.Error("collected old generation returned data or absence", got, err)
			}
			return nil // backend's exact-resource refusal must survive ignored error
		})
	}()
	old := <-entered
	if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup(old.ID) }); err != nil {
		t.Fatal(err)
	}
	if err := s.PhysicalGroupDrop(t.Context(), old.ID, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var fresh catalog.GroupState
	if err := s.Update(func(tx *Tx) error {
		if err := tx.CreateCatalogGroup(old.ID); err != nil {
			return err
		}
		end, err := tx.RouteGroup(old.ID, "sensor_index")
		if err != nil {
			return err
		}
		defer end()
		return tx.PutRaw("sensor_index", "key", []byte("replacement current bytes"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(t.Context(), func(raw catalog.Tx) error {
		var err error
		fresh, _, err = raw.(catalog.GroupTx).GroupState(old.ID)
		if err != nil {
			return err
		}
		if fresh.Slot != old.Slot || fresh.Generation <= old.Generation {
			t.Fatal("actual same-slot generation reuse missing", old, fresh)
		}
		got, err := raw.(catalog.MultiGroupBatchReader).GetGroupsMany("sensor_index", map[string][][]byte{old.ID: {[]byte("key")}})
		if err == nil && string(got.Values["key"].Value) != "replacement current bytes" {
			t.Fatal("old fence blocked replacement generation", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-done; !errors.Is(err, errNativeSnapshotExpired) {
		t.Fatal("ignored late multi-read refusal was not sticky", err)
	}
	s.nativeReaders.mu.Lock()
	n := len(s.nativeReaders.pins)
	s.nativeReaders.mu.Unlock()
	if n != 0 {
		t.Fatal("finished multi-reader leaked resource pins", n)
	}
}
