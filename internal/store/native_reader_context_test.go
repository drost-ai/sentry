package store

import (
	"context"
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func scopedStore(t *testing.T) *Store {
	s, _ := scopedStoreEnv(t)
	return s
}

func scopedStoreEnv(t *testing.T) (*Store, env) {
	return scopedStoreUsingEnv(t, newEnv(t))
}

func scopedStoreUsingEnv(t *testing.T, e env) (*Store, env) {
	t.Helper()
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, ExperimentalScopedNativeReads: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.EnableGroupedCatalog(4); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.CreateCatalogGroup("reader_scope"); err != nil {
			return err
		}
		release, err := tx.RouteGroup("reader_scope", "sensor_index")
		if err != nil {
			return err
		}
		defer release()
		return tx.PutRaw("sensor_index", "key", []byte("actual snapshot bytes"))
	}); err != nil {
		t.Fatal(err)
	}
	return s, e
}

func TestStoreNativeReaderFactoryCoversRawBackendViews(t *testing.T) {
	s := scopedStore(t)
	if err := s.db.View(context.Background(), func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		state, _, err := g.GroupState("reader_scope")
		if err != nil {
			return err
		}
		value, err := g.GetGroup(state.ID, "sensor_index", []byte("key"))
		if err != nil {
			return err
		}
		if string(value) != "actual snapshot bytes" {
			t.Fatal("native read changed data")
		}
		s.nativeReaders.mu.Lock()
		n := s.nativeReaders.pins[nativeResource{state.ID, state.Slot, state.Generation}]
		s.nativeReaders.mu.Unlock()
		if n != 1 {
			t.Fatal("internal raw View bypassed reader admission", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.nativeReaders.mu.Lock()
	n := len(s.nativeReaders.pins)
	s.nativeReaders.mu.Unlock()
	if n != 0 {
		t.Fatal("backend transaction retained its pins after rollback", n)
	}
	refused := errors.New("parent admission refused")
	ctx := catalog.WithGroupReadGuard(context.Background(), func(catalog.GroupState) error { return refused })
	if err := s.db.View(ctx, func(raw catalog.Tx) error {
		_, _ = raw.(catalog.GroupTx).GetGroup("reader_scope", "sensor_index", []byte("key"))
		return nil
	}); !errors.Is(err, refused) {
		t.Fatal("Store factory bypassed parent read admission", err)
	}
}

func TestStoreNativeLateSnapshotRefusalIsStickyNotAbsence(t *testing.T) {
	s := scopedStore(t)
	entered, proceed := make(chan catalog.GroupState, 1), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.View(func(tx *Tx) error {
			g, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			state, _, err := g.GroupState("reader_scope")
			if err != nil {
				return err
			}
			entered <- state // snapshot is established, contents not pinned yet
			<-proceed
			if value := tx.GetRaw("sensor_index", "key"); value != nil {
				t.Error("refused late read returned native data")
			}
			return nil // the error must win over a caller interpreting nil as absent
		})
	}()
	state := <-entered
	if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup(state.ID) }); err != nil {
		t.Fatal(err)
	}
	finish, err := s.nativeReaders.collect(t.Context(), nativeResource{state.ID, state.Slot, state.Generation})
	if err != nil {
		t.Fatal(err)
	}
	close(proceed)
	got := <-done
	finish(false) // no physical attempt was made by this test
	if !errors.Is(got, errNativeSnapshotExpired) {
		t.Fatal("late snapshot was reported as absence", got)
	}
	if err := s.PhysicalGroupDrop(t.Context(), state.ID, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestStoreNativeBackupKeepsGlobalCollectionPin(t *testing.T) {
	s := scopedStore(t)
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Snapshot(t.Context(), func(tx *Tx, _ catalog.Tx, _ []string) error {
			if string(tx.GetRaw("sensor_index", "key")) != "actual snapshot bytes" {
				t.Error("backup lost original data")
			}
			close(entered)
			<-release
			if string(tx.GetRaw("sensor_index", "key")) != "actual snapshot bytes" {
				t.Error("backup snapshot changed")
			}
			return nil
		})
	}()
	<-entered
	var state catalog.GroupState
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		state, _, err = g.GroupState("reader_scope")
		if err != nil {
			return err
		}
		return tx.RetireCatalogGroup(state.ID)
	}); err != nil {
		t.Fatal(err)
	}
	_, err := s.nativeReaders.collect(t.Context(), nativeResource{state.ID, state.Slot, state.Generation})
	if !errors.Is(err, ErrPayloadScopeBusy) {
		t.Fatal("native collection crossed consistent backup", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s.nativeReaders.mu.Lock()
	n := s.nativeReaders.backups
	s.nativeReaders.mu.Unlock()
	if n != 0 {
		t.Fatal("completed backup retained global native pin", n)
	}
}
