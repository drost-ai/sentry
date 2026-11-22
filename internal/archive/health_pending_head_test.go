package archive_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/store"
)

func pendingHeadKey(at time.Time, id uint64) string {
	var raw [16]byte
	binary.BigEndian.PutUint64(raw[:], id)
	return fmt.Sprintf("%016x\x00ev1_%x", at.UnixNano(), raw)
}

func TestHealthPendingHeadLimitOrderIntegrityAndOverlay(t *testing.T) {
	e := newEnv(t, "local", archive.Config{})
	archive.RegisterHealthCensus(e.st)
	finishHealthCensus(t, e)
	check := func(limit, pending int, age time.Duration, wantErr error) {
		t.Helper()
		a := func(read func(*store.Tx, time.Time, int) (archive.Stats, error)) archive.Stats {
			var got archive.Stats
			err := e.st.View(func(tx *store.Tx) error {
				var err error
				got, err = read(tx, e.now(), limit)
				return err
			})
			if !errors.Is(err, wantErr) {
				t.Fatalf("limit %d: got error %v, want %v", limit, err, wantErr)
			}
			if got.Pending != pending || got.OldestPending != age {
				t.Fatalf("limit %d: got %+v, want pending=%d age=%s", limit, got, pending, age)
			}
			return got
		}
		if got, want := a(archive.HealthOverview), a(archive.Overview); got != want {
			t.Fatalf("health=%+v original=%+v", got, want)
		}
	}
	check(-3, 0, 0, nil)
	oldest := pendingHeadKey(e.now().Add(-3*time.Second), 1)
	tied := pendingHeadKey(e.now().Add(-3*time.Second), 2)
	future := pendingHeadKey(e.now().Add(2*time.Second), 3)
	updateCensusFixture(t, e, func(tx *store.Tx) error {
		for _, key := range []string{future, tied, oldest, "z-invalid-but-not-first"} {
			if err := tx.PutLegacyRaw("custody_pending", key, nil); err != nil {
				return err
			}
		}
		return nil
	})
	for _, limit := range []int{-3, 0, 1, 2, 3, 4, 5, 100000} {
		check(limit, min(4, max(1, limit)), 3*time.Second, nil)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		count, first, handled, err := tx.OrdinaryCustodyPendingHead(1)
		if handled != (e.dsn != "") || (handled && (count != 1 || first != oldest)) {
			t.Fatalf("direct eligibility=%t key=%q count=%d", handled, first, count)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	updateCensusFixture(t, e, func(tx *store.Tx) error {
		if err := tx.Delete("custody_pending", oldest); err != nil {
			return err
		}
		if err := tx.Delete("custody_pending", tied); err != nil {
			return err
		}
		if _, _, handled, err := tx.OrdinaryCustodyPendingHead(1); handled || err != nil {
			t.Fatalf("writer used plain head: %t %v", handled, err)
		}
		got, err := archive.HealthOverview(tx, e.now(), 1)
		if got.Pending != 1 || got.OldestPending != 0 {
			t.Fatalf("writer hid overlay/future age: %+v", got)
		}
		return err
	})
	updateCensusFixture(t, e, func(tx *store.Tx) error { return tx.PutLegacyRaw("custody_pending", "!invalid-first", nil) })
	check(100000, 0, 0, store.ErrIntegrity)
	if err := e.st.View(func(tx *store.Tx) error {
		_, _ = archive.HealthOverview(tx, e.now(), 100000)
		return nil
	}); !errors.Is(err, store.ErrIntegrity) {
		t.Fatalf("ignoring invalid oldest key did not leave a sticky read error: %v", err)
	}
}

func TestHealthPendingHeadNativeAndHistoricalFallback(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	other := nativeReviewAdmit(t, e, "second-web", 1, 1, 1)
	e.advance(5 * time.Second)
	plain := pendingHeadKey(e.now().Add(-2*time.Second), 21)
	older := pendingHeadKey(e.now().Add(-8*time.Second), 22)
	updateCensusFixture(t, e, func(tx *store.Tx) error { return tx.PutLegacyRaw("custody_pending", plain, []byte{1, 7}) })
	archive.RegisterHealthCensus(e.st)
	finishHealthCensus(t, e)
	if got := exactHealthCensus(t, e, 1); got.Pending != 5 || got.OldestPending < 5*time.Second {
		t.Fatalf("ordinary cap must be applied before native count and age: %+v", got)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		_, _, handled, err := tx.OrdinaryCustodyPendingHead(1)
		if handled != (e.dsn != "") {
			t.Fatalf("a live sealed group with no pending rows should not exclude the plain path: %t", handled)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	writeGrouped := func(id, key string, remove bool) {
		t.Helper()
		updateCensusFixture(t, e, func(tx *store.Tx) error {
			if remove {
				return tx.DeleteRelated("custody_pending", key, "records", id)
			}
			slot, err := tx.RecordNativePlacement(id)
			if err != nil {
				return err
			}
			restore, err := tx.RouteGroup(slot, "custody_pending")
			if err != nil {
				return err
			}
			defer restore()
			return tx.PutRaw("custody_pending", key, []byte{1, 1})
		})
	}
	writeGrouped(ids[0], older, false)
	writeGrouped(ids[0], plain, false) // an ordinary override occupies the same key
	if got := exactHealthCensus(t, e, 10); got.Pending != 6 || got.OldestPending != 8*time.Second {
		t.Fatalf("grouped minimum or exact deduplication changed: %+v", got)
	}
	writeGrouped(other[0], older, false)
	for _, read := range []func(*store.Tx, time.Time, int) (archive.Stats, error){archive.Overview, archive.HealthOverview} {
		err := e.st.View(func(tx *store.Tx) error {
			_, err := read(tx, e.now(), 10)
			return err
		})
		if !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
			t.Fatalf("duplicate native keys must raise the original error: %v", err)
		}
	}
	writeGrouped(other[0], older, true)
	writeGrouped(ids[0], older, true)
	writeGrouped(ids[0], plain, true)
	if got := exactHealthCensus(t, e, 10); got.Pending != 5 {
		t.Fatalf("stale historical namespace positive changed count: %+v", got)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		_, _, handled, err := tx.OrdinaryCustodyPendingHead(10)
		if handled {
			t.Fatal("an old namespace positive cannot establish an empty grouped source")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHealthPendingHeadPostgreSQLSnapshotFencesNewGroupAndOrdinaryKeys(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	if e.dsn == "" {
		t.Skip("requires genuine concurrent PostgreSQL read and write snapshots")
	}
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 2)
	e.advance(5 * time.Second)
	plain := pendingHeadKey(e.now().Add(-6*time.Second), 31)
	earlier := pendingHeadKey(e.now().Add(-12*time.Second), 32)
	groupKey := pendingHeadKey(e.now().Add(-20*time.Second), 33)
	updateCensusFixture(t, e, func(tx *store.Tx) error { return tx.PutLegacyRaw("custody_pending", plain, []byte{1, 1}) })
	archive.RegisterHealthCensus(e.st)
	finishHealthCensus(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		count, key, handled, err := tx.OrdinaryCustodyPendingHead(100)
		if !handled || count != 1 || key != plain || err != nil {
			t.Fatalf("before concurrent commit: %d %q %t %v", count, key, handled, err)
		}
		done := make(chan error, 1)
		go func() {
			done <- e.st.Update(func(w *store.Tx) error {
				if err := w.Delete("custody_pending", plain); err != nil {
					return err
				}
				if err := w.PutLegacyRaw("custody_pending", earlier, []byte{1, 1}); err != nil {
					return err
				}
				return w.PutRelatedRaw("custody_pending", groupKey, "records", ids[0], []byte{1, 1})
			})
		}()
		select {
		case err := <-done:
			if err != nil {
				return err
			}
		case <-time.After(5 * time.Second):
			t.Fatal("independent writer did not commit during the read")
		}
		got, err := archive.HealthOverview(tx, e.now(), 100)
		if err != nil || got.Pending != 3 || got.OldestPending != 6*time.Second {
			t.Fatalf("old snapshot mixed directory or index generations: %+v %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := exactHealthCensus(t, e, 100); got.Pending != 4 || got.OldestPending != 20*time.Second {
		t.Fatalf("new snapshot did not see ordinary/grouped rows: %+v", got)
	}
}
