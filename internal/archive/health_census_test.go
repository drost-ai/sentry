package archive_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/store"
)

const archiveSegments = "archive_segments"
const archiveCensus = "archive_segment_census_v1"

func updateCensusFixture(t *testing.T, e *env, fn func(*store.Tx) error) {
	t.Helper()
	if err := e.st.Update(fn); err != nil {
		t.Fatal(err)
	}
}

func seedCensusSegments(t *testing.T, e *env, rows int) {
	t.Helper()
	updateCensusFixture(t, e, func(tx *store.Tx) error {
		s := archive.Segment{State: archive.StateUploaded}
		for i := range rows {
			if err := tx.Put(archiveSegments, fmt.Sprintf("segment-%03d", i), s); err != nil {
				return err
			}
		}
		return nil
	})
}

func finishHealthCensus(t *testing.T, e *env) int {
	t.Helper()
	for pages := 1; pages <= 100; pages++ {
		ready, err := archive.PrepareHealthCensus(t.Context(), e.st)
		if err != nil {
			t.Fatal(err)
		}
		if ready {
			return pages
		}
	}
	t.Fatal("archive census never became ready")
	return 0
}

func exactHealthCensus(t *testing.T, e *env, limit int) archive.Stats {
	t.Helper()
	var got archive.Stats
	if err := e.st.View(func(tx *store.Tx) error {
		now := e.now()
		want, err := archive.Overview(tx, now, limit)
		if err != nil {
			return err
		}
		got, err = archive.HealthOverview(tx, now, limit)
		if err == nil && got != want {
			return fmt.Errorf("live census %+v differs from canonical scan %+v", got, want)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func requireUnavailableHealthCensus(t *testing.T, e *env) {
	t.Helper()
	if err := e.st.View(func(tx *store.Tx) error {
		got, err := archive.HealthOverview(tx, e.now(), 100000)
		if !errors.Is(err, store.ErrArchiveSegmentCensusUnavailable) || got != (archive.Stats{}) {
			return fmt.Errorf("expected unavailable census without current totals, got %+v, %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHealthCensusLegacyTransitionsAndIntegrity(t *testing.T) {
	e := newEnv(t, "local", archive.Config{})
	seedCensusSegments(t, e, 35)
	archive.RegisterHealthCensus(e.st)
	requireUnavailableHealthCensus(t, e)
	ready, err := archive.PrepareHealthCensus(t.Context(), e.st)
	if err != nil || ready {
		t.Fatalf("initial page must stay partial, ready=%t err=%v", ready, err)
	}
	requireUnavailableHealthCensus(t, e)

	updateCensusFixture(t, e, func(tx *store.Tx) error {
		active := archive.Segment{State: archive.StateUploaded}
		committed := archive.Segment{State: archive.StateCommitted}
		changes := []struct {
			key string
			row archive.Segment
		}{
			{"00-inserted-behind", active},
			{"segment-002", committed},
			{"segment-030", committed},
		}
		for _, change := range changes {
			if err := tx.Put(archiveSegments, change.key, change.row); err != nil {
				return err
			}
		}
		if err := tx.Delete(archiveSegments, "segment-003"); err != nil {
			return err
		}
		return tx.Delete(archiveSegments, "segment-031")
	})

	e.reopen()
	archive.RegisterHealthCensus(e.st)
	if pages := finishHealthCensus(t, e); pages != 2 {
		t.Fatalf("legacy backfill did not resume after restart, additional pages=%d", pages)
	}
	want := archive.Stats{Active: 32, Committed: 2}
	if got := exactHealthCensus(t, e, 100000); got != want {
		t.Fatalf("pre/post frontier transitions: got %+v, want %+v", got, want)
	}

	updateCensusFixture(t, e, func(tx *store.Tx) error {
		// A same-state rewrite (such as resource-history compaction)
		// changes the resource row without writing the census.
		if err := tx.Put(archiveSegments, "segment-002", archive.Segment{State: archive.StateCommitted, Entries: []string{"trimmed"}}); err != nil {
			return err
		}
		if tx.WritesIn("meta") != 0 {
			return errors.New("same-state rewrite wrote the census")
		}
		sp := tx.Savepoint()
		if err := tx.Put(archiveSegments, "segment-002", archive.Segment{State: archive.StateConflict}); err != nil {
			return err
		}
		if err := tx.Delete(archiveSegments, "segment-030"); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		return nil
	})
	if got := exactHealthCensus(t, e, 100000); got != want {
		t.Fatalf("savepoint rollback was counted: %+v", got)
	}
	refused := errors.New("rollback entire segment batch")
	err = e.st.Update(func(tx *store.Tx) error {
		if err := tx.Delete(archiveSegments, "segment-002"); err != nil {
			return err
		}
		return refused
	})
	if !errors.Is(err, refused) || exactHealthCensus(t, e, 100000) != want {
		t.Fatalf("transaction rollback changed totals: %v", err)
	}

	updateCensusFixture(t, e, func(tx *store.Tx) error {
		// A valid state paired with a wrongly typed Segment field is still
		// invalid. A decoder that reads only the state would miss it.
		return tx.PutRaw(archiveSegments, "bad", []byte(`{"state":"committed","plaintext_bytes":"wrong"}`))
	})
	requireUnavailableHealthCensus(t, e)
	updateCensusFixture(t, e, func(tx *store.Tx) error { return tx.Delete(archiveSegments, "bad") })
	exactHealthCensus(t, e, 100000)

	updateCensusFixture(t, e, func(tx *store.Tx) error {
		var original struct {
			Census    json.RawMessage `json:"census"`
			Integrity string          `json:"integrity"`
		}
		if ok, err := tx.Get("meta", archiveCensus, &original); err != nil || !ok {
			return fmt.Errorf("read original census, found=%t err=%v", ok, err)
		}
		original.Census = bytes.Replace(original.Census, []byte("[32,2,0,0]"), []byte("[32,3,0,0]"), 1)
		return tx.Put("meta", archiveCensus, original)
	})
	requireUnavailableHealthCensus(t, e)
	finishHealthCensus(t, e)
	exactHealthCensus(t, e, 100000)
	updateCensusFixture(t, e, func(tx *store.Tx) error { return tx.Delete("meta", archiveCensus) })
	requireUnavailableHealthCensus(t, e)
	finishHealthCensus(t, e)
	exactHealthCensus(t, e, 100000)
}

func TestHealthCensusRestartMutationFencesPreviousCheckpoint(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows int
	}{
		{"ready", 3},
		{"partial", 35},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "local", archive.Config{})
			seedCensusSegments(t, e, tc.rows)
			archive.RegisterHealthCensus(e.st)
			firstComplete, err := archive.PrepareHealthCensus(t.Context(), e.st)
			if err != nil || firstComplete != (tc.name == "ready") {
				t.Fatalf("unexpected initial checkpoint: %t %v", firstComplete, err)
			}
			e.reopen()
			archive.RegisterHealthCensus(e.st)
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := archive.PrepareHealthCensus(canceled, e.st); err == nil {
				t.Fatal("canceled preparation adopted previous owner's census")
			}
			// A refused mutation cannot discard the old checkpoint.
			refused := errors.New("refuse first mutation")
			err = e.st.Update(func(tx *store.Tx) error {
				if err := tx.Delete(archiveSegments, "segment-000"); err != nil {
					return err
				}
				return refused
			})
			if !errors.Is(err, refused) {
				t.Fatal(err)
			}
			updateCensusFixture(t, e, func(tx *store.Tx) error {
				if tx.GetRaw("meta", archiveCensus) == nil {
					return errors.New("rolled-back mutation invalidated prior census")
				}
				return tx.Put(archiveSegments, "segment-000", archive.Segment{State: archive.StateConflict})
			})
			requireUnavailableHealthCensus(t, e)
			pages := finishHealthCensus(t, e)
			if tc.name == "partial" && pages != 3 {
				t.Fatalf("unproven partial predecessor was reused, pages=%d", pages)
			}
			got := exactHealthCensus(t, e, 100000)
			if got.Active != tc.rows-1 || got.Conflicts != 1 {
				t.Fatalf("lost pre-adoption committed transition: %+v", got)
			}
		})
	}
}

func TestHealthCensusRejectedInterveningLegacyOwner(t *testing.T) {
	e := newEnv(t, "local", archive.Config{})
	seedCensusSegments(t, e, 35)
	archive.RegisterHealthCensus(e.st)
	finishHealthCensus(t, e)
	e.reopen() // predecessor-equivalent store opens without starting a census
	e.reopen()
	archive.RegisterHealthCensus(e.st)
	requireUnavailableHealthCensus(t, e)
	if got := finishHealthCensus(t, e); got != 3 {
		t.Fatalf("intervening unclassified owner was trusted: pages=%d", got)
	}
	exactHealthCensus(t, e, 100000)
}

func TestHealthCensusPreservesOrdinaryPendingBound(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Hour})
	archive.RegisterHealthCensus(e.st)
	finishHealthCensus(t, e)
	first := e.now()
	for i := range 3 {
		e.commit(fmt.Sprintf("/census-pending/%d", i), []byte("evidence"))
		e.advance(time.Second)
	}
	for _, limit := range []int{2, 100000} {
		got := exactHealthCensus(t, e, limit)
		if got.Pending != min(limit, 3) || got.OldestPending != e.now().Sub(first) {
			t.Fatalf("pending count or age changed: %+v", got)
		}
	}
}
