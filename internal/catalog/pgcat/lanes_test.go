package pgcat

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/pgtest"
)

func openLanes(t *testing.T, db *pgtest.Database, lanes int) *Backend {
	t.Helper()
	b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, ExperimentalWriterLanes: lanes})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestThreeWriterLanesOverlapAndRetryTheWholeConflict(t *testing.T) {
	_, db := setup(t)
	b := openLanes(t, db, 3)
	if b.Describe().WriterLanes != 3 {
		t.Fatal("experimental mode not reported")
	}
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("lanes", []byte("counter"), []byte("0")) }); err != nil {
		t.Fatal(err)
	}
	arrived := make(chan catalog.WriteLane, 3)
	release := make(chan struct{})
	results := make(chan error, 3)
	var invocations atomic.Int32
	// The three lanes with a writer each; interactive work shares the control writer.
	for _, lane := range []catalog.WriteLane{catalog.LaneControl, catalog.LaneIngest, catalog.LaneRetention} {
		go func(lane catalog.WriteLane) {
			first := true
			results <- b.Update(catalog.WithWriteLane(ctx, lane), func(tx catalog.Tx) error {
				invocations.Add(1)
				raw, err := tx.Get("lanes", []byte("counter"))
				if err != nil {
					return err
				}
				value, err := strconv.Atoi(string(raw))
				if err != nil {
					return err
				}
				if first {
					first = false
					arrived <- lane
					<-release
				}
				return tx.Put("lanes", []byte("counter"), []byte(strconv.Itoa(value+1)))
			})
		}(lane)
	}
	for range 3 {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			close(release)
			for range 3 {
				<-results
			}
			t.Fatal("three real SERIALIZABLE transactions did not overlap")
		}
	}
	close(release)
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	stats := b.WriterStats()
	if stats.Mode != 3 || stats.Peak != 3 || stats.Active != 0 || len(stats.Lanes) != 3 {
		t.Fatalf("writer diagnostics: %+v", stats)
	}
	if invocations.Load() < 5 || b.Retries() < 2 {
		t.Fatalf("conflict was not retried as a whole: invocations=%d retries=%d", invocations.Load(), b.Retries())
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		got, err := tx.Get("lanes", []byte("counter"))
		if err == nil && string(got) != "3" {
			t.Errorf("lost shared update: %q", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestWriterLaneSerializationAndQueueCancellation(t *testing.T) {
	for _, mode := range []int{0, 1, 3} {
		t.Run(strconv.Itoa(mode), func(t *testing.T) {
			_, db := setup(t)
			b := openLanes(t, db, mode)
			started, release := make(chan struct{}), make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- b.Update(catalog.WithWriteLane(ctx, catalog.LaneIngest), func(catalog.Tx) error { close(started); <-release; return nil })
			}()
			<-started
			lane := catalog.LaneRetention
			if mode == 3 {
				lane = catalog.LaneIngest
			}
			deadline, cancel := context.WithTimeout(catalog.WithWriteLane(ctx, lane), 50*time.Millisecond)
			defer cancel()
			called := false
			err := b.Update(deadline, func(catalog.Tx) error { called = true; return nil })
			close(release)
			if firstErr := <-result; firstErr != nil {
				t.Fatal(firstErr)
			}
			if !errors.Is(err, context.DeadlineExceeded) || called {
				t.Fatalf("queued callback ran or ignored cancellation: %v called=%v", err, called)
			}
		})
	}
}

func TestInvalidWriterLaneCannotRun(t *testing.T) {
	_, db := setup(t)
	b := openLanes(t, db, 3)
	if err := b.Update(catalog.WithWriteLane(ctx, catalog.LaneCount), func(catalog.Tx) error { t.Error("invalid lane callback ran"); return nil }); err == nil {
		t.Fatal("invalid lane accepted")
	}
}
