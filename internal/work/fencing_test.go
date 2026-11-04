package work

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestLeaseFromPriorCatalogOpenCannotCommit(t *testing.T) {
	e := newStoreEnv(t)
	s := e.open(t)
	lease, err := Acquire(s, "worker", "old-process", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	generation := s.OpenGeneration()
	s.Close()
	s = e.open(t)
	defer s.Close()
	if s.OpenGeneration() == generation {
		t.Fatal("fixture did not advance catalog ownership")
	}
	err = s.Update(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		return tx.PutRaw("effects", "stale", []byte("should-not-commit"))
	})
	if !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("lease from previous catalog owner committed: %v", err)
	}
}

func TestLeaseCheckPinsTakeoverUntilConsequenceCommits(t *testing.T) {
	t.Setenv("SENTRY_TEST_CATALOG", "postgresql")
	e := newStoreEnv(t)
	s := e.open(t)
	defer s.Close()
	old, err := Acquire(s, "worker", "old-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nextConn, err := pgx.Connect(ctx, e.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer nextConn.Close(context.Background())
	observer, err := pgx.Connect(ctx, e.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(context.Background())
	successor := old
	successor.Owner = "replacement"
	successor.Generation++
	raw, _ := json.Marshal(successor)
	checked := make(chan struct{})
	finish := make(chan struct{})
	oldDone := make(chan error, 1)
	go func() {
		oldDone <- s.Update(func(tx *store.Tx) error {
			if err := old.Check(tx); err != nil {
				return err
			}
			close(checked)
			select {
			case <-finish:
			case <-ctx.Done():
				return ctx.Err()
			}
			return tx.PutRaw("effects", "committed-before-takeover", []byte("yes"))
		})
	}()
	select {
	case <-checked:
	case err := <-oldDone:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	takeover := make(chan error, 1)
	go func() {
		_, err := nextConn.Exec(ctx, "UPDATE sentry_work.catalog_entries SET value=$1 WHERE bucket=$2 AND key=$3", raw, bucketLeases, []byte(old.Name))
		takeover <- err
	}()
	blocked, premature := false, false
	var takeoverErr error
	for !blocked && !premature && ctx.Err() == nil {
		select {
		case takeoverErr = <-takeover:
			premature = true
		default:
		}
		if premature {
			break
		}
		var wait string
		if err := observer.QueryRow(ctx, "SELECT COALESCE(wait_event_type,'') FROM pg_stat_activity WHERE pid=$1", nextConn.PgConn().PID()).Scan(&wait); err != nil {
			break
		}
		blocked = wait == "Lock"
		if !blocked {
			time.Sleep(time.Millisecond)
		}
	}
	close(finish)
	if err := <-oldDone; err != nil {
		t.Fatal(err)
	}
	if !premature {
		select {
		case takeoverErr = <-takeover:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if takeoverErr != nil {
		t.Fatal(takeoverErr)
	}
	if premature || !blocked {
		t.Fatal("takeover committed while the prior checked consequence could still commit afterwards")
	}
	if err := s.Update(old.Check); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("old worker remained authorized: %v", err)
	}
}
