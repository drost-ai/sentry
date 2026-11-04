package store

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

func TestJournalReadContextCancels(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if events, _, _, _, err := s.ReadEventsContext(ctx, 0, 10, 10, nil); !errors.Is(err, context.Canceled) || len(events) != 0 {
		t.Fatalf("cancelled read: %d events, %v", len(events), err)
	}
}

func TestJournalReadDeadlineInterruptsPostgresLockWait(t *testing.T) {
	e := newEnv(t)
	if !e.postgres() {
		t.Skip("PostgreSQL table lock")
	}
	s := e.open(t, nil)
	defer s.Close()
	u, err := url.Parse(e.runtimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(context.Background(), pgtest.Shared(t).SuperDSN(strings.TrimPrefix(u.Path, "/")))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	// Bound the negative control as well: if the reader drops its context,
	// this isolated lock session ends rather than hanging the whole suite.
	if _, err = tx.Exec(context.Background(), "SET LOCAL idle_in_transaction_session_timeout = '2s'"); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(context.Background(), "LOCK TABLE sentry_store.catalog_entries IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, _, _, err = s.ReadEventsContext(ctx, 0, 10, 10, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked read did not honor its deadline: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("cancelled read took %s", time.Since(start))
	}
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := s.ReadEvents(0, 10, 10, nil); err != nil {
		t.Fatalf("reader did not recover: %v", err)
	}
}
