package lifecyclecohort

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestConcurrentAcceptedProtectionSurvivesRetirement(t *testing.T) {
	f := database(t, "postgresql")
	r := repository(t, f.db)
	s := sampleSource()
	ms := members(1)
	seed(t, f.db, s, ms)
	id, err := r.Publish(testContext, s, ms, claimSource)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(testContext, 10*time.Second)
	defer cancel()
	observed, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	var calls atomic.Int32
	type answer struct {
		result Result
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		v, err := r.Retire(catalog.WithWriteLane(ctx, catalog.LaneRetention), id, func(tx catalog.Tx, s Source, ms []Member) ([]bool, error) {
			decision, err := currentDecisions(tx, s, ms)
			if calls.Add(1) == 1 {
				close(observed)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return decision, err
		})
		done <- answer{v, err}
	}()
	select {
	case <-observed:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// A legitimate protection transaction checks that its record still exists.
	// This read and retirement's guard read form a real SSI conflict if both
	// attempt to commit the now-unsafe deletion and the accepted protection.
	err = f.db.Update(catalog.WithWriteLane(ctx, catalog.LaneControl), func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		if _, _, err := r.read(tx, s.identity(ms[0].Sequence)); err != nil {
			return err
		}
		g := ready()
		g.Protected = true
		return putJSON(tx, guardBucket, s.identity(ms[0].Sequence).EvidenceID(), g)
	})
	if err != nil {
		t.Fatal("protection was not accepted", err)
	}
	once.Do(func() { close(release) })
	var got answer
	select {
	case got = <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if got.err != nil || got.result.Complete || got.result.Retired != 0 || got.result.Retained != 1 || calls.Load() < 2 {
		t.Fatal("accepted protection was ignored", calls.Load(), got)
	}
	if err := r.Check(testContext, s.identity(ms[0].Sequence)); err != nil {
		t.Fatal(err)
	}
}

type rootSignalBackend struct {
	catalog.Backend
	reached chan struct{}
	once    sync.Once
}
type rootSignalTx struct {
	catalog.Tx
	parent *rootSignalBackend
}

func (t *rootSignalTx) Put(b string, k, v []byte) error {
	if b == rootBucket {
		t.parent.once.Do(func() { close(t.parent.reached) })
	}
	return t.Tx.Put(b, k, v)
}
func (b *rootSignalBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(&rootSignalTx{Tx: tx, parent: b}) })
}
func TestHistoryChangeWaitsForActiveRetirementAttempt(t *testing.T) {
	f := database(t, "postgresql")
	r := repository(t, f.db)
	s := sampleSource()
	ms := members(1)
	seed(t, f.db, s, ms)
	id, err := r.Publish(testContext, s, ms, claimSource)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(testContext, 10*time.Second)
	defer cancel()
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	retired := make(chan error, 1)
	go func() {
		_, err := r.Retire(catalog.WithWriteLane(ctx, catalog.LaneRetention), id, func(tx catalog.Tx, s Source, ms []Member) ([]bool, error) {
			close(reached)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return currentDecisions(tx, s, ms)
		})
		retired <- err
	}()
	select {
	case <-reached:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	signal := &rootSignalBackend{Backend: f.db, reached: make(chan struct{})}
	changer := *r
	changer.db = signal
	type historyAnswer struct {
		repo *Repository
		err  error
	}
	changed := make(chan historyAnswer, 1)
	go func() {
		current, err := changer.Reincarnate(catalog.WithWriteLane(ctx, catalog.LaneControl))
		changed <- historyAnswer{current, err}
	}()
	select {
	case <-signal.reached:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	admin, err := pgx.Connect(ctx, f.server.SuperDSN(f.database.Name))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(testContext)
	blocked := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='active' AND wait_event_type='Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			blocked = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("history mutation did not wait for the active transaction's shared fence")
	}
	select {
	case err := <-changed:
		t.Fatal("history committed before retirement released its fence", err)
	default:
	}
	once.Do(func() { close(release) })
	var retirementErr error
	select {
	case retirementErr = <-retired:
		// SSI may abort the old attempt; after history changes its retry
		// must refuse. Both serial orders are safe and checked below.
		if retirementErr != nil && !errors.Is(retirementErr, ErrHistory) {
			t.Fatal(retirementErr)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var current *Repository
	select {
	case answer := <-changed:
		if answer.err != nil {
			t.Fatal(answer.err)
		}
		current = answer.repo
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, readErr := current.Read(testContext, s.identity(ms[0].Sequence))
	if retirementErr == nil && !errors.Is(readErr, ErrUnavailable) {
		t.Fatal("committed retirement missing", readErr)
	}
	if errors.Is(retirementErr, ErrHistory) && readErr != nil {
		t.Fatal("aborted retirement lost facts", readErr)
	}
	if _, err := r.Retire(testContext, id, currentDecisions); !errors.Is(err, ErrHistory) {
		t.Fatal("old context accepted after history changed", err)
	}
}
