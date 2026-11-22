package detect

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// The server's readiness check uses a fresh connection. The application pool
// can still hand out a connection from before the restart. A stale session
// can fail before BEGIN is sent, or return PostgreSQL admin_shutdown (57P01)
// instead of starting this read-only transaction. The first successful read
// is returned to the caller for the original, exact durability assertions.
func readAfterPostgresRestart[T any](t *testing.T, deadline time.Time, read func() (T, error)) T {
	t.Helper()
	for {
		value, err := read()
		if err == nil {
			return value
		}
		if !isRestartReadBeginFailure(err) || !time.Now().Before(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func isRestartReadBeginFailure(err error) bool {
	var catalogErr *pgcat.Error
	return errors.As(err, &catalogErr) && catalogErr.Op == "begin" &&
		(catalogErr.Code == "57P01" || catalogErr.Code == "" && pgconn.SafeToRetry(catalogErr))
}

func TestRestartReadBeginFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"stale session on begin", &pgcat.Error{Op: "begin", Code: "57P01"}, true},
		{"shutdown during a read", &pgcat.Error{Op: "reader owner check", Code: "57P01"}, false},
		{"unrelated server error", &pgcat.Error{Op: "begin", Code: "28P01"}, false},
		{"unclassified transport error", &pgcat.Error{Op: "begin"}, false},
		{"noncatalog error", errors.New("reported error mentions 57P01"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRestartReadBeginFailure(tc.err); got != tc.want {
				t.Fatalf("retry=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestRestartReadReturnsFirstSuccessfulCheckpoint(t *testing.T) {
	const want uint64 = 16
	calls := 0
	got := readAfterPostgresRestart(t, time.Now().Add(time.Second), func() (uint64, error) {
		calls++
		switch calls {
		case 1:
			return 0, &pgcat.Error{Op: "begin", Code: "57P01"}
		case 2:
			return want - 1, nil
		default:
			return want, nil
		}
	})
	if calls != 2 || got != want-1 {
		t.Fatalf("read=%d after %d calls; the first observed checkpoint must remain available for the durability assertion", got, calls)
	}
}

func TestDetectorJournalPrefixSurvivesPostgreSQLCrash(t *testing.T) {
	e := newBatchEnv(t)
	if e.db == nil {
		t.Skip("requires owned PostgreSQL process")
	}
	var expected []time.Time
	var lastPrepared uint64
	e.write(t, func(tx *store.Tx) error {
		for i := 0; i <= batchSize; i++ {
			seq, err := batchObservation(tx, i, true)
			if err != nil {
				return err
			}
			obs, _, err := tx.SensorObservation(batchID(i))
			if err != nil {
				return err
			}
			expected = append(expected, obs.Times.ObservedAt.UTC())
			if i == batchSize-1 {
				lastPrepared = seq
			}
		}
		return nil
	})
	if n, err := e.d.ProcessAvailable(); err != nil || uint64(n) != lastPrepared || e.checkpoint(t) != lastPrepared {
		t.Fatalf("first durable prefix n=%d checkpoint=%d err=%v", n, e.checkpoint(t), err)
	}
	committed := func() ([]time.Time, error) {
		t.Helper()
		events, _, _, _, err := e.st.ReadEvents(0, 512, 1024, func(event *contract.Event) bool {
			return event.Type == contract.EventEscalationRaised
		})
		if err != nil {
			return nil, err
		}
		var result []time.Time
		for _, e := range events {
			var data contract.EscalationEventData
			if err := json.Unmarshal(e.Data, &data); err != nil {
				return nil, err
			}
			result = append(result, data.SourceObservedAt.UTC())
		}
		return result, nil
	}
	initial, err := committed()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(initial, expected[:batchSize]) {
		t.Fatal("durable initial escalation decisions differ from ordered input")
	}
	pgtest.Shared(t).Crash(t)
	deadline := time.Now().Add(10 * time.Second)
	checkpoint := func() (uint64, error) {
		var position uint64
		err := e.st.View(func(tx *store.Tx) error {
			position = tx.Checkpoint(CheckpointName)
			return nil
		})
		return position, err
	}
	if readAfterPostgresRestart(t, deadline, checkpoint) != lastPrepared ||
		!reflect.DeepEqual(readAfterPostgresRestart(t, deadline, committed), expected[:batchSize]) {
		t.Fatal("WAL replay changed the durable checkpoint or escalation prefix")
	}
	// PostgreSQL can accept reads before the catalog's owner connection
	// has re-established its write fence. Retry while the durable prefix
	// is unchanged, as the deployed detector loop does.
	for {
		if _, err := e.d.ProcessAvailable(); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
		if readAfterPostgresRestart(t, deadline, checkpoint) != lastPrepared {
			t.Fatal("failed retry advanced the durable checkpoint")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !reflect.DeepEqual(readAfterPostgresRestart(t, deadline, committed), expected) || e.escalations != len(expected) {
		t.Fatal("resumption skipped, reordered or repeated a decision")
	}
}
