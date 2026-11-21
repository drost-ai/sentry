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
// can still hand out a connection from before the restart. Retry only failures
// that occurred before the database received BEGIN. The first successful read
// is returned to the caller for the original, exact durability assertions.
func readAfterPostgresRestart[T any](t *testing.T, deadline time.Time, read func() (T, error)) T {
	t.Helper()
	for {
		value, err := read()
		if err == nil {
			return value
		}
		var catalogErr *pgcat.Error
		if !errors.As(err, &catalogErr) || catalogErr.Op != "begin" ||
			catalogErr.Code != "" || !pgconn.SafeToRetry(catalogErr) || !time.Now().Before(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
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
