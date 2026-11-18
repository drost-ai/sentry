package detect

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/store"
)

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
	committed := func() []time.Time {
		t.Helper()
		events, _, _, _, err := e.st.ReadEvents(0, 512, 1024, func(event *contract.Event) bool {
			return event.Type == contract.EventEscalationRaised
		})
		if err != nil {
			t.Fatal(err)
		}
		var result []time.Time
		for _, e := range events {
			var data contract.EscalationEventData
			if err := json.Unmarshal(e.Data, &data); err != nil {
				t.Fatal(err)
			}
			result = append(result, data.SourceObservedAt.UTC())
		}
		return result
	}
	if got := committed(); !reflect.DeepEqual(got, expected[:batchSize]) {
		t.Fatal("durable initial escalation decisions differ from ordered input")
	}
	pgtest.Shared(t).Crash(t)
	if e.checkpoint(t) != lastPrepared || !reflect.DeepEqual(committed(), expected[:batchSize]) {
		t.Fatal("WAL replay changed the durable checkpoint or escalation prefix")
	}
	// PostgreSQL can accept reads before the catalog's owner connection
	// has re-established its write fence. Retry while the durable prefix
	// is unchanged, as the deployed detector loop does.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := e.d.ProcessAvailable(); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
		if e.checkpoint(t) != lastPrepared {
			t.Fatal("failed retry advanced the durable checkpoint")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !reflect.DeepEqual(committed(), expected) || e.escalations != len(expected) {
		t.Fatal("resumption skipped, reordered or repeated a decision")
	}
}
