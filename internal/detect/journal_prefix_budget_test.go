package detect

import (
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestDetectorJournalPrefixDefersRowsBeyondItsPayloadBudget(t *testing.T) {
	e := newBatchEnv(t)
	var deferred uint64
	e.write(t, func(tx *store.Tx) error {
		for i := 0; i < batchSize; i++ {
			if _, err := batchObservation(tx, i, true); err != nil {
				return err
			}
		}
		if _, err := batchCustody(tx, 1000); err != nil {
			return err
		}
		var err error
		deferred, err = batchObservation(tx, 1001, true)
		if err != nil {
			return err
		}
		future, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: "demo-web"})
		if err != nil {
			return err
		}
		return tx.PutRaw("journal", store.SeqKey(future.Sequence), []byte("{"))
	})
	if n, err := e.d.ProcessAvailable(); err != nil || uint64(n) != deferred-1 || e.checkpoint(t) != deferred-1 {
		t.Fatalf("complete prefix before deferred observation: n=%d checkpoint=%d err=%v", n, e.checkpoint(t), err)
	}
	if n, err := e.d.ProcessAvailable(); err == nil || n != 0 || e.checkpoint(t) != deferred-1 || e.escalations != batchSize {
		t.Fatalf("later malformed event changed checkpoint or consequences: n=%d progress=%d err=%v", n, e.checkpoint(t), err)
	}
}
