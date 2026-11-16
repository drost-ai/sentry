package store

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
)

func threeLaneStore(t *testing.T) *Store {
	t.Helper()
	e := newEnv(t)
	if e.runtimeDSN == "" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: pgSchema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		e.runtimeDSN = db.RuntimeDSN
	}
	st, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, CatalogFactory: func() (catalog.Backend, error) {
		return pgcat.Open(context.Background(), pgcat.Options{DSN: e.runtimeDSN, Schema: pgSchema, AllowInsecureLocal: true, ExperimentalWriterLanes: 3})
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestGroupedWriterLanesOverlapAndPublishOneOrderedHistory(t *testing.T) {
	st := threeLaneStore(t)
	arrived, release, finished := make(chan catalog.WriteLane, 3), make(chan struct{}), make(chan error, 3)
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	var receipts [3]contract.Event
	// The three lanes with a writer each; interactive work shares the control writer.
	for _, lane := range []catalog.WriteLane{catalog.LaneControl, catalog.LaneIngest, catalog.LaneRetention} {
		go func(lane catalog.WriteLane) {
			first := true
			finished <- st.UpdateGroupedLane(lane, func(tx *Tx) error {
				// Read the shared journal head before blocking; all first
				// attempts see the same snapshot, forcing real SSI retries.
				tx.Head()
				if first {
					first = false
					arrived <- lane
					<-release
				}
				event, err := tx.AppendEvent(contract.Event{Type: contract.EventGrantChanged, Subject: contract.Subject{Kind: "test", ID: lane.String()}})
				receipts[lane] = event // attempt-local replacement, never append
				return err
			})
		}(lane)
	}
	for range 3 {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			unblock()
			for range 3 {
				<-finished
			}
			t.Fatal("group queues serialized different lanes")
		}
	}
	unblock()
	for range 3 {
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
	}
	events, _, head, _, err := st.ReadEvents(0, 10, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || head != 3 {
		t.Fatalf("journal=%+v head=%d", events, head)
	}
	for i, event := range events {
		if event.Sequence != uint64(i+1) {
			t.Fatalf("noncontiguous journal: %+v", events)
		}
		found := false
		for _, receipt := range receipts {
			if receipt.Subject.ID == event.Subject.ID && receipt.Sequence == event.Sequence {
				found = true
			}
		}
		if !found {
			t.Fatalf("receipt escaped an aborted snapshot: %+v vs %+v", event, receipts)
		}
	}
	if err := st.View(func(tx *Tx) error { return tx.ValidateJournalAccounting() }); err != nil {
		t.Fatal(err)
	}
}
