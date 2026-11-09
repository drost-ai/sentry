package archive

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestTerminalArchiveWithoutWorkDoesNotCommitAgain(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: dir, KeyFile: key, Installation: "terminal-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := contract.NewID("sg")
	a := &Archiver{st: st}
	if err := st.Update(func(tx *store.Tx) error {
		return tx.Put(bucketSegments, id, Segment{ID: id, State: StateCommitted, Target: "target", Class: "routine"})
	}); err != nil {
		t.Fatal(err)
	}
	before := st.WriterTime()
	if err := a.advance(context.Background(), work.Lease{}, id); err != nil {
		t.Fatal("read-only no-work completion required writer authority", err)
	}
	if st.WriterTime() != before {
		t.Fatal("no-work terminal read created a write transaction")
	}
	if err := st.Update(func(tx *store.Tx) error { return work.Enqueue(tx, QueueSegments, work.LaneBulk, id, st.Now(), nil) }); err != nil {
		t.Fatal(err)
	}
	if err := a.advance(context.Background(), work.Lease{}, id); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatal("queued terminal cleanup accepted a missing lease", err)
	}
	lease, err := work.Acquire(st, LeaseName, "terminal-owner", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.advance(context.Background(), lease, id); err != nil {
		t.Fatal(err)
	}
	if err := st.View(func(tx *store.Tx) error {
		item, err := work.Get(tx, QueueSegments, id)
		if item != nil {
			t.Fatal("owned repair job not completed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
