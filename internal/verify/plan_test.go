package verify

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

// TestPlanUsesCallerTransactionDuringCatalogGrowth is the PF-12 LEAD-01
// regression: a catalog write that grows the file waits (in bbolt's remap)
// for every open read. If planning opened a second read inside the
// verifier's transaction, that read would queue behind the writer while the
// writer waits for the outer read: a deadlock. Planning must finish while
// the writer is still waiting.
func TestPlanUsesCallerTransactionDuringCatalogGrowth(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "master.key")
	if _, err := seal.GenerateKeyFile(key, "review"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: filepath.Join(dir, "state"), KeyFile: key, Installation: "review"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	polID := contract.NewID("po")
	act := contract.Action{Type: contract.ActionRequestDeny, PolicyID: polID, PolicyRevision: 1, Request: &contract.ActionRequest{Deny: &contract.RequestPredicate{Methods: []string{"GET"}}}}
	if err = st.Update(func(tx *store.Tx) error {
		return tx.Put("policy_revisions", fmt.Sprintf("%s\x00%08d", polID, 1), contract.GatewayPolicy{PolicyID: polID, Revision: 1})
	}); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	v := New(st, action.New(st, logger), nil, nil, logger)
	writerDone := make(chan error, 1)
	innerDone := make(chan error, 1)
	blocked := false
	observedWriterWait := false
	err = st.View(func(tx *store.Tx) error {
		go func() {
			writerDone <- st.Update(func(w *store.Tx) error { return w.PutRaw("review_growth", "large", bytes.Repeat([]byte("x"), 32<<20)) })
		}()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			if strings.Contains(string(buf[:n]), "go.etcd.io/bbolt.(*DB).mmap") {
				observedWriterWait = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !observedWriterWait {
			return fmt.Errorf("did not observe controlled catalog-growth writer waiting")
		}
		// The plan method Verifier.Verify calls from inside its Store.View.
		go func() { _, e := v.plan(tx, contract.TargetConfig{}, act, false); innerDone <- e }()
		select {
		case e := <-innerDone:
			innerDone <- e
		case <-time.After(500 * time.Millisecond):
			blocked = true
		}
		// Releasing the outer read lets the queued writer finish. Verify
		// itself could not release it while a nested read was blocked, so
		// the test releases it to stay bounded either way.
		return nil
	})
	if e := <-writerDone; e != nil {
		t.Fatal(e)
	}
	if err != nil {
		t.Fatal(err)
	}
	if e := <-innerDone; e != nil {
		t.Fatal(e)
	}
	if blocked {
		t.Fatal("Verifier.plan blocked behind a growth writer while the caller held its read transaction: nested transaction")
	}
}
