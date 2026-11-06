package archive_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestOldCustodyTimerCannotConsumeNewRemoteCheck(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute, OverdueAfter: 10 * time.Minute})
	id := e.commit("/old-custody-timer", []byte("preserve the fresh remote check"))
	e.advance(11 * time.Minute)
	old := e.item(archive.QueueCustody, id)
	if old == nil || old.DueAt.After(e.now()) {
		t.Fatal("missing due initial timer")
	}
	lease, err := work.Acquire(e.st, archive.ReconcilerLease, "paused-custody-worker", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// The archiver finishes while the reconciler is paused. It legitimately
	// completes the old timer, then a cold read requests a new remote check.
	e.archiveAll()
	if e.item(archive.QueueCustody, id) != nil {
		t.Fatal("archiver did not complete initial timer")
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, archive.QueueCustody, work.LaneControl, id, e.now(), map[string]bool{"remote": true})
	}); err != nil {
		t.Fatal(err)
	}
	fresh := e.item(archive.QueueCustody, id)
	if fresh == nil || fresh.ID == old.ID {
		t.Fatal("fixture did not create a new check")
	}
	if err := e.ar.Reconcile(ctx, lease, *old); !errors.Is(err, work.ErrItemChanged) {
		t.Fatalf("stale custody request was not rejected: %v", err)
	}
	got := e.item(archive.QueueCustody, id)
	if got == nil || got.ID != fresh.ID || !bytes.Equal(got.Payload, fresh.Payload) {
		t.Fatalf("old custody timer consumed new remote check: got %+v want %+v", got, fresh)
	}
	if e.custody(id).State != contract.ArchiveCommitted {
		t.Fatal("stale timer changed custody")
	}
}
