package spool

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestRecoverCountsUncommittedTwoBodyCaptureOnceAndIgnoresCommittedMarker(t *testing.T) {
	dir, key := paths(t)
	s := newSpool(t, dir, key)

	committed := s.TrackedCapture()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	if _, err := s.Seal(committed, httpRecord()); err != nil {
		t.Fatal(err)
	}
	close(stop)
	<-done
	// A commit can finish immediately before process death, leaving the
	// open marker present until the sealer caller cleans it up.
	if err := os.WriteFile(committed.markerPath(), nil, 0600); err != nil {
		t.Fatal(err)
	}

	abandoned := s.TrackedCapture()
	for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
		if _, err := io.WriteString(abandoned.Writer(part), "synthetic body"); err != nil {
			t.Fatal(err)
		}
	}
	abandoned.Finish()
	// Represent the exact file state after both renames, before the
	// catalog transaction publishes the record.
	for _, part := range abandoned.parts {
		if err := os.Rename(part.path, filepath.Join(dir, "sealed", filepath.Base(part.path))); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := newSpool(t, dir, key)
	defer reopened.Close()
	stats := reopened.Stats()
	if stats.AbandonedOnOpen != 1 || stats.OrphansOnOpen != 2 || stats.GapRequests != 1 ||
		stats.GapTotals[GapAbandoned].Requests != 1 || stats.PendingRecords != 1 {
		t.Fatalf("recovery must preserve one committed record and count one abandoned capture: %+v", stats)
	}
}

func TestSealRenameFailureRemovesStagingAndPublishesNoRecord(t *testing.T) {
	dir, key := paths(t)
	s := newSpool(t, dir, key)
	defer s.Close()
	capture := s.TrackedCapture()
	for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
		io.WriteString(capture.Writer(part), "synthetic body")
	}
	capture.Finish()
	blocker := filepath.Join(dir, "sealed", capture.id+"."+contract.PartResponseBody+".ssb")
	if err := os.Mkdir(blocker, 0700); err != nil {
		t.Fatal(err)
	}
	job := &sealJob{capture: capture, rec: httpRecord(), done: make(chan sealResult, 1)}
	s.sealBatch([]*sealJob{job})
	if result := <-job.done; result.err == nil || result.seq != 0 {
		t.Fatalf("partial rename published a sequence: %+v", result)
	}
	if got := s.Stats(); got.PendingRecords != 0 || got.UsedBytes != 0 || got.GapTotals[GapWriteErr].Requests != 1 {
		t.Fatalf("failed seal changed custody accounting: %+v", got)
	}
	open, err := os.ReadDir(filepath.Join(dir, "open"))
	if err != nil || len(open) != 0 {
		t.Fatalf("open staging was not cleaned: %v %v", open, err)
	}
	sealed, err := os.ReadDir(filepath.Join(dir, "sealed"))
	if err != nil || len(sealed) != 1 || sealed[0].Name() != filepath.Base(blocker) {
		t.Fatalf("owned files must be removed without modifying the blocker: %v %v", sealed, err)
	}
}
