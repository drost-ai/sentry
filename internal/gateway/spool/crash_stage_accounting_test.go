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
