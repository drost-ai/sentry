package q01bench

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestJournalLoopDeadlinePreservesDrainBoundaryClassification(t *testing.T) {
	// No backend is needed: expiry between pages must have the same error
	// identity as a read cancelled at its context deadline. The previous
	// plain string error incorrectly aborted intentional end-of-drain cuts.
	b := &bench{scanned: 7}
	boundary := time.Now().Add(-time.Second)
	err := b.readJournalTo(9, boundary)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("loop deadline lost context identity", err)
	}
	if !drainBoundaryReached(err, boundary, true) {
		t.Fatal("configured drain boundary became a failed observer", err)
	}
	if drainBoundaryReached(err, boundary, false) {
		t.Fatal("ordinary read timeout was masked as a drain boundary")
	}
	if drainBoundaryReached(err, time.Now().Add(time.Minute), true) {
		t.Fatal("early timeout was masked before drain end")
	}
	if drainBoundaryReached(errors.New("catalog read failed"), boundary, true) {
		t.Fatal("catalog failure was masked as a drain boundary")
	}
}
