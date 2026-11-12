package retention

import (
	"testing"
	"time"
)

// Replay the causal sequence seen on the aged run: an expensive selection
// followed by many cheap bookkeeping transactions. The latter must not make
// the next selection large again before selection itself supplies feedback.
func TestCheapRetentionWorkCannotEraseSelectionBackoff(t *testing.T) {
	s := &Service{}
	initial := s.selectionBatchSize(KindRaw)
	s.mu.Lock()
	s.adjustBatchLocked(2205*time.Millisecond, WriterBudget, 0, true)
	s.mu.Unlock()
	backedOff := s.selectionBatchSize(KindRaw)
	if backedOff >= initial {
		t.Fatal("expensive selection did not back off")
	}
	for i := 0; i < 100; i++ {
		s.mu.Lock()
		s.adjustBatchLocked(time.Millisecond, WriterBudget, -1, true)
		s.mu.Unlock()
	}
	if got := s.selectionBatchSize(KindRaw); got != backedOff {
		t.Fatalf("unrelated cheap updates erased selection backoff: %d -> %d", backedOff, got)
	}
	for i := 0; i < 100; i++ {
		s.mu.Lock()
		s.adjustBatchLocked(time.Millisecond, WriterBudget, 0, false)
		s.adjustBatchLocked(time.Millisecond, WriterBudget, 1, true)
		s.mu.Unlock()
	}
	if got := s.selectionBatchSize(KindRaw); got != backedOff {
		t.Fatalf("empty raw or cheap derived work erased raw backoff: %d -> %d", backedOff, got)
	}
	if s.batchSize() != passBatch {
		t.Fatal("selection backoff incorrectly constrained independent dispatch work")
	}
	for i := 0; i < 100; i++ {
		s.mu.Lock()
		s.adjustBatchLocked(time.Millisecond, WriterBudget, 0, true)
		s.mu.Unlock()
	}
	if got := s.selectionBatchSize(KindRaw); got > selectionBatchLimit || got <= backedOff {
		t.Fatal("selection feedback did not recover within its own work bound", got)
	}
}
