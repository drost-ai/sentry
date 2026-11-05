package writerdiag

import (
	"errors"
	"testing"
)

func TestScopeDisabledAtEntryStaysUnrecorded(t *testing.T) {
	Enable(false)
	Reset()
	end := Begin(ClassMetadata, PhaseMetadataJournal)
	Enable(true)
	defer Enable(false)
	end()
	if s := Take(); len(s.Phases) != 0 {
		t.Fatalf("disabled operation was recorded: %+v", s)
	}
}

func TestScopeRecordsFailedAttemptAsNestedWork(t *testing.T) {
	Enable(true)
	Reset()
	defer Enable(false)
	failure := errors.New("aborted attempt")
	phases := []string{PhaseMetadataJournal, PhaseMetadataOutcomes, PhaseMetadataPairs, PhaseMetadataTombstones, PhaseMetadataReceipts}
	for _, phase := range phases {
		err := func() error {
			defer Begin(ClassMetadata, phase)()
			return failure
		}()
		if !errors.Is(err, failure) {
			t.Fatal("diagnostic changed the operation result")
		}
	}
	s := Take()
	if len(s.Phases) != len(phases) {
		t.Fatalf("missing failed-attempt time: %+v", s)
	}
	for _, p := range s.Phases {
		if p.Class != ClassMetadata || p.N != 1 || p.Sum < 0 || PhaseNesting[p.Phase] != PhaseCallback {
			t.Fatalf("incorrect phase or nesting: %+v", p)
		}
	}
}
