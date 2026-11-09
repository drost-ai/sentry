package store

import (
	"context"
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestReviewExhaustedNativeClaimLeavesReadyQueue(t *testing.T) {
	s, group, _, _ := custodyPublicationFixture(t)
	// The fixture reserves every member in the only group. Its durable work
	// owns those members now, so the fresh-cell queue must no longer advertise it.
	groups, err := s.NativeCustodyQueueGroups(context.Background(), false, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 0 {
		t.Fatalf("exhausted native group remains in bounded ready head: %s (%d entries); 64 exhausted heads can permanently hide later groups", group, len(groups))
	}
}

func TestReviewOldHistoryUncommittedClaimCannotBeFreshlyPreparedForPublication(t *testing.T) {
	s, _, claim, original := custodyPublicationFixture(t)
	ref := claim.Reference()
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_native_claim_reuse_review"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, err := s.PrepareCustodyPublication(context.Background(), original.Proof(), []CustodyClaimReference{ref})
	if !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatalf("uncommitted old-history claim was freshly authorized without recovery/rebind: %v", err)
	}
}
