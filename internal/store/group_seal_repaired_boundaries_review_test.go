package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

// These fields are deliberately outside memberFromRecord's signed DTO. The
// preparation boundary must still reject their corruption before signing pages.
func TestReviewSealPrepareRejectsUnsignedRowScopeAndAvailability(t *testing.T) {
	for _, kind := range []string{"target", "format", "raw-expired", "raw-evicted"} {
		t.Run(kind, func(t *testing.T) {
			s, id, ids := sealedMembershipFixture(t, 2)
			if err := s.Update(func(tx *Tx) error {
				native, err := tx.nativeGroups()
				if err != nil {
					return err
				}
				raw, err := native.GetGroup(id+"_d", bucketRecords, []byte(ids[0]))
				if err != nil {
					return err
				}
				var row recordEntry
				if err := json.Unmarshal(raw, &row); err != nil {
					return err
				}
				switch kind {
				case "target":
					row.Target = "another-target"
				case "format":
					row.Format = "another-format"
				case "raw-expired":
					at := time.Now().UTC()
					row.ExpiredAt = &at
				case "raw-evicted":
					at := time.Now().UTC()
					row.EvictedAt = &at
				}
				// The immutable signed member itself is still valid: this test
				// specifically exercises the separate current-row validation.
				g, err := tx.EvidenceGroup(id)
				if err != nil {
					return err
				}
				if err := s.validateCustodyMember(g, memberFromRecord(&row)); err != nil {
					t.Fatal("fixture changed signed fields", err)
				}
				raw, err = json.Marshal(row)
				if err != nil {
					return err
				}
				return native.PutGroup(id+"_d", bucketRecords, []byte(ids[0]), raw)
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.prepareGroupCustodySeal(id); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("prepared inadmissible current row (%s): %v", kind, err)
			}
		})
	}
}

func TestReviewPreparedSealCannotActivateAcrossCurrentHistoryChange(t *testing.T) {
	s, id, _ := sealedMembershipFixture(t, 2)
	p, err := s.prepareGroupCustodySeal(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		done, err := tx.stageCustodySeal(p)
		if err == nil && !done {
			t.Fatal("small fixture should stage all pages")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_unpublished_seal_review"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.activateCustodySeal(p) }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatalf("old-history unpublished root activated: %v", err)
	}
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal("fresh-history preparation did not recover", err)
	}
	if err := s.View(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(id)
		if err != nil {
			return err
		}
		if h.History == p.head.History || h.History != tx.ArchivePlacementHistory() {
			t.Fatal("new root retained stale preparation history")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
