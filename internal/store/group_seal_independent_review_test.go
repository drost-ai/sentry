package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestReviewSealRetryDoesNotAcceptCorruptExistingRoot(t *testing.T) {
	s, id, _ := sealedMembershipFixture(t, 3)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		h, err := tx.GroupCustodySeal(id)
		if err != nil {
			return err
		}
		h.Count++
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return native.PutGroup(id+"_d", custodySealState, []byte("head/"+id), mustJSONReviewSeal(t, h))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.GroupCustodySeal(id); return err }); !errors.Is(err, ErrIntegrity) {
		t.Fatal("fixture did not corrupt authenticated root", err)
	}
	if err := s.SealGroupCustody(context.Background(), id); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("idempotent activation reported success for corrupt existing root: %v", err)
	}
}

func TestReviewSealRetryAfterHistoryRotationUsesRetainedValidRoot(t *testing.T) {
	s, id, _ := sealedMembershipFixture(t, 3)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_seal_retry_history"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.GroupCustodyMembers(id, 1, 3); return err }); err != nil {
		t.Fatal("retained origin root should remain readable with unchanged physical binding", err)
	}
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatalf("existing valid root cannot complete idempotent work after current-history rotation: %v", err)
	}
}

func TestReviewSealGetterRejectsOwnUnflushedRecordMutation(t *testing.T) {
	s, id, ids := sealedMembershipFixture(t, 3)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	abort := errors.New("rollback own base mutation")
	err := s.Update(func(tx *Tx) error {
		var row recordEntry
		if _, err := tx.readRecordEntry(ids[0], &row); err != nil {
			return err
		}
		row.Kind = "wrong"
		if err := tx.Put(bucketRecords, ids[0], row); err != nil {
			return err
		}
		if _, err := tx.GroupCustodySeal(id); err == nil {
			t.Error("certificate getter accepted own unflushed changed base record")
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
}

func mustJSONReviewSeal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
