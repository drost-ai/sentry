package store

import (
	"bytes"
	"context"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"testing"
	"time"
)

func TestReviewMultiArchiveHintsReadOrdinaryExceptionsBeforeAnyNativePin(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	s.EnableMultiGroupPrefetchExperiment()
	now := time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	a := commitSensor(t, s, 1)
	now = now.Add(2 * time.Second)
	b := commitSensor(t, s, 2)
	ids := []string{a, b}
	hints := ArchivePlacements{Groups: map[string]string{}}
	envelopes := map[string][]byte{}
	if err := s.Update(func(tx *Tx) error {
		hints.History = tx.ArchivePlacementHistory()
		for _, id := range ids {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			hints.Groups[id] = g.DerivedID()
			v, err := tx.RecordEnvelope(id)
			if err != nil {
				return err
			}
			envelopes[id] = bytes.Clone(v)
			if err := tx.ProtectGroupEvidence(id, "hold", "independent-ordinary-first", true); err != nil {
				return err
			}
			var x GroupException
			if _, err := tx.Get(groupExceptions, g.ID+"\x00"+id, &x); err != nil {
				return err
			}
			if err := tx.copyGroupException(g, x); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if hints.Groups[a] == hints.Groups[b] {
		t.Fatal("fixture must have two live native hints")
	}
	// Prove the test has real, committed ordinary exceptions alongside the old
	// native rows, before installing a guard that rejects the hinted resources.
	if err := s.db.View(t.Context(), func(raw catalog.Tx) error {
		for _, id := range ids {
			v, err := raw.Get(bucketRecords, []byte(id))
			if err != nil {
				return err
			}
			if len(v) == 0 {
				t.Fatal("ordinary exception missing", id)
			}
			state, found, err := raw.(catalog.GroupTx).GroupState(hints.Groups[id])
			if err != nil {
				return err
			}
			if !found || state.Retired {
				t.Fatal("hint is not a live native resource", state)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("hint resource is closing or expired")
	pins := 0
	guarded := catalog.WithGroupReadGuard(context.Background(), func(catalog.GroupState) error { pins++; return refused })
	if err := s.viewContext(guarded, func(tx *Tx) error {
		tx.PrefetchArchivePlacements(ids, hints)
		for _, id := range ids {
			facts, err := tx.RecordFacts(id)
			if err != nil {
				return err
			}
			if !facts.Found || facts.Group != "" {
				t.Fatal("native hint hid authoritative ordinary exception", id, facts)
			}
			v, err := tx.RecordEnvelope(id)
			if err != nil {
				return err
			}
			if !bytes.Equal(v, envelopes[id]) {
				t.Fatal("ordinary-first hint path changed verified bytes", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal("ordinary exceptions must not require native hint admission", err)
	}
	if pins != 0 {
		t.Fatal("fully ordinary hint path attempted a native pin", pins)
	}
}
