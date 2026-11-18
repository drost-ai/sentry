package store

import (
	"context"
	"reflect"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

type restartPrefixSnapshot struct {
	catalog.Backend
	views int
}

func (b *restartPrefixSnapshot) View(ctx context.Context, read func(catalog.Tx) error) error {
	b.views++
	if err := b.Backend.View(ctx, read); err != nil {
		return err
	}
	if b.views == 1 {
		return errNativeSnapshotExpired
	}
	return nil
}

func TestReadEventPrefixResetsPreparationBudgetAfterSnapshotRetry(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.Update(func(tx *Tx) error {
		for _, kind := range []string{contract.EventSensorRecorded, contract.EventCoverageChanged,
			contract.EventCustodyChanged, contract.EventSensorRecorded} {
			if _, err := tx.AppendEvent(contract.Event{Type: kind, Target: binding.Target}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	restarting := &restartPrefixSnapshot{Backend: s.db}
	s.db = restarting
	events, last, head, floor, err := s.ReadEventPrefix(0, 10, 10, 1, func(e *contract.Event) (bool, bool) {
		return e.Type != contract.EventCoverageChanged, e.Type == contract.EventSensorRecorded
	})
	var sequences []uint64
	for _, event := range events {
		sequences = append(sequences, event.Sequence)
	}
	if err != nil || restarting.views != 2 || last != 3 || head != 4 || floor != 0 || !reflect.DeepEqual(sequences, []uint64{1, 3}) {
		t.Fatalf("prefix restart views=%d events=%v last=%d head=%d floor=%d err=%v",
			restarting.views, sequences, last, head, floor, err)
	}
}
