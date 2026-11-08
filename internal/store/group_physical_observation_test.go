package store

import (
	"context"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func physicalObservationFixture(t *testing.T, f *Faults) *Store {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, f)
	t.Cleanup(func() { s.Close() })
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	g := EvidenceGroup{ID: "eg_observed", Revision: 1, Target: binding.Target, Kind: contract.SensorLogFragment, Count: 2, Closed: true, SealedAt: &now, RawRetiredAt: &now, DerivedRetiredAt: &now}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.Put("evidence_groups", g.ID, g); err != nil {
			return err
		}
		for i, id := range []string{g.RawID(), g.DerivedID()} {
			if err := tx.CreateCatalogGroup(id); err != nil {
				return err
			}
			bucket := bucketEnvelopes
			if i == 1 {
				bucket = bucketSensorObs
			}
			restore, err := tx.RouteGroup(id, bucket)
			if err != nil {
				return err
			}
			for n := 0; n < 2; n++ {
				if err := tx.PutRaw(bucket, fmt.Sprintf("member%d", n), []byte("test native row")); err != nil {
					return err
				}
			}
			restore()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		for _, id := range []string{g.RawID(), g.DerivedID()} {
			if err := tx.RetireCatalogGroup(id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEvidencePhysicalObserverRequiresActualDropAndReleasedGates(t *testing.T) {
	var events []EvidenceGroupPhysical
	entered := make(chan struct{})
	readerDone := make(chan error, 1)
	var once sync.Once
	var gateErr error
	f := &Faults{AfterEvidenceGroupPhysical: func(e EvidenceGroupPhysical) {
		events = append(events, e)
		if e.Raw {
			once.Do(func() { close(entered) })
			select {
			case err := <-readerDone:
				gateErr = err
			case <-time.After(2 * time.Second):
				gateErr = errors.New("reader remained behind released physical gate")
			}
		}
	}}
	s := physicalObservationFixture(t, f)
	go func() {
		<-entered
		readerDone <- s.View(func(tx *Tx) error {
			g, err := tx.EvidenceGroup("eg_observed")
			if err == nil && (g == nil || !g.RawCollected) {
				return ErrIntegrity
			}
			return err
		})
	}()
	authorize := func(*Tx) error { return nil }
	if err := s.CollectEvidenceGroup(context.Background(), "eg_observed", true, authorize); err != nil {
		t.Fatal(err)
	}
	if gateErr != nil {
		t.Fatal(gateErr)
	}
	// A metadata retry over an already missing native group is not a drop.
	if err := s.CollectEvidenceGroup(context.Background(), "eg_observed", true, authorize); err != nil {
		t.Fatal(err)
	}
	if err := s.CollectEvidenceGroup(context.Background(), "eg_observed", false, authorize); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || !events[0].Raw || events[1].Raw {
		t.Fatal("no-op or phase miscount", events)
	}
	for _, e := range events {
		if e.Group != "eg_observed" || e.Target != binding.Target || e.Members != 2 || e.Drops != 1 || e.StartedAt.IsZero() || e.CompletedAt.Before(e.StartedAt) {
			t.Fatal(e)
		}
	}
}

type lostPhysicalReply struct {
	catalog.Backend
	lose atomic.Bool
}

func (b *lostPhysicalReply) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	err := b.Backend.Update(ctx, fn)
	if err == nil && b.lose.Swap(false) {
		return errors.New("simulated unknown commit reply")
	}
	return err
}

func TestEvidencePhysicalObserverGivesNoCreditToAbortedOrUnknownCommit(t *testing.T) {
	var events []EvidenceGroupPhysical
	s := physicalObservationFixture(t, &Faults{AfterEvidenceGroupPhysical: func(e EvidenceGroupPhysical) { events = append(events, e) }})
	denied := errors.New("authorization rolled back")
	if err := s.CollectEvidenceGroup(context.Background(), "eg_observed", true, func(*Tx) error { return denied }); !errors.Is(err, denied) {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatal("aborted drop observed", events)
	}
	backend := &lostPhysicalReply{Backend: s.db}
	s.db = backend
	backend.lose.Store(true)
	if err := s.CollectEvidenceGroup(context.Background(), "eg_observed", true, func(*Tx) error { return nil }); err == nil {
		t.Fatal("unknown reply not injected")
	}
	if len(events) != 0 {
		t.Fatal("unknown commit credited", events)
	}
	if err := s.CollectEvidenceGroup(context.Background(), "eg_observed", true, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatal("no-op recovery credited prior unknown work", events)
	}
}
