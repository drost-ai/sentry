package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

type abortSettlementBackend struct{ catalog.Backend }

func (b abortSettlementBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return ErrIntegrity
	})
}

func TestSettlementWakeIsAtomicBoundedAndRecoveredAfterRestart(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.MaxRecords, cfg.Slots = 1, 256
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	const groups = 35
	var ids []string
	for i := 1; i <= groups; i++ {
		id := commitSensor(t, s, uint64(i))
		if err := s.View(func(tx *Tx) error {
			g, err := tx.EvidenceGroupFor(id)
			if g == nil {
				t.Fatal("missing group")
			}
			ids = append(ids, g.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(2 * time.Second)
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	// Sealing is bounded; anchor the remaining closed groups too.
	for range 4 {
		if err := sealTestEvidenceGroups(s); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(5 * time.Second)
	policy := &contract.RetentionPolicy{RetentionPolicySpec: contract.RetentionPolicySpec{Enabled: true, Target: layoutSensor.Target, RawSeconds: 2, DerivedSeconds: 3}}
	for _, id := range ids {
		if err := s.Update(func(tx *Tx) error {
			out, err := tx.RetireEvidenceGroup(id, func(*Tx) error { return nil })
			if err != nil {
				return err
			}
			if out.Raw != 1 || out.Derived != 0 || out.Deferred != "unsettled_source" {
				t.Fatalf("test did not establish source-blocked groups: %+v", out)
			}
			return tx.NextGroupAttempt(id, policy, now)
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(waiters, wakes, due int) {
		t.Helper()
		if err := s.View(func(tx *Tx) error {
			for bucket, want := range map[string]int{groupSettlementWait: waiters, groupSettlementWake: wakes} {
				n := 0
				if err := tx.ForEach(bucket, "", "", func(string, []byte) error { n++; return nil }); err != nil {
					return err
				}
				if n != want {
					t.Fatalf("%s count%d want%d", bucket, n, want)
				}
			}
			got, err := tx.DueEvidenceGroups(now, 256)
			if len(got) != due {
				t.Fatalf("settlement wake lost scheduling: due%d want%d", len(got), due)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check(groups, 0, 0)
	req := contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: layoutEpoch, SettledThrough: groups, RestoreIncarnation: s.Incarnation(), IdempotencyKey: "group-wake-test"}
	original := s.db
	s.db = abortSettlementBackend{original}
	_, err := s.Settle(layoutSensor, req)
	s.db = original
	if !errors.Is(err, ErrIntegrity) {
		t.Fatal("settlement commit failure not exercised", err)
	}
	check(groups, 0, 0)
	if _, err := s.Settle(layoutSensor, req); err != nil {
		t.Fatal(err)
	}
	check(groups, 1, 0)
	if err := s.Update(func(tx *Tx) error {
		if err := tx.DrainGroupSettlementWakes(7, func(*Tx) error { return nil }); err != nil {
			return err
		}
		return ErrIntegrity
	}); err == nil {
		t.Fatal("aborted wake drain committed")
	}
	check(groups, 1, 0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close()
	s.clock = func() time.Time { return now }
	check(groups, 1, 0)
	for i := 1; i <= 5; i++ {
		if err := s.Update(func(tx *Tx) error { return tx.DrainGroupSettlementWakes(7, func(*Tx) error { return nil }) }); err != nil {
			t.Fatal(err)
		}
		check(groups-7*i, 1, 7*i)
	}
	if err := s.Update(func(tx *Tx) error { return tx.DrainGroupSettlementWakes(7, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	check(0, 0, groups)
	// The hint grants no authority. Current replay/protection checks still run.
	for _, id := range ids {
		if err := s.Update(func(tx *Tx) error {
			out, err := tx.RetireEvidenceGroup(id, func(*Tx) error { return nil })
			if out.Derived != 1 || out.Deferred != "" {
				t.Fatalf("settled group did not retire truthfully: %+v", out)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check(0, 0, groups)
}
