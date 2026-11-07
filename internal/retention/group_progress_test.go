package retention_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Seed the post-retirement state: physical collection is a separate recoverable
// effect. These tests exercise real Store transactions, native groups and worker
// fences; the only injected failure is at the existing physical-effect boundary.
func retiredProgressGroups(t *testing.T, e *env) []string {
	t.Helper()
	ids := []string{"eg_0000000000010001", "eg_0000000000010002"}
	if err := e.st.Update(func(tx *store.Tx) error {
		at := e.now()
		for _, id := range ids {
			g := store.EvidenceGroup{ID: id, Revision: 1, Target: e.binding.Target, Kind: contract.SensorProcessExec, Count: 1, Closed: true, SealedAt: &at, RawRetiredAt: &at, DerivedRetiredAt: &at}
			if err := tx.Put("evidence_groups", id, g); err != nil {
				return err
			}
			for _, native := range []string{g.RawID(), g.DerivedID()} {
				if err := tx.CreateCatalogGroup(native); err != nil {
					return err
				}
				restore, err := tx.RouteGroup(native, "sensor_index")
				if err != nil {
					return err
				}
				err = tx.PutRaw("sensor_index", native, []byte("retired physical fixture"))
				restore()
				if err != nil {
					return err
				}
			}
			if err := tx.ScheduleEvidenceGroup(id, at); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Persist the native slots before retiring them, as the real protocol does.
	if err := e.st.Update(func(tx *store.Tx) error {
		for _, id := range ids {
			for _, suffix := range []string{"_r", "_d"} {
				if err := tx.RetireCatalogGroup(id + suffix); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestGroupProgressContinuesAfterBusyEvidenceCollection(t *testing.T) {
	e := newEnv(t)
	var blocked string
	e.storeFaults = &store.Faults{BeforeGroupPhysical: func(id string) error {
		if id == blocked {
			return fmt.Errorf("injected reader: %w", store.ErrPayloadScopeBusy)
		}
		return nil
	}}
	enableResourceHistory(t, e)
	ids := retiredProgressGroups(t, e)
	blocked = ids[0] + "_r"
	lease, err := work.Acquire(e.st, "group-retention", "progress-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ret.GroupStep(ctx, lease, ""); !errors.Is(err, store.ErrPayloadScopeBusy) {
		t.Fatal("contention must remain visible", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for i, id := range ids {
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g == nil || g.RawCollected != (i == 1) || g.DerivedCollected != (i == 1) {
				t.Fatalf("busy first group starved independent collection: %+v", g)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	blocked = ""
	e.advance(2 * time.Second)
	if _, err := e.ret.GroupStep(ctx, lease, ""); err != nil {
		t.Fatal("pending effect did not recover", err)
	}
}

func TestGroupProgressContinuesAfterBusyJournalCollection(t *testing.T) {
	e := newEnv(t)
	var journalBlocked bool
	e.storeFaults = &store.Faults{BeforeGroupPhysical: func(id string) error {
		if journalBlocked && strings.HasPrefix(id, "jg_") {
			return store.ErrPayloadScopeBusy
		}
		return nil
	}}
	enableResourceHistory(t, e)
	for range 3 {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.AppendEvent(contract.Event{Type: "test.control"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// First close, then anchor, then age the actual published journal group.
	e.advance(2 * time.Second)
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(601 * time.Second)
	if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(64) }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		ids, err := tx.JournalGroupsForCollection(8)
		if len(ids) == 0 {
			t.Fatal("test did not exercise a retired journal")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ids := retiredProgressGroups(t, e)
	journalBlocked = true
	lease, err := work.Acquire(e.st, "group-retention", "progress-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ret.GroupStep(ctx, lease, ""); !errors.Is(err, store.ErrPayloadScopeBusy) {
		t.Fatal("journal contention was hidden", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g == nil || !g.RawCollected || !g.DerivedCollected {
				t.Fatalf("journal contention starved evidence: %+v", g)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGroupProgressStopsOnIntegrityFailure(t *testing.T) {
	e := newEnv(t)
	var blocked string
	e.storeFaults = &store.Faults{BeforeGroupPhysical: func(id string) error {
		if id == blocked {
			return store.ErrIntegrity
		}
		return nil
	}}
	enableResourceHistory(t, e)
	ids := retiredProgressGroups(t, e)
	blocked = ids[0] + "_r"
	lease, err := work.Acquire(e.st, "group-retention", "progress-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ret.GroupStep(ctx, lease, ""); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal("integrity failure treated as retryable", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroup(ids[1])
		if g == nil || g.RawCollected || g.DerivedCollected {
			t.Fatalf("worker continued after an unknown safety failure: %+v", g)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGroupProgressStopsWhenLeaseChangesBeforePhysicalEffect(t *testing.T) {
	e := newEnv(t)
	takeOver := false
	e.storeFaults = &store.Faults{BeforeGroupPhysical: func(string) error {
		if takeOver {
			takeOver = false
			e.advance(2 * time.Hour)
			_, err := work.Acquire(e.st, "group-retention", "replacement-worker", time.Hour)
			return err
		}
		return nil
	}}
	enableResourceHistory(t, e)
	ids := retiredProgressGroups(t, e)
	lease, err := work.Acquire(e.st, "group-retention", "old-worker", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	takeOver = true
	if _, err := e.ret.GroupStep(ctx, lease, ""); err == nil || errors.Is(err, store.ErrPayloadScopeBusy) {
		t.Fatal("stale ownership did not stop physical collection", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g == nil || g.RawCollected || g.DerivedCollected {
				t.Fatalf("old worker committed collection after takeover: %+v", g)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
