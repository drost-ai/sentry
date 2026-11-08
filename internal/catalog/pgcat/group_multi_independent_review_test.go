package pgcat

import (
	"context"
	"errors"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
	"reflect"
	"testing"
	"time"
)

func TestReviewMultiOverlayGenericPlanDoesNotLockUnrequestedPartitions(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(8); err != nil {
			return err
		}
		for _, id := range []string{"prune_a", "prune_b"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
			if err := g.PutGroup(id, "records", []byte(id), []byte("actual "+id)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	locked, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Rollback(context.Background())
	if _, err := locked.Exec(t.Context(), "LOCK TABLE sentry_cat.group_data_7 IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := b.View(bounded, func(raw catalog.Tx) error {
		tx := raw.(*ptx)
		if _, err := tx.tx.Exec(tx.ctx, "SET LOCAL plan_cache_mode=force_generic_plan"); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "SET LOCAL lock_timeout='50ms'"); err != nil {
			return err
		}
		got, err := raw.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("records", map[string][][]byte{"prune_a": {[]byte("prune_a")}, "prune_b": {[]byte("prune_b")}})
		if err != nil {
			return err
		}
		for _, id := range []string{"prune_a", "prune_b"} {
			if string(got.Values[id].Value) != "actual "+id {
				return fmt.Errorf("wrong pair %s: %+v", id, got)
			}
		}
		return nil
	}); err != nil {
		t.Fatal("multi-group generic plan touched exclusively locked unrequested partition", err)
	}
}

func TestReviewMultiOverlayKeepsExactPairsWhenAllForeignSlotsAreRequested(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		for _, id := range []string{"pair_a", "pair_b"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
			if err := g.PutGroup(id, "records", []byte(id), []byte("private to "+id)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(raw catalog.Tx) error {
		got, err := raw.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("records", map[string][][]byte{"pair_a": {[]byte("pair_b")}, "pair_b": {[]byte("pair_a")}})
		if err == nil && (len(got.Values) != 0 || len(got.Unavailable) != 0) {
			t.Fatal("query broadened exact pairs to requested slots cross-product", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewMultiOverlayPinsAllBeforeValuesAndIgnoredRefusalIsSticky(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	states := map[string]catalog.GroupState{}
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(4); err != nil {
			return err
		}
		for _, id := range []string{"guard_a", "guard_b", "not_requested"} {
			if err := g.CreateGroup(id); err != nil {
				return err
			}
			if err := g.PutGroup(id, "records", []byte(id), []byte("actual-"+id)); err != nil {
				return err
			}
			s, _, err := g.GroupState(id)
			if err != nil {
				return err
			}
			states[id] = s
		}
		return raw.Put("records", []byte("guard_a"), []byte("ordinary override still requires live-resource guard"))
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("independent second-resource refusal")
	for _, write := range []bool{false, true} {
		t.Run(map[bool]string{false: "view", true: "update"}[write], func(t *testing.T) {
			var seen []string
			guarded := catalog.WithGroupReadGuard(ctx, func(s catalog.GroupState) error {
				seen = append(seen, s.ID)
				want, ok := states[s.ID]
				if !ok || s.Slot != want.Slot || s.Generation != want.Generation || s.Generation == 0 {
					t.Fatal("unresolved or unrequested binding", s)
				}
				if s.ID == "guard_b" {
					return refused
				}
				return nil
			})
			run := b.View
			if write {
				run = b.Update
			}
			err := run(guarded, func(raw catalog.Tx) error {
				if write {
					if err := raw.Put("review", []byte("must-rollback"), []byte("wrong")); err != nil {
						return err
					}
				}
				before := raw.(catalog.GroupWorkReporter).GroupWork().Reads
				got, err := raw.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("records", map[string][][]byte{"guard_b": {[]byte("guard_b")}, "guard_a": {[]byte("guard_a")}})
				if !errors.Is(err, refused) || len(got.Values) != 0 {
					t.Fatal("refused operation returned data or hid error", got, err)
				}
				if raw.(catalog.GroupWorkReporter).GroupWork().Reads-before != 1 {
					t.Fatal("data query ran before every resource was admitted")
				}
				return nil // both View and Update must retain the backend refusal
			})
			if !errors.Is(err, refused) || !reflect.DeepEqual(seen, []string{"guard_a", "guard_b"}) {
				t.Fatal("ignored refusal was not sticky", seen, err)
			}
		})
	}
	if err := b.View(ctx, func(raw catalog.Tx) error {
		v, err := raw.Get("review", []byte("must-rollback"))
		if v != nil {
			t.Fatal("refused Update committed unrelated writes")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewMultiOverlayResolvesOwnSlotReuseAgainstCurrentGeneration(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(1); err != nil {
			return err
		}
		if err := g.CreateGroup("reuse"); err != nil {
			return err
		}
		return g.PutGroup("reuse", "records", []byte{0, 255}, []byte("old"))
	}); err != nil {
		t.Fatal(err)
	}
	var expected catalog.GroupState
	calls := 0
	guarded := catalog.WithGroupReadGuard(ctx, func(s catalog.GroupState) error {
		calls++
		if s.ID != expected.ID || s.Slot != expected.Slot || s.Generation != expected.Generation {
			t.Fatal("stale generation reached reader guard", s, expected)
		}
		return nil
	})
	if err := b.Update(guarded, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		all, err := g.Groups(true)
		if err != nil {
			return err
		}
		old := all[0]
		if err := g.RetireGroup("reuse"); err != nil {
			return err
		}
		if err := g.PhysicalDropGroup("reuse"); err != nil {
			return err
		}
		if err := g.CreateGroup("reuse"); err != nil {
			return err
		}
		expected, _, err = g.GroupState("reuse")
		if err != nil {
			return err
		}
		if expected.Slot != old.Slot || expected.Generation <= old.Generation {
			t.Fatal("fixture did not reuse actual slot with a new generation", old, expected)
		}
		if err := g.PutGroup("reuse", "records", []byte{0, 255}, []byte("new")); err != nil {
			return err
		}
		before := calls
		got, err := raw.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("records", map[string][][]byte{"reuse": {{0, 255}, {0, 255}, {255, 0}}})
		if err != nil {
			return err
		}
		if calls-before != 1 {
			t.Fatal("multi-overlay did not guard current replacement exactly once", calls-before)
		}
		if len(got.Values) != 1 || string(got.Values[string([]byte{0, 255})].Value) != "new" || got.Values[string([]byte{0, 255})].Group != "reuse" {
			t.Fatal("own slot reuse lost current bytes", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls < 1 {
		t.Fatal("multi-overlay did not guard current replacement", calls)
	}
}
