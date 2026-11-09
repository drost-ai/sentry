package catalogtest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

// RunGroups tests actual backend group semantics. Physical disposal is called
// only without outstanding snapshots, matching the caller-quiescence contract.
func RunGroups(t *testing.T, factory func(*testing.T) catalog.Backend) {
	ctx := context.Background()

	t.Run("record_value_revision_fences_mutation_and_rolls_back", func(t *testing.T) {
		b := factory(t)
		defer b.Close()
		var prior catalog.GroupState
		update := func(fn func(catalog.GroupTx) error) error {
			return b.Update(ctx, func(tx catalog.Tx) error { return fn(tx.(catalog.GroupTx)) })
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := g.PrepareGroupSlots(2); err != nil {
				return err
			}
			if err := g.CreateGroup("values"); err != nil {
				return err
			}
			if err := g.PutGroup("values", "records", []byte("id"), []byte("before")); err != nil {
				return err
			}
			first, _, err := g.GroupState("values")
			if err != nil {
				return err
			}
			if err := g.PutGroup("values", "records", []byte("empty"), nil); err != nil {
				return err
			}
			empty, _, err := g.GroupState("values")
			if err != nil {
				return err
			}
			if empty.ValueRevision <= first.ValueRevision {
				t.Fatal("empty insertion bypassed value fence")
			}
			var err2 error
			prior, _, err2 = g.GroupState("values")
			return err2
		}); err != nil {
			t.Fatal(err)
		}
		abort := errors.New("rollback changed value")
		if err := update(func(g catalog.GroupTx) error {
			if err := g.PutGroup("values", "records", []byte("id"), []byte("after")); err != nil {
				return err
			}
			now, _, err := g.GroupState("values")
			if err != nil {
				return err
			}
			if now.ValueRevision <= prior.ValueRevision || now.KeyRevision != prior.KeyRevision {
				t.Fatalf("value mutation fence: before%+v after%+v", prior, now)
			}
			return abort
		}); !errors.Is(err, abort) {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error {
			now, _, err := g.GroupState("values")
			if err != nil {
				return err
			}
			if now.ValueRevision != prior.ValueRevision {
				t.Fatal("rollback advanced value revision")
			}
			if err := g.WriteGroupBatch("values", catalog.Batch{PutBuckets: []string{"records"}, PutKeys: [][]byte{[]byte("id")}, PutValues: [][]byte{[]byte("after")}}); err != nil {
				return err
			}
			now, _, err = g.GroupState("values")
			if err != nil {
				return err
			}
			if now.ValueRevision <= prior.ValueRevision || now.KeyRevision != prior.KeyRevision {
				t.Fatal("batch bypassed value fence")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("allocation_count_is_native_and_transactional", func(t *testing.T) {
		b := factory(t)
		defer b.Close()
		update := func(fn func(catalog.GroupTx) error) error {
			return b.Update(ctx, func(tx catalog.Tx) error { return fn(tx.(catalog.GroupTx)) })
		}
		check := func(g catalog.GroupTx, want int) error {
			got, err := g.AllocatedGroupCount()
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("allocated%d want%d", got, want)
			}
			return nil
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := g.PrepareGroupSlots(2); err != nil {
				return err
			}
			if err := check(g, 0); err != nil {
				return err
			}
			if err := g.CreateGroup("first"); err != nil {
				return err
			}
			if err := g.CreateGroup("first"); err != nil {
				return err
			}
			return check(g, 1)
		}); err != nil {
			t.Fatal(err)
		}
		abort := errors.New("abort native allocation")
		if err := update(func(g catalog.GroupTx) error {
			if err := g.CreateGroup("second"); err != nil {
				return err
			}
			if err := check(g, 2); err != nil {
				return err
			}
			return abort
		}); !errors.Is(err, abort) {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := check(g, 1); err != nil {
				return err
			}
			if err := g.RetireGroup("first"); err != nil {
				return err
			}
			return check(g, 1)
		}); err != nil {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := g.PhysicalDropGroup("first"); err != nil {
				return err
			}
			if err := check(g, 0); err != nil {
				return err
			}
			if err := g.CreateGroup("second"); err != nil {
				return err
			}
			if err := check(g, 1); err != nil {
				return err
			}
			return abort
		}); !errors.Is(err, abort) {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := check(g, 1); err != nil {
				return err
			}
			if err := g.PhysicalDropGroup("first"); err != nil {
				return err
			}
			if err := g.PhysicalDropGroup("first"); err != nil {
				return err
			}
			return check(g, 0)
		}); err != nil {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := g.CreateGroup("first"); err != nil {
				return err
			}
			return check(g, 1)
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("allocation_reads_do_not_load_registry", func(t *testing.T) {
		b := factory(t)
		defer b.Close()
		for _, n := range []int{8, 128} {
			if err := b.Update(ctx, func(tx catalog.Tx) error {
				g := tx.(catalog.GroupTx)
				if err := g.PrepareGroupSlots(128); err != nil {
					return err
				}
				for i := 0; i < n; i++ {
					if err := g.CreateGroup(fmt.Sprintf("allocation_%04d", i)); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := b.View(ctx, func(tx catalog.Tx) error {
				g := tx.(catalog.GroupTx)
				work := tx.(catalog.GroupWorkReporter)
				before := work.GroupWork()
				got, err := g.AllocatedGroupCount()
				if err != nil {
					return err
				}
				after := work.GroupWork()
				if got != n || after.Reads-before.Reads != 1 || after.Writes != before.Writes {
					t.Fatalf("allocation count grew with registry: count%d want%d work%+v->%+v", got, n, before, after)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("scoped_batch_keeps_identity_and_retirement", func(t *testing.T) {
		b := factory(t)
		defer b.Close()
		if err := b.Update(ctx, func(tx catalog.Tx) error {
			g := tx.(catalog.GroupTx)
			if err := g.PrepareGroupSlots(2); err != nil {
				return err
			}
			for _, id := range []string{"first", "second"} {
				if err := g.CreateGroup(id); err != nil {
					return err
				}
				if err := g.PutGroup(id, "related", []byte("same"), []byte(id)); err != nil {
					return err
				}
				if err := g.PutGroup(id, "related", []byte("empty"), nil); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := b.View(ctx, func(tx catalog.Tx) error {
			reader := tx.(catalog.GroupBatchReader)
			for _, id := range []string{"first", "second"} {
				rows, err := reader.GetGroupMany(id, "related", [][]byte{[]byte("same"), []byte("empty"), []byte("absent")})
				if err != nil {
					return err
				}
				if len(rows) != 2 || string(rows["same"]) != id || rows["empty"] == nil {
					t.Fatal("scoped identity/empty/missing changed", rows)
				}
			}
			_, err := tx.(catalog.GroupTx).GetGroupedMany("related", [][]byte{[]byte("same")})
			if !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
				t.Fatal("unscoped lookup lost duplicate guard", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.(catalog.GroupTx).RetireGroup("first") }); err != nil {
			t.Fatal(err)
		}
		if err := b.View(ctx, func(tx catalog.Tx) error {
			_, err := tx.(catalog.GroupBatchReader).GetGroupMany("first", "related", [][]byte{[]byte("same")})
			if !errors.Is(err, catalog.ErrGroupRetired) {
				t.Fatal("retired related bytes visible", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("lifecycle_abort_slot_reuse", func(t *testing.T) {
		b := factory(t)
		defer b.Close()
		update := func(fn func(catalog.GroupTx) error) error {
			return b.Update(ctx, func(tx catalog.Tx) error { return fn(tx.(catalog.GroupTx)) })
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := g.PrepareGroupSlots(2); err != nil {
				return err
			}
			if err := g.CreateGroup("first"); err != nil {
				return err
			}
			return g.PutGroup("first", "records", []byte("key"), []byte("old"))
		}); err != nil {
			t.Fatal(err)
		}
		abort := errors.New("abort retirement")
		if err := update(func(g catalog.GroupTx) error {
			if err := g.RetireGroup("first"); err != nil {
				return err
			}
			return abort
		}); !errors.Is(err, abort) {
			t.Fatal(err)
		}
		if err := b.View(ctx, func(tx catalog.Tx) error {
			v, found, err := tx.(catalog.GroupTx).GetGrouped("records", []byte("key"))
			if err != nil || !found || string(v.Value) != "old" {
				t.Fatalf("abort lost visible data %+v %v", v, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error { return g.PhysicalDropGroup("first") }); !errors.Is(err, catalog.ErrGroupRetired) {
			t.Fatal("active data physically discarded", err)
		}
		if err := update(func(g catalog.GroupTx) error { return g.RetireGroup("first") }); err != nil {
			t.Fatal(err)
		}
		if err := b.View(ctx, func(tx catalog.Tx) error {
			_, found, err := tx.(catalog.GroupTx).GetGrouped("records", []byte("key"))
			if err != nil || found {
				t.Fatal("retired data visible", found, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error { return g.PutGroup("first", "records", []byte("late"), []byte("bad")) }); !errors.Is(err, catalog.ErrGroupRetired) {
			t.Fatal("retired group reopened", err)
		}
		if err := update(func(g catalog.GroupTx) error { return g.PhysicalDropGroup("first") }); err != nil {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error {
			if err := g.CreateGroup("second"); err != nil {
				return err
			}
			return g.PutGroup("second", "records", []byte("key"), []byte("new"))
		}); err != nil {
			t.Fatal(err)
		}
		if err := update(func(g catalog.GroupTx) error { return g.PhysicalDropGroup("first") }); err != nil {
			t.Fatal(err)
		}
		if err := b.View(ctx, func(tx catalog.Tx) error {
			v, err := tx.(catalog.GroupTx).GetGroup("second", "records", []byte("key"))
			if err != nil || string(v) != "new" {
				t.Fatal("old disposal erased reused slot", string(v), err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ordered_query", func(t *testing.T) {
		b := factory(t)
		defer b.Close()
		if err := b.Update(ctx, func(tx catalog.Tx) error {
			g := tx.(catalog.GroupTx)
			if err := g.PrepareGroupSlots(2); err != nil {
				return err
			}
			for _, id := range []string{"a", "b"} {
				if err := g.CreateGroup(id); err != nil {
					return err
				}
			}
			for i := 0; i < 600; i++ {
				id := "a"
				if i%2 == 1 {
					id = "b"
				}
				if err := g.PutGroup(id, "idx", []byte(fmt.Sprintf("p%04d", i)), []byte("v")); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, reverse := range []bool{false, true} {
			var got []string
			if err := b.View(ctx, func(tx catalog.Tx) error {
				return tx.(catalog.GroupTx).ScanGrouped("idx", catalog.ScanOptions{Prefix: []byte("p"), Start: []byte("p0300"), Exclusive: true, Reverse: reverse}, func(_ string, k, v []byte) error { got = append(got, string(k)); return nil })
			}); err != nil {
				t.Fatal(err)
			}
			var want []string
			if reverse {
				for i := 299; i >= 0; i-- {
					want = append(want, fmt.Sprintf("p%04d", i))
				}
			} else {
				for i := 301; i < 600; i++ {
					want = append(want, fmt.Sprintf("p%04d", i))
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatal("group order/range mismatch", len(got), len(want))
			}
		}
	})
	t.Run("generic_snapshot_roundtrip", func(t *testing.T) {
		source := factory(t)
		defer source.Close()
		dest := factory(t)
		defer dest.Close()
		if err := source.Update(ctx, func(tx catalog.Tx) error {
			g := tx.(catalog.GroupTx)
			if err := g.PrepareGroupSlots(2); err != nil {
				return err
			}
			if err := g.CreateGroup("live"); err != nil {
				return err
			}
			if err := g.PutGroup("live", "records", []byte("id"), []byte("original")); err != nil {
				return err
			}
			if err := g.CreateGroup("retired"); err != nil {
				return err
			}
			if err := g.PutGroup("retired", "records", []byte("old"), []byte("gone")); err != nil {
				return err
			}
			return g.RetireGroup("retired")
		}); err != nil {
			t.Fatal(err)
		}
		if err := source.View(ctx, func(tx catalog.Tx) error {
			buckets, err := catalog.ListBuckets(tx)
			if err != nil {
				return err
			}
			sort.Strings(buckets)
			return dest.Update(ctx, func(d catalog.Tx) error {
				for _, b := range buckets {
					if err := tx.Scan(b, catalog.ScanOptions{}, func(k, v []byte) error { return d.Put(b, k, v) }); err != nil {
						return err
					}
				}
				return nil
			})
		}); err != nil {
			t.Fatal(err)
		}
		if err := dest.View(ctx, func(tx catalog.Tx) error {
			g := tx.(catalog.GroupTx)
			v, err := g.GetGroup("live", "records", []byte("id"))
			if err != nil || string(v) != "original" {
				t.Fatal("group data omitted by generic snapshot", string(v), err)
			}
			state, found, err := g.GroupState("retired")
			if err != nil || !found || !state.Retired {
				t.Fatal("retirement state lost", state, found, err)
			}
			old, found, err := g.GetGrouped("records", []byte("old"))
			if err != nil || found {
				t.Fatal("retired data resurrected", old, found, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("retirement_cost_gate", func(t *testing.T) {
		b := factory(t)
		defer b.Close()
		var costs []catalog.GroupWork
		for _, n := range []int{1000, 10000} {
			id := fmt.Sprintf("n%d", n)
			if err := b.Update(ctx, func(tx catalog.Tx) error {
				g := tx.(catalog.GroupTx)
				if err := g.PrepareGroupSlots(2); err != nil {
					return err
				}
				if err := g.CreateGroup(id); err != nil {
					return err
				}
				var batch catalog.Batch
				for i := 0; i < n; i++ {
					batch.PutBuckets = append(batch.PutBuckets, "records")
					batch.PutKeys = append(batch.PutKeys, []byte(fmt.Sprint(i)))
					batch.PutValues = append(batch.PutValues, []byte("full-record-payload"))
				}
				return g.WriteGroupBatch(id, batch)
			}); err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			if err := b.Update(ctx, func(tx catalog.Tx) error {
				if err := tx.(catalog.GroupTx).RetireGroup(id); err != nil {
					return err
				}
				costs = append(costs, tx.(catalog.GroupWorkReporter).GroupWork())
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			logical := time.Since(at)
			at = time.Now()
			if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.(catalog.GroupTx).PhysicalDropGroup(id) }); err != nil {
				t.Fatal(err)
			}
			t.Logf("members=%d logical=%s physical=%s application_work=%+v", n, logical, time.Since(at), costs[len(costs)-1])
		}
		if len(costs) != 2 || costs[0] != costs[1] || costs[0].Writes > 2 || costs[0].Reads > 2 {
			t.Fatal("ordinary membership increased serialized retirement work", costs)
		}
	})
}
