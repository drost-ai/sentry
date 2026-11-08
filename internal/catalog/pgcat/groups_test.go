package pgcat

import (
	"encoding/json"
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/catalogtest"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
)

func TestNativeGroups(t *testing.T) {
	catalogtest.RunGroups(t, func(t *testing.T) catalog.Backend { _, db := setup(t); return open(t, db) })
}

func TestNativeGroupReadGuard(t *testing.T) {
	catalogtest.RunGroupReadGuard(t, func(t *testing.T) catalog.Backend { _, db := setup(t); return open(t, db) })
}

func TestNativeGroupFunctionsKeepRuntimePrivilegesScoped(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("active"); err != nil {
			return err
		}
		return g.PutGroup("active", "payload", []byte("key"), []byte("retained"))
	}); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var permitted bool
	for _, q := range []string{"SELECT has_schema_privilege(current_user,'sentry_cat','CREATE')", "SELECT has_table_privilege(current_user,'sentry_cat.group_data_0','TRUNCATE')"} {
		if err := c.QueryRow(ctx, q).Scan(&permitted); err != nil {
			t.Fatal(err)
		}
		if permitted {
			t.Fatal("broad runtime DDL privilege", q)
		}
	}
	for _, q := range []string{"CREATE TABLE sentry_cat.unreviewed(x int)", "TRUNCATE sentry_cat.group_data_0", "SELECT sentry_cat.group_slots_prepare(-1)", "SELECT sentry_cat.group_slots_prepare(4097)", "SELECT sentry_cat.group_slot_drop('active')"} {
		if _, err := c.Exec(ctx, q); err == nil {
			t.Fatal("unsafe runtime operation accepted", q)
		}
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		v, err := tx.(catalog.GroupTx).GetGroup("active", "payload", []byte("key"))
		if string(v) != "retained" {
			t.Fatal("denied operation changed data")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var slots int
	if err := c.QueryRow(ctx, "SELECT count(*) FROM sentry_cat.catalog_group_slots").Scan(&slots); err != nil || slots != 2 {
		t.Fatal("invalid capacity changed partitions", slots, err)
	}
}

func TestActiveGroupSnapshotTracksNativeMutations(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(4); err != nil {
			return err
		}
		if groups, err := g.Groups(false); err != nil || len(groups) != 0 {
			t.Fatal(groups, err)
		}
		if err := g.CreateGroup("one"); err != nil {
			return err
		}
		if err := g.PutGroup("one", "records", []byte("k"), []byte("one")); err != nil {
			return err
		}
		if value, found, err := g.GetGrouped("records", []byte("k")); err != nil || !found || string(value.Value) != "one" {
			t.Fatal("created group hidden by old snapshot", value, found, err)
		}
		if err := g.RetireGroup("one"); err != nil {
			return err
		}
		if _, found, err := g.GetGrouped("records", []byte("k")); err != nil || found {
			t.Fatal("retired group remained visible", found, err)
		}
		if err := g.CreateGroup("two"); err != nil {
			return err
		}
		if err := g.PutGroup("two", "records", []byte("k"), []byte("two")); err != nil {
			return err
		}
		if value, found, err := g.GetGrouped("records", []byte("k")); err != nil || !found || string(value.Value) != "two" {
			t.Fatal("new generation hidden", value, found, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func TestGroupedLookupPrunesInactiveProvisionedPartitions(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	var slot int
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(32); err != nil {
			return err
		}
		if err := g.CreateGroup("active"); err != nil {
			return err
		}
		state, _, err := g.GroupState("active")
		if err != nil {
			return err
		}
		slot = state.Slot
		return g.PutGroup("active", "records", []byte("key"), []byte("value"))
	}); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var raw []byte
	if _, err := c.Exec(ctx, "SET plan_cache_mode=force_generic_plan"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Prepare(ctx, "group_lookup_pruning", (&ptx{b: b}).groupedLookupSQL([]int32{int32(slot)})); err != nil {
		t.Fatal(err)
	}
	query := fmt.Sprintf("EXPLAIN (ANALYZE,FORMAT JSON) EXECUTE group_lookup_pruning('records',ARRAY[decode('6b6579','hex')],ARRAY[%d]::integer[])", slot)
	if err := c.QueryRow(ctx, query).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plan []map[string]any
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	touched := 0
	var walk func(map[string]any)
	walk = func(n map[string]any) {
		if name, ok := n["Relation Name"].(string); ok && strings.HasPrefix(name, "group_data_") {
			if loops, _ := n["Actual Loops"].(float64); loops > 0 {
				touched++
			}
		}
		for _, child := range asPlans(n["Plans"]) {
			walk(child)
		}
	}
	walk(plan[0]["Plan"].(map[string]any))
	if touched != 1 {
		t.Fatalf("lookup scanned %d partitions for one active group", touched)
	}
}
func asPlans(v any) []map[string]any {
	var out []map[string]any
	if rows, ok := v.([]any); ok {
		for _, r := range rows {
			out = append(out, r.(map[string]any))
		}
	}
	return out
}

func TestGroupNamespaceIndexTracksNewNamespaceWithinTransaction(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("one"); err != nil {
			return err
		}
		if err := g.PutGroup("one", "records", []byte("first"), []byte("a")); err != nil {
			return err
		}
		if _, found, err := g.GetGrouped("other", []byte("second")); err != nil || found {
			t.Fatal(found, err)
		}
		if err := g.PutGroup("one", "other", []byte("second"), []byte("b")); err != nil {
			return err
		}
		v, found, err := g.GetGrouped("other", []byte("second"))
		if !found || string(v.Value) != "b" {
			t.Fatal("new namespace hidden by cached index", v, found, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
func TestGroupNamespaceIndexUpgradesRealVersionThreeData(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("older"); err != nil {
			return err
		}
		return g.PutGroup("older", "records", []byte("key"), []byte("retained"))
	}); err != nil {
		t.Fatal(err)
	}
	b.Close()
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	removeMembershipFixture(t, owner)
	if _, err := owner.Exec(ctx, "DROP TRIGGER group_allocation_changed ON sentry_cat.catalog_groups; DROP FUNCTION sentry_cat.group_allocation_changed(); DROP TABLE sentry_cat.catalog_group_allocation; ALTER TABLE sentry_cat.catalog_groups DROP COLUMN buckets; DELETE FROM sentry_cat.schema_migrations WHERE version>=4"); err != nil {
		t.Fatal(err)
	}
	owner.Close(ctx)
	rep, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err != nil || rep.From != 3 {
		t.Fatal(rep, err)
	}
	b = open(t, db)
	defer b.Close()
	if err := b.View(ctx, func(tx catalog.Tx) error {
		v, found, err := tx.(catalog.GroupTx).GetGrouped("records", []byte("key"))
		if !found || string(v.Value) != "retained" {
			t.Fatal("migration hid old grouped data", v, found, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeGroupMembership(t *testing.T) {
	catalogtest.RunGroupMembership(t, func(t *testing.T) catalog.Backend {
		_, db := setup(t)
		return open(t, db)
	})
}
