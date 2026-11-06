package pgcat

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
)

// A diagnostic, not a timing assertion. Include many populated live groups:
// the single-live-partition correctness case does not model an aged lookup.
func TestGroupLookupPlanScreen(t *testing.T) {
	if os.Getenv("SENTRY_GROUP_PLAN_SCREEN") != "1" {
		t.Skip("explicit query-plan diagnostic")
	}
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	var slots []int32
	var keys [][]byte
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		g := tx.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(256); err != nil {
			return err
		}
		for i := 0; i < 32; i++ {
			id := fmt.Sprintf("plan_%02d", i)
			if err := g.CreateGroup(id); err != nil {
				return err
			}
			s, _, err := g.GroupState(id)
			if err != nil {
				return err
			}
			slots = append(slots, int32(s.Slot))
			batch := catalog.Batch{}
			for k := 0; k < 128; k++ {
				key := []byte(fmt.Sprintf("key_%02d_%04d", i, k))
				if i == 31 && k < 64 {
					keys = append(keys, key)
				}
				batch.PutBuckets = append(batch.PutBuckets, "records")
				batch.PutKeys = append(batch.PutKeys, key)
				batch.PutValues = append(batch.PutValues, make([]byte, 1024))
			}
			if err := g.WriteGroupBatch(id, batch); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		if _, err := c.Exec(ctx, "SET plan_cache_mode="+mode); err != nil {
			t.Fatal(err)
		}
		q := (&ptx{b: b}).groupedLookupSQL(slots)
		if _, err := c.Prepare(ctx, "screen_"+mode, q); err != nil {
			t.Fatal(err)
		}
		// EXPLAIN EXECUTE exercises the actual prepared statement, not a new
		// EXPLAIN statement whose parameters can always be custom-planned.
		var raw []byte
		query := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE screen_" + mode + "('records',ARRAY["
		for i, k := range keys {
			if i > 0 {
				query += ","
			}
			query += fmt.Sprintf("'%s'::bytea", k)
		}
		query += "],ARRAY["
		for i, s := range slots {
			if i > 0 {
				query += ","
			}
			query += fmt.Sprint(s)
		}
		query += "]::integer[])"
		if err := c.QueryRow(ctx, query).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var plans []map[string]any
		if err := json.Unmarshal(raw, &plans); err != nil {
			t.Fatal(err)
		}
		p := plans[0]
		t.Logf("%s planning_ms=%v execution_ms=%v", mode, p["Planning Time"], p["Execution Time"])
		if dir := os.Getenv("SENTRY_GROUP_PLAN_OUT"); dir != "" {
			if err := os.WriteFile(dir+"/"+mode+".json", raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
