package pgcat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
)

// This opt-in physical probe is not a platform capacity qualification. Both
// targets use the same runtime role, serializable owner-fenced transactions,
// keys, values, upsert and WAL durability. Only the target relation differs.
func TestNativeLeafWriteProbe(t *testing.T) {
	if os.Getenv("SENTRY_E08_LEAF_PROBE") != "1" {
		t.Skip("explicit physical SQL diagnostic")
	}
	for _, slots := range []int{16, 256} {
		for _, turnover := range []bool{false, true} {
			t.Run(fmt.Sprintf("slots%d/turnover%t", slots, turnover), func(t *testing.T) {
				_, db := setup(t)
				b := open(t, db)
				defer b.Close()
				const group = "leaf_probe"
				const other = "leaf_turnover"
				var state catalog.GroupState
				keys, values, buckets := make([][]byte, 128), make([][]byte, 128), make([]string, 128)
				for i := range keys {
					keys[i] = []byte(fmt.Sprintf("key-%08d", i))
					values[i] = bytes.Repeat([]byte{byte(i)}, 1024)
					buckets[i] = "records"
				}
				if err := b.Update(ctx, func(tx catalog.Tx) error {
					g := tx.(catalog.GroupTx)
					if err := g.PrepareGroupSlots(slots); err != nil {
						return err
					}
					if err := g.CreateGroup(group); err != nil {
						return err
					}
					if err := g.CreateGroup(other); err != nil {
						return err
					}
					var err error
					state, _, err = g.GroupState(group)
					if err != nil {
						return err
					}
					return g.WriteGroupBatch(group, catalog.Batch{PutBuckets: buckets, PutKeys: keys, PutValues: values})
				}); err != nil {
					t.Fatal(err)
				}
				leaf := b.quoted + "." + pgx.Identifier{fmt.Sprintf("group_data_%d", state.Slot)}.Sanitize()
				owner, err := pgx.Connect(t.Context(), db.OwnerDSN)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := owner.Exec(t.Context(), "GRANT SELECT,INSERT,UPDATE,DELETE ON "+leaf+" TO sentry_runtime"); err != nil {
					owner.Close(context.Background())
					t.Fatal(err)
				}
				owner.Close(context.Background())
				rotate := func() {
					if !turnover {
						return
					}
					if err := b.Update(ctx, func(tx catalog.Tx) error {
						g := tx.(catalog.GroupTx)
						if err := g.RetireGroup(other); err != nil {
							return err
						}
						if err := g.PhysicalDropGroup(other); err != nil {
							return err
						}
						return g.CreateGroup(other)
					}); err != nil {
						t.Fatal(err)
					}
				}
				query := func(target string) string {
					return "INSERT INTO " + target + "(slot,bucket,key,value) SELECT $1,b,k,v FROM unnest($2::text[],$3::bytea[],$4::bytea[]) AS x(b,k,v) ON CONFLICT(slot,bucket,key) DO UPDATE SET value=excluded.value"
				}
				parentSQL, leafSQL := query(b.quoted+".catalog_group_entries"), query(leaf)
				type totals struct {
					Calls  int   `json:"calls"`
					TxnNS  int64 `json:"transaction_ns"`
					ExecNS int64 `json:"statement_ns"`
				}
				parent, direct := totals{}, totals{}
				for round := 0; round < 35; round++ {
					for order := 0; order < 2; order++ {
						isLeaf := (round+order)%2 == 0
						rotate()
						for i := range values {
							values[i][0] = byte(round)
							values[i][1] = byte(order)
						}
						q := parentSQL
						if isLeaf {
							q = leafSQL
						}
						var elapsed time.Duration
						began := time.Now()
						err := b.Update(ctx, func(raw catalog.Tx) error {
							tx := raw.(*ptx)
							s, err := tx.liveGroup(group)
							if err != nil {
								return err
							}
							if s.Slot != state.Slot || s.Generation != state.Generation {
								return catalog.ErrFenced
							}
							start := time.Now()
							_, err = tx.tx.Exec(tx.ctx, q, s.Slot, buckets, keys, values)
							elapsed = time.Since(start)
							return err
						})
						if err != nil {
							t.Fatal(err)
						}
						if round >= 5 {
							dst := &parent
							if isLeaf {
								dst = &direct
							}
							dst.Calls++
							dst.TxnNS += int64(time.Since(began))
							dst.ExecNS += int64(elapsed)
						}
					}
				}
				if err := b.View(ctx, func(tx catalog.Tx) error {
					rows, err := tx.(catalog.GroupTx).GetGroupedMany("records", keys)
					if err != nil {
						return err
					}
					if len(rows) != len(keys) {
						t.Fatal("physical probe lost keys", len(rows))
					}
					for i, k := range keys {
						r := rows[string(k)]
						if r.Group != group || !bytes.Equal(r.Value, values[i]) {
							t.Fatal("physical probe changed bytes or binding")
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				out, _ := json.Marshal(map[string]any{"slots": slots, "turnover": turnover, "rows_per_batch": len(keys), "parent": parent, "leaf": direct, "scope": "local physical SQL probe only; exact runtime DML grant on one owned leaf, no broad DDL permission; first5pairs warmup"})
				t.Log(string(out))
			})
		}
	}
}
