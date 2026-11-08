package pgcat

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestPendingSubsetScanPrunesUnrelatedPhysicalPartitions(t *testing.T) {
	for _, count := range []int{8, 128} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			_, db := setup(t)
			b := open(t, db)
			defer b.Close()
			var target catalog.GroupState
			if err := b.Update(ctx, func(raw catalog.Tx) error {
				g := raw.(catalog.GroupTx)
				if err := g.PrepareGroupSlots(128); err != nil {
					return err
				}
				for i := range count {
					id := fmt.Sprintf("pending_%04d", i)
					if err := g.CreateGroup(id); err != nil {
						return err
					}
					if err := g.PutGroup(id, "custody_pending", []byte(fmt.Sprintf("key%04d", i)), []byte("pending")); err != nil {
						return err
					}
				}
				var err error
				target, _, err = g.GroupState("pending_0000")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := b.View(ctx, func(raw catalog.Tx) error {
				tx := raw.(*ptx)
				rows := 0
				o := catalog.ScanOptions{Prefix: []byte("key0000")}
				if err := raw.(catalog.GroupSubsetScanner).ScanGroupedSubset("custody_pending", o, []string{target.ID}, func(_ string, k, v []byte) error { rows++; return nil }); err != nil {
					return err
				}
				if rows != 1 {
					return fmt.Errorf("subset scan lost actual pending entry: %d", rows)
				}
				query, args := tx.scanPageQuery("custody_pending", nil, []int32{int32(target.Slot)}, o, nil, false, 256)
				var plan []byte
				if err := tx.tx.QueryRow(tx.ctx, "EXPLAIN (ANALYZE,FORMAT JSON) "+query, args...).Scan(&plan); err != nil {
					return err
				}
				var decoded []struct {
					Plan map[string]any `json:"Plan"`
				}
				if err := json.Unmarshal(plan, &decoded); err != nil {
					return err
				}
				leaves := map[string]bool{}
				var visit func(map[string]any)
				visit = func(node map[string]any) {
					if relation, ok := node["Relation Name"].(string); ok && strings.HasPrefix(relation, "group_data_") {
						if loops, ok := node["Actual Loops"].(float64); ok && loops > 0 {
							leaves[relation] = true
						}
					}
					if children, ok := node["Plans"].([]any); ok {
						for _, child := range children {
							visit(child.(map[string]any))
						}
					}
				}
				visit(decoded[0].Plan)
				if len(leaves) != 1 || !leaves[fmt.Sprintf("group_data_%d", target.Slot)] {
					return fmt.Errorf("subset scan executed unrelated partitions: %v", leaves)
				}
				t.Logf("live_groups=%d actual_native_leaves=%v", count, leaves)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
