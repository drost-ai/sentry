package pgcat

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestMembershipCandidateQueryPrunesUnrelatedPhysicalPartitions(t *testing.T) {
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
					id := fmt.Sprintf("candidate_%04d", i)
					if err := g.CreateGroup(id); err != nil {
						return err
					}
					if err := g.PutGroup(id, "records", []byte(fmt.Sprintf("record-%04d", i)), []byte("value")); err != nil {
						return err
					}
				}
				var err error
				target, _, err = g.GroupState("candidate_0000")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := b.View(ctx, func(raw catalog.Tx) error {
				tx := raw.(*ptx)
				m := raw.(catalog.GroupMembershipTx)
				got, err := m.GetGroupedSubset("records", [][]byte{[]byte("record-0000")}, []string{target.ID})
				if err != nil || string(got["record-0000"].Value) != "value" {
					return fmt.Errorf("candidate lookup lost record: %v", err)
				}
				var plan []byte
				if err := tx.tx.QueryRow(tx.ctx, "EXPLAIN (ANALYZE,FORMAT JSON) "+tx.groupedLookupSQL([]int32{int32(target.Slot)}), "records", [][]byte{[]byte("record-0000")}, []int32{int32(target.Slot)}).Scan(&plan); err != nil {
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
					return fmt.Errorf("candidate query executed unrelated leaves with%dgroups: %v", count, leaves)
				}
				t.Logf("live_groups=%d executed_native_leaves=%v", count, leaves)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
