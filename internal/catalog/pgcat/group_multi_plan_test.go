package pgcat

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestMultiOverlayPlanTouchesOnlyRequestedPartitions(t *testing.T) {
	for _, count := range []int{8, 128} {
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			for _, nativeOnly := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%s/native=%t", count, mode, nativeOnly), func(t *testing.T) {
					_, db := setup(t)
					b := open(t, db)
					defer b.Close()
					states := map[string]catalog.GroupState{}
					requests := map[string][][]byte{}
					var ids []string
					if err := b.Update(ctx, func(raw catalog.Tx) error {
						g := raw.(catalog.GroupTx)
						if err := g.PrepareGroupSlots(128); err != nil {
							return err
						}
						for i := 0; i < count; i++ {
							id := fmt.Sprintf("multi_plan_%03d", i)
							if err := g.CreateGroup(id); err != nil {
								return err
							}
							var batch catalog.Batch
							for k := 0; k < 64; k++ {
								key := []byte(fmt.Sprintf("%s/key%03d", id, k))
								batch.PutBuckets = append(batch.PutBuckets, "records")
								batch.PutKeys = append(batch.PutKeys, key)
								batch.PutValues = append(batch.PutValues, []byte(strings.Repeat("v", 1024)))
								// Six groups: 42 keys each, plus four extra keys in
								// the first, gives the actual 256-member batch size.
								if i < 6 && (k < 42 || i == 0 && k < 46) {
									requests[id] = append(requests[id], key)
								}
							}
							if err := g.WriteGroupBatch(id, batch); err != nil {
								return err
							}
							if i < 6 {
								s, _, err := g.GroupState(id)
								if err != nil {
									return err
								}
								states[id] = s
								ids = append(ids, id)
							}
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					if err := b.View(ctx, func(raw catalog.Tx) error {
						tx := raw.(*ptx)
						if _, err := tx.tx.Exec(tx.ctx, "SET LOCAL plan_cache_mode="+mode); err != nil {
							return err
						}
						var result catalog.GroupOverlayBatch
						var err error
						if nativeOnly {
							result, err = tx.GetGroupsMany("records", requests)
						} else {
							result, err = tx.GetGroupsOverlayMany("records", requests)
						}
						if err != nil {
							return err
						}
						if len(result.Values) != 256 || len(result.Unavailable) != 0 {
							return fmt.Errorf("lost exact pairs: %d", len(result.Values))
						}
						reads := tx.multiGroupReadQueries("records", requests, ids, states, map[string]error{}, nativeOnly)
						if len(reads) != 6 {
							return fmt.Errorf("wrong exact query count: %d", len(reads))
						}
						leaves := map[string]bool{}
						var planning, execution float64
						for _, read := range reads {
							var plan []byte
							if err := tx.tx.QueryRow(tx.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+read.query, read.args...).Scan(&plan); err != nil {
								return err
							}
							var decoded []struct {
								Plan      map[string]any `json:"Plan"`
								Planning  float64        `json:"Planning Time"`
								Execution float64        `json:"Execution Time"`
							}
							if err := json.Unmarshal(plan, &decoded); err != nil {
								return err
							}
							var visit func(map[string]any)
							visit = func(node map[string]any) {
								if name, ok := node["Relation Name"].(string); ok && strings.HasPrefix(name, "group_data_") {
									if loops, ok := node["Actual Loops"].(float64); ok && loops > 0 {
										leaves[name] = true
									}
								}
								if children, ok := node["Plans"].([]any); ok {
									for _, child := range children {
										visit(child.(map[string]any))
									}
								}
							}
							visit(decoded[0].Plan)
							planning += decoded[0].Planning
							execution += decoded[0].Execution
						}
						if len(leaves) != 6 {
							return fmt.Errorf("unrelated partitions scanned: %v", leaves)
						}

						for _, s := range states {
							if !leaves[fmt.Sprintf("group_data_%d", s.Slot)] {
								return fmt.Errorf("requested leaf missing: %v", s)
							}
						}
						t.Logf("live=%d requested=6 keys=256 value_bytes=1024 mode=%s native_only=%t planning_ms=%f execution_ms=%f leaves=%v", count, mode, nativeOnly, planning, execution, leaves)
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
