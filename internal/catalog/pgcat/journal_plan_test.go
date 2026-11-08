package pgcat

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/jackc/pgx/v5"
)

type reviewPlanResult struct {
	Groups         int      `json:"live_groups"`
	Mode           string   `json:"plan_cache_mode"`
	Shape          string   `json:"shape"`
	Route          string   `json:"route"`
	Iteration      int      `json:"iteration"`
	Selected       int      `json:"selected_groups"`
	PlannedLeaves  []string `json:"planned_leaves"`
	ExecutedLeaves []string `json:"executed_leaves"`
	LockedLeaves   []string `json:"locked_leaves"`
	PlanningMS     float64  `json:"planning_ms"`
	ExecutionMS    float64  `json:"execution_ms"`
	Rows           float64  `json:"rows"`
	SharedHits     float64  `json:"shared_hits"`
	SharedReads    float64  `json:"shared_reads"`
	PlanFile       string   `json:"plan_file"`
}

func reviewSeq(n uint64) []byte { var b [8]byte; binary.BigEndian.PutUint64(b[:], n); return b[:] }
func reviewSlotsSQL(ss []int32) string {
	a := make([]string, len(ss))
	for i, s := range ss {
		a[i] = fmt.Sprint(s)
	}
	return "ARRAY[" + strings.Join(a, ",") + "]::integer[]"
}
func reviewByteSQL(k []byte) string { return "decode('" + hex.EncodeToString(k) + "','hex')" }
func reviewSetSorted(m map[string]bool) []string {
	a := make([]string, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	sort.Strings(a)
	return a
}

func TestJournalSubsetPreparedPlansAndLocks(t *testing.T) {
	out := os.Getenv("E09_REVIEW_PLAN_OUT")
	if out == "" {
		out = t.TempDir()
	}
	var results []reviewPlanResult
	for _, n := range []int{8, 64, 256} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			_, db := setup(t)
			b := open(t, db)
			defer b.Close()
			var slots []int32
			if err := b.Update(ctx, func(raw catalog.Tx) error {
				g := raw.(catalog.GroupTx)
				if err := g.PrepareGroupSlots(256); err != nil {
					return err
				}
				for i := 0; i < n; i++ {
					id := fmt.Sprintf("review_journal_%03d", i)
					if err := g.CreateGroup(id); err != nil {
						return err
					}
					s, _, err := g.GroupState(id)
					if err != nil {
						return err
					}
					slots = append(slots, int32(s.Slot))
					batch := catalog.Batch{}
					for j := 0; j < 128; j++ {
						seq := uint64(i*128 + j + 1)
						ev := contract.Event{Format: contract.FormatEvent, Sequence: seq, EventID: contract.EventID(seq), Type: "test.control", Target: "demo-web", RecordedAt: time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC), Data: json.RawMessage(`{"fixture":"` + strings.Repeat("j", 512) + `"}`)}
						v, err := json.Marshal(ev)
						if err != nil {
							return err
						}
						batch.PutBuckets = append(batch.PutBuckets, "journal")
						batch.PutKeys = append(batch.PutKeys, reviewSeq(seq))
						batch.PutValues = append(batch.PutValues, v)
					}
					if err := g.WriteGroupBatch(id, batch); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			owner, err := pgx.Connect(ctx, db.OwnerDSN)
			if err != nil {
				t.Fatal(err)
			}
			for _, table := range []string{"catalog_groups", "catalog_group_entries"} {
				if _, err := owner.Exec(ctx, "ANALYZE "+b.quoted+"."+table); err != nil {
					t.Fatal(err)
				}
			}
			owner.Close(ctx)
			c, err := pgx.Connect(ctx, db.RuntimeDSN)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			var version string
			if err := c.QueryRow(ctx, "SELECT version()").Scan(&version); err != nil {
				t.Fatal(err)
			}
			t.Log(version)
			stmtN := 0
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				if _, err := c.Exec(ctx, "SET plan_cache_mode="+mode); err != nil {
					t.Fatal(err)
				}
				var actualMode string
				if err := c.QueryRow(ctx, "SHOW plan_cache_mode").Scan(&actualMode); err != nil || actualMode != mode {
					t.Fatal(actualMode, err)
				}
				for _, shape := range []string{"near_head_start_1", "boundary_start_2", "point_1", "point_2"} {
					selectedN := 1
					if strings.HasSuffix(shape, "_2") {
						selectedN = 2
					}
					after := uint64((n-selectedN)*128 + 112)
					keys := [][]byte{reviewSeq(uint64(n*128 - 4))}
					if selectedN == 2 {
						keys = append(keys, reviewSeq(uint64((n-1)*128-4)))
					}
					expectedRows := float64(selectedN)
					if strings.Contains(shape, "start") {
						expectedRows = 16
						if selectedN == 2 {
							expectedRows = 33
						}
					}
					for _, route := range []string{"subset", "exhaustive"} {
						ss := slots
						if route == "subset" {
							ss = slots[n-selectedN:]
						}
						stmtN++
						name := fmt.Sprintf("review_%d_%d", n, stmtN)
						var q, execute string
						if strings.Contains(shape, "start") {
							q, _ = (&ptx{b: b}).scanPageQuery("journal", nil, ss, catalog.ScanOptions{Start: reviewSeq(after), Exclusive: true}, reviewSeq(after), true, 32)
							execute = "EXECUTE " + name + "('journal'," + reviewSlotsSQL(ss) + "," + reviewByteSQL(reviewSeq(after)) + ")"
						} else {
							q = (&ptx{b: b}).groupedLookupSQL(ss)
							a := make([]string, len(keys))
							for i, k := range keys {
								a[i] = reviewByteSQL(k)
							}
							execute = "EXECUTE " + name + "('journal',ARRAY[" + strings.Join(a, ",") + "]::bytea[]," + reviewSlotsSQL(ss) + ")"
						}
						if _, err := c.Prepare(ctx, name, q); err != nil {
							t.Fatal(err)
						}
						for iteration := 0; iteration < 5; iteration++ {
							tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
							if err != nil {
								t.Fatal(err)
							}
							var raw []byte
							if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+execute).Scan(&raw); err != nil {
								tx.Rollback(ctx)
								t.Fatal(err)
							}
							var decoded []map[string]any
							if err := json.Unmarshal(raw, &decoded); err != nil {
								tx.Rollback(ctx)
								t.Fatal(err)
							}
							root := decoded[0]["Plan"].(map[string]any)
							planned := map[string]bool{}
							executed := map[string]bool{}
							var visit func(map[string]any)
							visit = func(p map[string]any) {
								if rel, ok := p["Relation Name"].(string); ok && strings.HasPrefix(rel, "group_data_") {
									planned[rel] = true
									if loops, ok := p["Actual Loops"].(float64); ok && loops > 0 {
										executed[rel] = true
									}
								}
								if cc, ok := p["Plans"].([]any); ok {
									for _, child := range cc {
										visit(child.(map[string]any))
									}
								}
							}
							visit(root)
							var locks []string
							if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(DISTINCT c.relname ORDER BY c.relname),ARRAY[]::text[]) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE l.pid=pg_backend_pid() AND l.granted AND ns.nspname='sentry_cat' AND c.relname ~ '^group_data_[0-9]+$'`).Scan(&locks); err != nil {
								tx.Rollback(ctx)
								t.Fatal(err)
							}
							if err := tx.Rollback(ctx); err != nil {
								t.Fatal(err)
							}
							file := fmt.Sprintf("g%03d-%s-%s-%s-%d.json", n, mode, shape, route, iteration)
							if err := os.WriteFile(filepath.Join(out, file), raw, 0600); err != nil {
								t.Fatal(err)
							}
							r := reviewPlanResult{Groups: n, Mode: mode, Shape: shape, Route: route, Iteration: iteration, Selected: len(ss), PlannedLeaves: reviewSetSorted(planned), ExecutedLeaves: reviewSetSorted(executed), LockedLeaves: locks, PlanningMS: decoded[0]["Planning Time"].(float64), ExecutionMS: decoded[0]["Execution Time"].(float64), Rows: root["Actual Rows"].(float64), SharedHits: root["Shared Hit Blocks"].(float64), SharedReads: root["Shared Read Blocks"].(float64), PlanFile: file}
							results = append(results, r)
							if r.Rows != expectedRows {
								t.Fatalf("changed actual rows %+v expected%v", r, expectedRows)
							}
							if route == "subset" && (len(planned) != selectedN || len(executed) != selectedN) {
								t.Fatalf("wrong subset leaf plan %+v", r)
							}
							if iteration == 0 {
								t.Logf("groups=%d %s %s %s plan_leaves=%d exec_leaves=%d locks=%d plan_ms=%.3f exec_ms=%.3f", n, mode, shape, route, len(planned), len(executed), len(locks), r.PlanningMS, r.ExecutionMS)
							}
						}
						if err := c.Deallocate(ctx, name); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		})
	}
	raw, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "matrix.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
