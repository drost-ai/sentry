package q01bench

import (
	"encoding/json"
	"github.com/drost-ai/sentry/internal/store"
	"time"
)

// Metadata only, bounded by the declared group/queue capacities. An error is
// recorded explicitly; it never turns incomplete coverage into a zero balance.
func (b *bench) nativeAbortSnapshot() map[string]any {
	out := map[string]any{"at": time.Now(), "scope": "bounded metadata snapshot at abort, not an authorization or payload export"}
	var groups []map[string]any
	err := b.env.Store().View(func(tx *store.Tx) error {
		out["group_configuration"] = b.env.Store().GroupRetention()
		if err := tx.ForEach("evidence_groups", "", "", func(_ string, raw []byte) error {
			if len(groups) >= 512 {
				out["groups_truncated"] = true
				return store.ErrStop
			}
			var g store.EvidenceGroup
			if err := json.Unmarshal(raw, &g); err != nil {
				return err
			}
			row := map[string]any{"group": g}
			if g.SealedCustody() {
				n, err := tx.NativeGroupPending(&g)
				row["exact_pending"] = n
				if err != nil {
					row["pending_error"] = err.Error()
				}
			}
			groups = append(groups, row)
			return nil
		}); err != nil {
			return err
		}
		queues := map[string]any{}
		for _, bucket := range []string{"native_custody_seal_queue", "native_custody_ready_queue", "native_custody_overdue_queue", "work_items"} {
			var rows []map[string]any
			visits := 0
			err := tx.ForEach(bucket, "", "", func(key string, value []byte) error {
				visits++
				if visits > 8192 {
					queues[bucket+"_scan_truncated"] = true
					return store.ErrStop
				}
				if len(rows) >= 2048 {
					queues[bucket+"_truncated"] = true
					return store.ErrStop
				}
				if bucket == "work_items" {
					var item map[string]any
					if err := json.Unmarshal(value, &item); err != nil {
						return err
					}
					queue, _ := item["queue"].(string)
					if queue != "archive-segment" && queue != "custody-indexed" {
						return nil
					}
					rows = append(rows, item)
				} else {
					rows = append(rows, map[string]any{"key": key, "value_bytes": len(value)})
				}
				return nil
			})
			if err != nil {
				return err
			}
			queues[bucket] = rows
		}
		out["queues"] = queues
		return nil
	})
	out["groups"] = groups
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}
