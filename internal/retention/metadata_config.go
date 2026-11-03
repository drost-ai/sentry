package retention

import (
	"errors"
	"github.com/drost-ai/sentry/internal/store"
	"time"
)

// MetadataConfig is explicitly opt-in. Zero retains the corresponding
// history; no installation acquires shorter horizons through an upgrade.
type MetadataConfig struct {
	Outcomes struct {
		LookupSeconds        int64 `json:"lookup_seconds,omitempty"`
		ReceiptRetainSeconds int64 `json:"receipt_retain_seconds,omitempty"`
	} `json:"outcomes,omitempty"`
	Tombstones struct {
		LookupSeconds int64 `json:"lookup_seconds,omitempty"`
	} `json:"tombstones,omitempty"`
}

func (c MetadataConfig) Validate() error {
	const maxSeconds = int64(10 * 365 * 24 * 60 * 60)
	for _, v := range []int64{c.Outcomes.LookupSeconds, c.Outcomes.ReceiptRetainSeconds, c.Tombstones.LookupSeconds} {
		if v < 0 || v > maxSeconds {
			return errors.New("metadata horizons must be within zero (keep all) and ten years")
		}
	}
	if c.Tombstones.LookupSeconds > 0 && c.Outcomes.LookupSeconds == 0 {
		return errors.New("tombstone compaction requires completed-outcome compaction")
	}
	return nil
}
func (c MetadataConfig) enabled() bool {
	return c.Outcomes.LookupSeconds > 0 || c.Outcomes.ReceiptRetainSeconds > 0 || c.Tombstones.LookupSeconds > 0
}
func seconds(n int64) time.Duration { return time.Duration(n) * time.Second }

const (
	maxReceiptMembers = 512
	maxReceiptRuns    = 64
	maxReceiptBytes   = 16 << 10
	completedPrefix   = "\x01finished\x00"
)

// Completed outcomes themselves form the time index. Active work keeps its
// original ID key. The subject back-reference names either form, so an old
// row can be upgraded without a second per-record index or a copied payload.
func completedKey(in *Intent) string {
	return completedPrefix + store.TimeKey(in.UpdatedAt) + "\x00" + in.ID
}
