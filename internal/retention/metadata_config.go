package retention

import (
	"github.com/drost-ai/sentry/internal/metadataconfig"
	"github.com/drost-ai/sentry/internal/store"
	"time"
)

// MetadataConfig is explicitly opt-in. Zero retains the corresponding
// history; no installation acquires shorter horizons through an upgrade.
type MetadataConfig = metadataconfig.Config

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
