package archive

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

// RegisterHealthCensus selects the same typed decoder used by Overview.
// Unknown but decodable states have always counted as active.
func RegisterHealthCensus(st *store.Store) {
	st.RegisterArchiveSegmentClassifier(func(raw []byte) store.ArchiveSegmentState {
		var s Segment
		if err := json.Unmarshal(raw, &s); err != nil {
			return store.ArchiveSegmentInvalid
		}
		switch s.State {
		case StateCommitted:
			return store.ArchiveSegmentCommitted
		case StateConflict:
			return store.ArchiveSegmentConflict
		default:
			return store.ArchiveSegmentActive
		}
	})
}

// HealthOverview reads the archive counts and pending state from one
// committed snapshot. The request never scans historical segment rows.
func HealthOverview(tx *store.Tx, now time.Time, limit int) (Stats, error) {
	counts, err := tx.ArchiveSegmentCounts()
	if err != nil {
		return Stats{}, err
	}
	st, err := healthPendingOverview(tx, now, limit)
	st.Active, st.Committed, st.Conflicts = counts.Active, counts.Committed, counts.Conflicts
	return st, err
}

func healthPendingOverview(tx *store.Tx, now time.Time, limit int) (Stats, error) {
	count, first, handled, err := tx.OrdinaryCustodyPendingHead(limit)
	if err != nil {
		return Stats{}, err
	}
	if !handled {
		return pendingOverview(tx, now, limit)
	}
	var st Stats
	if count != 0 {
		queued, err := pendingTime(first)
		if err != nil {
			// Preserve the ordinary scan's sticky integrity error, including
			// for an enclosing transaction callback that ignores our result.
			return pendingOverview(tx, now, limit)
		}
		st.Pending, st.OldestPending = count, max(0, now.Sub(queued))
	}
	return addNativePendingOverview(tx, now, st)
}

// PrepareHealthCensus initializes empty archives without a readiness gap.
// Existing catalogs continue bounded backfill after the server starts.
func PrepareHealthCensus(ctx context.Context, st *store.Store) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return st.AdvanceArchiveSegmentCensus(ctx)
}

// RunHealthCensus completes or repairs the census outside request handling.
func RunHealthCensus(ctx context.Context, st *store.Store, log *slog.Logger) {
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		ready, err := PrepareHealthCensus(ctx, st)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Warn("archive segment health counts could not advance", "error", err)
			timer.Reset(5 * time.Second)
		case ready:
			timer.Reset(30 * time.Second)
		default:
			timer.Reset(100 * time.Millisecond)
		}
	}
}
