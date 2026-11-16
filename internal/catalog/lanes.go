package catalog

import "context"

// WriteLane selects a scheduling queue, never a transaction/isolation boundary.
// Every lane retains the same SERIALIZABLE catalog and owner generation.
type WriteLane uint8

const (
	LaneControl WriteLane = iota
	LaneIngest
	LaneRetention
	// LaneInteractive is a small write a principal's request is waiting
	// on, such as the audit of a raw read. With ingest-priority admission it
	// goes ahead of queued ingest and maintenance work, boundedly.
	LaneInteractive
	LaneCount
)

func (l WriteLane) Valid() bool { return l < LaneCount }
func (l WriteLane) String() string {
	switch l {
	case LaneControl:
		return "control"
	case LaneIngest:
		return "ingest"
	case LaneRetention:
		return "retention"
	case LaneInteractive:
		return "interactive"
	}
	return "invalid"
}

type laneContextKey struct{}

func WithWriteLane(ctx context.Context, lane WriteLane) context.Context {
	return context.WithValue(ctx, laneContextKey{}, lane)
}
func LaneOf(ctx context.Context) WriteLane {
	if l, ok := ctx.Value(laneContextKey{}).(WriteLane); ok {
		return l
	}
	return LaneControl
}

// LaneStats describes scheduling since this backend opened. HeldNanos and
// WaitNanos are cumulative across operations, not elapsed wall-clock time.
type LaneStats struct {
	Lane         string `json:"lane"`
	Transactions uint64 `json:"transactions"`
	Attempts     uint64 `json:"attempts"`
	Retries      uint64 `json:"retries"`
	Committed    uint64 `json:"committed"`
	Failed       uint64 `json:"failed"`
	WaitNanos    int64  `json:"wait_nanos"`
	HeldNanos    int64  `json:"held_nanos"`
}
type WriterStats struct {
	Mode   int         `json:"mode"`
	Active int64       `json:"active_transactions"`
	Peak   int64       `json:"peak_transactions"`
	Lanes  []LaneStats `json:"lanes"`
}
type WriterReporter interface{ WriterStats() WriterStats }
