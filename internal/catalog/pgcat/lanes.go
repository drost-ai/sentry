package pgcat

import (
	"github.com/drost-ai/sentry/internal/catalog"
	"sync/atomic"
	"time"
)

type laneCounters struct {
	transactions, attempts, retries, committed, failed atomic.Uint64
	waitNanos, heldNanos                               atomic.Int64
}

func (b *Backend) WriterStats() catalog.WriterStats {
	out := catalog.WriterStats{Mode: b.writerLanes, Active: b.activeWrites.Load(), Peak: b.peakWrites.Load()}
	for i := 0; i < b.writerLanes; i++ {
		c := &b.laneStats[i]
		out.Lanes = append(out.Lanes, catalog.LaneStats{Lane: catalog.WriteLane(i).String(), Transactions: c.transactions.Load(), Attempts: c.attempts.Load(), Retries: c.retries.Load(), Committed: c.committed.Load(), Failed: c.failed.Load(), WaitNanos: c.waitNanos.Load(), HeldNanos: c.heldNanos.Load()})
	}
	return out
}
func (b *Backend) enterAttempt() func() {
	active := b.activeWrites.Add(1)
	for peak := b.peakWrites.Load(); active > peak; peak = b.peakWrites.Load() {
		if b.peakWrites.CompareAndSwap(peak, active) {
			break
		}
	}
	return func() { b.activeWrites.Add(-1) }
}
func (c *laneCounters) finish(start time.Time, err error) {
	c.heldNanos.Add(int64(time.Since(start)))
	if err == nil {
		c.committed.Add(1)
	} else {
		c.failed.Add(1)
	}
}
