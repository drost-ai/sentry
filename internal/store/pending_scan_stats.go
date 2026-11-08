package store

import "sync/atomic"

// Fixed-cardinality attempt counters. They contain no keys, IDs or payloads,
// and include work from aborted transactions. Page selection is not a hit rate.
type pendingScanCounters struct {
	plans, registryNS, considered, certified, fallback   atomic.Uint64
	pages, selected, empty, zeroSelected, nativeNS, rows atomic.Uint64
	histogram                                            [14]atomic.Uint64
}
type PendingScanStats struct {
	Plans, RegistryNanos, Considered, Certified, Fallback                                  uint64
	Pages, SelectedGroups, EmptyNativePages, ZeroSelectedPages, NativeNanos, CollectedRows uint64
	SelectedGroupsHistogram                                                                [14]uint64
}

func (c *pendingScanCounters) snapshot() PendingScanStats {
	s := PendingScanStats{Plans: c.plans.Load(), RegistryNanos: c.registryNS.Load(), Considered: c.considered.Load(), Certified: c.certified.Load(), Fallback: c.fallback.Load(), Pages: c.pages.Load(), SelectedGroups: c.selected.Load(), EmptyNativePages: c.empty.Load(), ZeroSelectedPages: c.zeroSelected.Load(), NativeNanos: c.nativeNS.Load(), CollectedRows: c.rows.Load()}
	for i := range s.SelectedGroupsHistogram {
		s.SelectedGroupsHistogram[i] = c.histogram[i].Load()
	}
	return s
}
func (c *pendingScanCounters) selection(n int) {
	c.pages.Add(1)
	c.selected.Add(uint64(n))
	if n == 0 {
		c.zeroSelected.Add(1)
	}
	bucket := 0
	if n > 0 {
		bucket = 1
		for bound := 1; bound < n && bucket < len(c.histogram)-1; bound *= 2 {
			bucket++
		}
	}
	c.histogram[bucket].Add(1)
}
func (t *Tx) pendingScanCounters() *pendingScanCounters {
	r := t.s.keyFilters.Load()
	if r == nil {
		return nil
	}
	if t.Writable() {
		return &r.pendingWriter
	}
	return &r.pendingReader
}
