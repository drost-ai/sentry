package archive

import (
	"sync"
	"sync/atomic"

	"github.com/drost-ai/sentry/internal/store"
)

// Locality only: loss/eviction/restart restores the global lookup path.
// No payloads, extra durable identities or negative lookup results are cached.
type archivePlacementCache struct {
	enabled      atomic.Bool
	mu           sync.Mutex
	entries      map[string]store.ArchivePlacements
	order        []string
	records      int
	hits, misses uint64
}

func (a *Archiver) EnablePlacementHintsExperiment() { a.placements.enabled.Store(true) }

func (a *Archiver) PlacementHintsInfo() map[string]any {
	c := &a.placements
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{"enabled": c.enabled.Load(), "segments": len(c.entries), "records": c.records, "hits": c.hits, "misses": c.misses, "scope": "process-local positive placements, 32segments/8192records; all misses fall back globally"}
}

func (c *archivePlacementCache) forgetLocked(id string) {
	if entry, ok := c.entries[id]; ok {
		c.records -= len(entry.Groups)
		delete(c.entries, id)
	}
	for i, key := range c.order {
		if key == id {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
}
func (c *archivePlacementCache) forget(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forgetLocked(id)
}

func (c *archivePlacementCache) remember(id string, hints store.ArchivePlacements) {
	if !c.enabled.Load() {
		return
	}
	c.rememberExact(id, hints)
}

// rememberExact keeps the placements of a segment's claimed native members.
// These are not learned from reads: a custody claim names the group each
// member belongs to. They are kept whether or not the learned-hints
// experiment is on, and are still locality only: after a restart, or if a
// hint no longer holds, the reader falls back to the global lookup.
func (c *archivePlacementCache) rememberExact(id string, hints store.ArchivePlacements) {
	if len(hints.Groups) == 0 || len(hints.Groups) > 8192 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]store.ArchivePlacements{}
	}
	c.forgetLocked(id)
	for len(c.order) >= 32 || c.records+len(hints.Groups) > 8192 {
		c.forgetLocked(c.order[0])
	}
	copy := store.ArchivePlacements{History: hints.History, Groups: map[string]string{}}
	for key, group := range hints.Groups {
		copy.Groups[key] = group
	}
	c.entries[id] = copy
	c.order = append(c.order, id)
	c.records += len(copy.Groups)
}

func (c *archivePlacementCache) get(id string) store.ArchivePlacements {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.entries[id]; ok {
		c.hits++
		return entry
	}
	c.misses++
	return store.ArchivePlacements{}
}
