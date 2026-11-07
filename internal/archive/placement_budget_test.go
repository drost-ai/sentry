package archive

import (
	"fmt"
	"sync"
	"testing"

	"github.com/drost-ai/sentry/internal/store"
)

func TestPlacementCacheBoundsAndOwnsItsMetadata(t *testing.T) {
	var c archivePlacementCache
	c.enabled.Store(true)
	groups := map[string]string{}
	for i := 0; i < 4096; i++ {
		groups[fmt.Sprint(i)] = "eg_0000000000000001_d"
	}
	for i := 0; i < 40; i++ {
		c.remember(fmt.Sprint(i), store.ArchivePlacements{History: "history", Groups: groups})
	}
	if c.records > 8192 || len(c.entries) > 32 {
		t.Fatal("cache exceeded its metadata budget", c.records, len(c.entries))
	}
	if len(c.get("0").Groups) != 0 {
		t.Fatal("oldest segment not evicted")
	}
	groups["0"] = "caller mutation"
	if c.get("39").Groups["0"] == "caller mutation" {
		t.Fatal("cache borrowed a mutable caller map")
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				id := fmt.Sprintf("%d-%d", worker, i)
				c.remember(id, store.ArchivePlacements{Groups: map[string]string{"record": "group"}})
				_ = c.get(id)
				c.forget(id)
			}
		}(worker)
	}
	wg.Wait()
	if c.records > 8192 || len(c.entries) > 32 {
		t.Fatal("concurrent cache exceeded its budget")
	}
}
