package store

import (
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// PrefetchArchivePendingFacts carries placement already observed by a real
// custody_pending scan in this same catalog transaction into related reads.
// It accepts no caller-supplied group, slot or history identifier. A queued
// key is not proof that the record exists: legacy overrides win, only positive
// native record results are cached, and every miss takes the global fallback.
// No reference survives this snapshot, so restore/slot reuse cannot rebind it.
func (t *Tx) PrefetchArchivePendingFacts(keys []string) {
	ids := make([]string, len(keys))
	hints := ArchivePlacements{History: t.ArchivePlacementHistory(), Groups: map[string]string{}}
	for i, key := range keys {
		if len(key) <= 17 || key[16] != 0 || !contract.ValidEvidenceID(key[17:]) {
			t.fail(ErrIntegrity)
			return
		}
		if _, err := strconv.ParseUint(key[:16], 16, 64); err != nil {
			t.fail(ErrIntegrity)
			return
		}
		id := key[17:]
		ids[i] = id
		group := t.groupLocations["custody_pending"][key]
		if strings.HasPrefix(group, "eg_") && strings.HasSuffix(group, "_d") {
			hints.Groups[id] = group
		}
	}
	t.PrefetchArchivePlacements(ids, hints)
	t.PrefetchRecordFacts(ids)
}
