package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/catalog"
)

// ArchivePlacements is optional process-local locality information learned
// from positive record reads. It is never an absence proof or a client grant.
type ArchivePlacements struct {
	History string
	Groups  map[string]string
}

func (t *Tx) ArchivePlacementHistory() string {
	h := sha256.Sum256(t.GetRaw(bucketMeta, metaRestorePoints))
	return hex.EncodeToString(h[:])
}

func (t *Tx) RecordNativePlacement(id string) (string, error) {
	g := t.groupLocation(bucketRecords, id)
	if !strings.HasPrefix(g, "eg_") || !strings.HasSuffix(g, "_d") {
		g = ""
	}
	return g, t.err
}

// PrefetchArchivePlacements retains ordinary-value precedence. Only positive
// native results enter the read cache; stale, missing, retired or wrong hints
// fall back to the full global lookup. All record admissions and public opaque
// ID lookups keep their original global collision/duplicate checks.
func (t *Tx) PrefetchArchivePlacements(ids []string, hints ArchivePlacements) {
	if !t.s.hasGroups || len(hints.Groups) == 0 || hints.History != t.ArchivePlacementHistory() || t.err != nil {
		return
	}
	br, batchLegacy := t.btx.(catalog.BatchReader)
	g, err := t.nativeGroups()
	if err != nil {
		t.fail(err)
		return
	}
	native, ok := g.(catalog.GroupBatchReader)
	if !ok {
		return
	}
	var want [][]byte
	for _, id := range ids {
		if _, written := t.ov.writes[bucketRecords][id]; written {
			continue
		}
		if _, cached := t.reads[bucketRecords][id]; cached {
			continue
		}
		if hints.Groups[id] != "" {
			want = append(want, []byte(id))
		}
	}
	if len(want) == 0 {
		return
	}
	var legacy map[string][]byte
	if batchLegacy {
		t.s.backendReads.Add(1)
		t.breads++
		legacy, err = br.GetMany(bucketRecords, want)
	} else {
		legacy = map[string][]byte{}
		for _, key := range want {
			t.s.backendReads.Add(1)
			t.breads++
			var value []byte
			value, err = t.btx.Get(bucketRecords, key)
			if err != nil {
				break
			}
			if value != nil {
				legacy[string(key)] = value
			}
		}
	}
	if err != nil {
		t.fail(err)
		return
	}
	byGroup := map[string][][]byte{}
	for _, key := range want {
		id := string(key)
		if value := legacy[id]; value != nil {
			t.cacheArchivePlacement(id, value, "")
		} else if catalog.ValidGroup(hints.Groups[id]) {
			byGroup[hints.Groups[id]] = append(byGroup[hints.Groups[id]], key)
		}
	}
	if reader, ok := g.(catalog.MultiGroupOverlayReader); ok && t.s.multiGroupPrefetch.Load() && len(byGroup) > 1 {
		// Ordinary exceptions were read FIRST. Never pin a hinted native
		// resource for a record already resolved authoritatively in legacy.
		t.s.backendReads.Add(1)
		t.breads++
		rows, err := reader.GetGroupsOverlayMany(bucketRecords, byGroup)
		if err != nil {
			t.fail(err)
			return
		}
		for id, row := range rows.Values {
			t.cacheArchivePlacement(id, row.Value, row.Group)
		}
		// Wrong/unavailable hints remain unresolved, never cached absent.
		t.PrefetchRecordFacts(ids)
		return
	}
	groups := make([]string, 0, len(byGroup))
	for group := range byGroup {
		groups = append(groups, group)
	}
	sort.Strings(groups)
	for _, group := range groups {
		t.s.backendReads.Add(1)
		t.breads++
		values, err := native.GetGroupMany(group, bucketRecords, byGroup[group])
		if errors.Is(err, catalog.ErrGroupMissing) || errors.Is(err, catalog.ErrGroupRetired) {
			continue
		}
		if err != nil {
			t.fail(err)
			return
		}
		for id, value := range values {
			t.cacheArchivePlacement(id, value, group)
		}
	}
	// Unresolved values are intentionally not cached as absent here.
	t.PrefetchRecordFacts(ids)
}

func (t *Tx) cacheArchivePlacement(id string, value []byte, group string) {
	if t.reads == nil {
		t.reads = map[string]map[string][]byte{}
	}
	if t.reads[bucketRecords] == nil {
		t.reads[bucketRecords] = map[string][]byte{}
	}
	t.reads[bucketRecords][id] = value
	t.rememberGroup(bucketRecords, id, group)
	if group == "" {
		t.rememberLegacyRecord(id, value)
	}
}
