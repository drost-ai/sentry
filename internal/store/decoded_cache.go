package store

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"time"
)

type decodedGroup struct {
	raw   []byte
	value EvidenceGroup
}
type decodedRecord struct {
	raw   []byte
	value recordEntry
}

// Bound encoded snapshots as well as entry count. This is an encoded-byte
// budget, not a promise of an exact Go heap size for decoded maps/strings.
const decodedSnapshotBytes = 8 << 20

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}
func cloneEvidenceGroup(g EvidenceGroup) EvidenceGroup {
	if g.Identity != nil {
		identity := *g.Identity
		g.Identity = &identity
	}
	g.Sources = maps.Clone(g.Sources)
	g.Segments = maps.Clone(g.Segments)
	g.SealedAt = cloneTime(g.SealedAt)
	g.RawEvictedAt = cloneTime(g.RawEvictedAt)
	g.RawRetiredAt = cloneTime(g.RawRetiredAt)
	g.DerivedRetiredAt = cloneTime(g.DerivedRetiredAt)
	return g
}
func cloneRecordEntry(r recordEntry) recordEntry {
	r.GroupIndexKeys = slices.Clone(r.GroupIndexKeys)
	r.Blobs = slices.Clone(r.Blobs)
	r.Envelope = bytes.Clone(r.Envelope)
	r.EvictedAt = cloneTime(r.EvictedAt)
	r.ExpiredAt = cloneTime(r.ExpiredAt)
	r.DerivedExpiredAt = cloneTime(r.DerivedExpiredAt)
	if r.SharedEnvelope != nil {
		v := *r.SharedEnvelope
		r.SharedEnvelope = &v
	}
	return r
}

func (t *Tx) decodedGroupValue(id string, raw []byte) (EvidenceGroup, error) {
	if cached, ok := t.decodedGroups[id]; ok && bytes.Equal(cached.raw, raw) {
		return cloneEvidenceGroup(cached.value), nil
	}
	var g EvidenceGroup
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	t.rememberDecodedGroup(&g, raw)
	return g, nil
}

func (t *Tx) rememberDecodedGroup(g *EvidenceGroup, raw []byte) {
	if t.decodedGroups == nil {
		t.decodedGroups = map[string]decodedGroup{}
	}
	old, exists := t.decodedGroups[g.ID]
	if (exists || len(t.decodedGroups) < maxCachedReads) && t.decodedBytes-len(old.raw)+len(raw) <= decodedSnapshotBytes {
		t.decodedBytes += len(raw) - len(old.raw)
		t.decodedGroups[g.ID] = decodedGroup{bytes.Clone(raw), cloneEvidenceGroup(*g)}
	} else if exists {
		delete(t.decodedGroups, g.ID)
		t.decodedBytes -= len(old.raw)
	}
}

func (t *Tx) rememberDecodedRecord(id string, r *recordEntry, raw []byte) {
	if t.decodedRecords == nil {
		t.decodedRecords = map[string]decodedRecord{}
	}
	old, exists := t.decodedRecords[id]
	if (exists || len(t.decodedRecords) < maxCachedReads) && t.decodedBytes-len(old.raw)+len(raw) <= decodedSnapshotBytes {
		t.decodedBytes += len(raw) - len(old.raw)
		t.decodedRecords[id] = decodedRecord{bytes.Clone(raw), cloneRecordEntry(*r)}
	} else if exists {
		delete(t.decodedRecords, id)
		t.decodedBytes -= len(old.raw)
	}
}
