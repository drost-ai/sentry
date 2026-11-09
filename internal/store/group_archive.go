package store

import (
	"encoding/json"
	"math"
	"strings"
)

const groupArchiveSegments = "evidence_group_archive_segments"

type GroupSegmentReference struct {
	Group          string   `json:"group"`
	Segment        string   `json:"segment"`
	Count          uint64   `json:"count"`
	RawRetired     bool     `json:"raw_retired"`
	DerivedRetired bool     `json:"derived_retired"`
	Protected      []string `json:"raw_protected_exceptions,omitempty"`
}

func (t *Tx) retireGroupSegmentMetadata(g *EvidenceGroup) error {
	for seg, count := range g.Segments {
		key := seg + "\x00" + g.ID
		var ref GroupSegmentReference
		found, err := t.Get(groupArchiveSegments, key, &ref)
		if err != nil {
			return err
		}
		if !found || ref.Count != count || !ref.RawRetired {
			return ErrIntegrity
		}
		ref.DerivedRetired = true
		if err := t.Put(groupArchiveSegments, key, ref); err != nil {
			return err
		}
	}
	return nil
}

// Resource metadata cannot disappear before every native metadata unit that
// refers to it has retired. This inspects one reference per group, not members.
func (t *Tx) GroupSegmentMetadataRetired(seg string) (bool, error) {
	ready := true
	err := t.ForEach(groupArchiveSegments, seg+"\x00", "", func(_ string, raw []byte) error {
		var ref GroupSegmentReference
		if err := json.Unmarshal(raw, &ref); err != nil {
			return err
		}
		if ref.Segment != seg || ref.Count == 0 {
			return ErrIntegrity
		}
		refReady := ref.DerivedRetired
		if !refReady {
			g, err := t.EvidenceGroup(ref.Group)
			if err != nil {
				return err
			}
			if g != nil {
				ready = ready && (g.DerivedRetiredAt != nil)
				return nil
			}
			native, err := t.nativeGroups()
			if err != nil {
				return err
			}
			state, found, err := native.GroupState(ref.Group + "_d")
			if err != nil {
				return err
			}
			refReady = !found || state.Retired
		}
		ready = ready && refReady

		return nil
	})
	return ready, err
}

func (t *Tx) BackfillGroupArchiveReferences(limit int) (bool, error) {
	if string(t.GetRaw(bucketMeta, "resource_group_refs_done")) == "1" {
		return true, nil
	}
	after := string(t.GetRaw(bucketMeta, "resource_group_refs_after"))
	n := 0
	err := t.ForEach(evidenceGroups, "", after, func(id string, raw []byte) error {
		var g EvidenceGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.ID != id {
			return ErrIntegrity
		}
		for seg, count := range g.Segments {
			key := seg + "\x00" + g.ID
			var ref GroupSegmentReference
			found, err := t.Get(groupArchiveSegments, key, &ref)
			if err != nil {
				return err
			}
			if !found {
				if g.RawRetiredAt == nil {
					return ErrIntegrity
				}
				ref = GroupSegmentReference{Group: g.ID, Segment: seg, Count: count, RawRetired: true}
			}
			if g.DerivedRetiredAt != nil {
				ref.DerivedRetired = true
			}
			if !found || g.DerivedRetiredAt != nil {
				if err := t.Put(groupArchiveSegments, key, ref); err != nil {
					return err
				}
			}
		}
		after = id
		n++
		if n >= limit {
			return ErrStop
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if n < limit {
		return true, t.PutRaw(bucketMeta, "resource_group_refs_done", []byte("1"))
	}
	return false, t.PutRaw(bucketMeta, "resource_group_refs_after", []byte(after))
}

func (t *Tx) GroupArchiveSegment(id, before, after string) error {
	return t.GroupArchiveSegmentMembership(id, before, after, false)
}

// A committed original still physically contains a member after an isolated
// copy is published. Retain that immutable membership for group-based GC.
func (t *Tx) GroupArchiveSegmentMembership(id, before, after string, preserveBefore bool) error {
	if t.s.groupRetention == nil || before == after {
		return nil
	}
	g, err := t.EvidenceGroupFor(id)
	if err != nil || g == nil {
		return err
	}
	if g.RawRetiredAt != nil {
		return ErrExpired
	}
	if g.Segments == nil {
		g.Segments = map[string]uint64{}
	}
	for _, change := range []struct {
		id  string
		add bool
	}{{before, false}, {after, true}} {
		if change.id == "" {
			continue
		}
		if !change.add && preserveBefore {
			continue
		}
		key := change.id + "\x00" + g.ID
		var ref GroupSegmentReference
		found, err := t.Get(groupArchiveSegments, key, &ref)
		if err != nil {
			return err
		}
		if !found {
			ref = GroupSegmentReference{Group: g.ID, Segment: change.id}
		}
		if ref.RawRetired {
			return ErrExpired
		}
		if change.add {
			if len(g.Segments) >= 512+t.s.groupRetention.MaxProtectedRecords && g.Segments[change.id] == 0 {
				return ErrIntegrity
			}
			ref.Count++
			g.Segments[change.id]++
		} else {
			if ref.Count == 0 || g.Segments[change.id] == 0 {
				return ErrIntegrity
			}
			ref.Count--
			g.Segments[change.id]--
		}
		if ref.Count == 0 {
			if err := t.Delete(groupArchiveSegments, key); err != nil {
				return err
			}
			delete(g.Segments, change.id)
		} else {
			if err := t.Put(groupArchiveSegments, key, ref); err != nil {
				return err
			}
		}
	}
	return t.putEvidenceGroup(g)
}
func (t *Tx) GroupJournalDependency(id string, seq uint64) error {
	if t.s.groupRetention == nil {
		return nil
	}
	g, err := t.EvidenceGroupFor(id)
	if err != nil || g == nil {
		return err
	}
	if g.DerivedRetiredAt != nil {
		return ErrExpired
	}
	// Preserve the existing retired/exhausted guards, but do not rewrite the
	// whole descriptor for each member of one already-covered custody frame.
	// Any newly allocated frame raises the maximum and still changes Revision.
	if g.Revision == math.MaxUint64 {
		return ErrIntegrity
	}
	if seq <= g.JournalThrough {
		return nil
	}
	g.JournalThrough = seq
	return t.putEvidenceGroup(g)
}
func (t *Tx) retireGroupSegments(g *EvidenceGroup, xs []GroupException) error {
	for seg, count := range g.Segments {
		key := seg + "\x00" + g.ID
		var ref GroupSegmentReference
		found, err := t.Get(groupArchiveSegments, key, &ref)
		if err != nil {
			return err
		}
		if !found || ref.Count != count {
			return ErrIntegrity
		}
		ref.RawRetired = true
		for _, x := range xs {
			raw := false
			for _, v := range x.Owners {
				raw = raw || v
			}
			if !raw {
				continue
			}
			var c struct {
				SegmentID string `json:"segment_id"`
			}
			if found, err := t.Get("custody", x.EvidenceID, &c); err != nil {
				return err
			} else if found && c.SegmentID == seg {
				ref.Protected = append(ref.Protected, x.EvidenceID)
			}
		}
		if err := t.Put(groupArchiveSegments, key, ref); err != nil {
			return err
		}
	}
	return nil
}

// GroupSegmentEligibility returns exact covered counts and only sparse raw
// exceptions. A caller uses it as a full-segment fast path only if count equals
// the immutable manifest's membership; otherwise legacy checks remain required.
func (t *Tx) GroupSegmentEligibility(seg string) (count uint64, ready bool, exceptions []string, err error) {
	ready = true
	err = t.ForEach(groupArchiveSegments, seg+"\x00", "", func(key string, raw []byte) error {
		var ref GroupSegmentReference
		if err := json.Unmarshal(raw, &ref); err != nil {
			return err
		}
		if ref.Segment != seg || !strings.HasSuffix(key, "\x00"+ref.Group) || ref.Count == 0 {
			return ErrIntegrity
		}
		count += ref.Count
		if !ref.RawRetired {
			g, err := t.EvidenceGroup(ref.Group)
			if err != nil {
				return err
			}
			if g != nil && g.SealedCustody() {
				ready = ready && g.RawRetiredAt != nil
				xs, err := t.groupExceptionsFor(g)
				if err != nil {
					return err
				}
				for _, x := range xs {
					requiresRaw := false
					for _, raw := range x.Owners {
						requiresRaw = requiresRaw || raw
					}
					if requiresRaw {
						exceptions = append(exceptions, x.EvidenceID)
					}
				}
				return nil
			}
		}
		ready = ready && ref.RawRetired
		exceptions = append(exceptions, ref.Protected...)
		return nil
	})
	return
}
func (t *Tx) ForgetGroupSegmentReferences(seg string) error {
	var keys []string
	if err := t.ForEach(groupArchiveSegments, seg+"\x00", "", func(key string, _ []byte) error { keys = append(keys, key); return nil }); err != nil {
		return err
	}
	for _, key := range keys {
		if err := t.Delete(groupArchiveSegments, key); err != nil {
			return err
		}
	}
	return nil
}
