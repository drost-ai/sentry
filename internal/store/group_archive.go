package store

import (
	"encoding/json"
	"strings"
)

const groupArchiveSegments = "evidence_group_archive_segments"

type GroupSegmentReference struct {
	Group      string   `json:"group"`
	Segment    string   `json:"segment"`
	Count      uint64   `json:"count"`
	RawRetired bool     `json:"raw_retired"`
	Protected  []string `json:"raw_protected_exceptions,omitempty"`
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
	g.JournalThrough = max(g.JournalThrough, seq)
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
