package archive

import (
	"crypto/subtle"
	"encoding/json"

	"github.com/drost-ai/sentry/internal/store"
)

type memberClassification struct {
	Native  uint64   `json:"native"`
	Legacy  []string `json:"legacy"`
	Members []string `json:"members"`
}

func memberMAC(st *store.Store, seg *Segment) string {
	bytes, _ := json.Marshal(memberClassification{seg.NativeMembers, seg.LegacyMembers, seg.Entries})
	return st.MAC([]byte("archive-member-classification/v1"), []byte(seg.ID), bytes)
}

func (a *Archiver) indexSegmentMembers(tx *store.Tx, seg *Segment) error {
	if a.st.GroupRetention() == nil {
		return nil
	}
	tx.PrefetchRecordFacts(seg.Entries)
	seg.MemberIndex = 1
	var hints store.ArchivePlacements
	usePlacements := a.placements.enabled.Load()
	for _, id := range seg.Entries {
		native, err := tx.RecordUsesNativeGroup(id)
		if err != nil {
			return err
		}
		if native {
			seg.NativeMembers++
			if usePlacements {
				if hints.Groups == nil {
					hints = store.ArchivePlacements{History: tx.ArchivePlacementHistory(), Groups: map[string]string{}}
				}
				group, err := tx.RecordNativePlacement(id)
				if err != nil {
					return err
				}
				hints.Groups[id] = group
			}
		} else {
			seg.LegacyMembers = append(seg.LegacyMembers, id)
		}
	}
	seg.MemberMAC = memberMAC(a.st, seg)
	if len(hints.Groups) > 0 {
		id := seg.ID
		tx.OnCommit(func() { a.placements.remember(id, hints) })
	}
	return nil
}

// Builds may explicitly skip corrupt/unavailable members. Preserve the
// original classification for remaining members and sign the reduced set.
func (a *Archiver) refreshSegmentMembers(seg *Segment) error {
	if seg.MemberIndex == 0 {
		return nil
	}
	if seg.MemberIndex != 1 {
		return store.ErrIntegrity
	}
	remaining := map[string]bool{}
	for _, id := range seg.Entries {
		remaining[id] = true
	}
	var legacy []string
	for _, id := range seg.LegacyMembers {
		if remaining[id] {
			legacy = append(legacy, id)
		}
	}
	if len(legacy) > len(seg.Entries) {
		return store.ErrIntegrity
	}
	seg.LegacyMembers = legacy
	seg.NativeMembers = uint64(len(seg.Entries) - len(legacy))
	seg.MemberMAC = memberMAC(a.st, seg)
	return nil
}

func ValidateMemberIndex(tx *store.Tx, seg *Segment) error {
	if seg.MemberIndex != 1 || seg.MetadataRetiredAt != nil || seg.NativeMembers+uint64(len(seg.LegacyMembers)) != uint64(len(seg.Entries)) {
		return store.ErrIntegrity
	}
	seen := map[string]bool{}
	for _, id := range seg.Entries {
		if seen[id] {
			return store.ErrIntegrity
		}
		seen[id] = true
	}
	legacy := map[string]bool{}
	for _, id := range seg.LegacyMembers {
		if !seen[id] || legacy[id] {
			return store.ErrIntegrity
		}
		legacy[id] = true
	}
	if subtle.ConstantTimeCompare([]byte(seg.MemberMAC), []byte(memberMAC(tx.Store(), seg))) != 1 {
		return store.ErrIntegrity
	}
	return nil
}
