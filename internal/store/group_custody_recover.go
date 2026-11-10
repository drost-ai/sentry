package store

import (
	"math"
)

// RecoverNativePendingClaims is an explicit stopped-restore operation. It
// preserves committed proofs and cancels pending grants from discarded history;
// new ordinary preparation cannot revive those old owners or payload objects.
func (t *Tx) RecoverNativePendingClaims(authorize func(*Tx) error) (segments []string, err error) {
	if authorize == nil {
		return nil, ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return nil, err
	}
	if len(t.s.RestoreLineage()) == 0 && len(t.GetRaw(bucketMeta, metaRestorePoints)) == 0 {
		return nil, ErrIntegrity
	}
	mutated, finished := false, false
	defer func() {
		if mutated && (!finished || err != nil) {
			if err != nil {
				t.fail(err)
			} else {
				t.fail(ErrIntegrity)
			}
		}
	}()
	history := t.ArchivePlacementHistory()
	seen := map[string]bool{}
	var groups []EvidenceGroup
	after := ""
	for {
		page, err := t.EvidenceGroups(after, 256)
		if err != nil {
			return nil, err
		}
		groups = append(groups, page...)
		if len(page) < 256 {
			break
		}
		after = page[len(page)-1].ID
	}
	for _, info := range groups {
		if !info.SealedCustody() {
			continue
		}
		if info.DerivedRetiredAt != nil {
			// Work queues are rebuildable accelerators, not authority. A backup
			// may retain an obsolete hint even though retirement is durable.
			mutated = true
			if err := t.clearNativeCustodyWork(&info); err != nil {
				return nil, err
			}
			continue
		}
		var head GroupCustodySeal
		found, err := t.sealGet(info.ID, "head/"+info.ID, &head)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		h, err := t.GroupCustodySeal(info.ID)
		if err != nil {
			return nil, err
		}
		state, err := t.custodyCoverage(h)
		if err != nil {
			return nil, err
		}
		changedGroup := false
		for index := 0; index < len(h.PageDigests); index++ {
			if state.Allocated[index/64]&(1<<uint(index%64)) == 0 {
				continue
			}
			cell, found, err := t.custodyCoverageCell(h, state, index)
			if err != nil {
				return nil, err
			}
			if !found {
				return nil, ErrIntegrity
			}
			changed := false
			for key, a := range cell.Assignments {
				if a.CommittedAt != nil || a.Cancelled || a.History == history {
					continue
				}
				if *state.UnfinishedAssignments == 0 {
					return nil, ErrIntegrity
				}
				state.setUnfinishedAssignments(*state.UnfinishedAssignments - 1)
				for i := range cell.Unclaimed {
					cell.Unclaimed[i] |= a.Active[i]
				}
				a.Active = custodyBits{}
				a.Cancelled = true
				cell.Assignments[key] = a
				changed = true
				if !seen[key] {
					segments = append(segments, key)
					seen[key] = true
				}
			}
			if changed {
				if cell.Version == math.MaxUint64 {
					return nil, ErrIntegrity
				}
				cell.Version++
				cell.MAC = t.s.coverageCellMAC(cell)
				mutated = true
				if err := t.putCoverageValue(info.ID, coverageCellKey(info.ID, index), cell); err != nil {
					t.fail(err)
					return nil, err
				}
				if cell.Unclaimed.count() > 0 {
					state.NextCell = min(state.NextCell, index)
				}
				changedGroup = true
			}
		}
		if changedGroup {
			if state.Version == math.MaxUint64 {
				return nil, ErrIntegrity
			}
			state.Version++
			state.MAC = t.s.coverageStateMAC(state)
			if err := t.putCoverageValue(info.ID, coverageStateKey(info.ID), state); err != nil {
				t.fail(err)
				return nil, err
			}
			if err := t.ScheduleEvidenceGroup(info.ID, t.s.clock()); err != nil {
				return nil, err
			}
		}
		mutated = true
		if info.RawRetiredAt != nil {
			if err := t.clearNativeCustodyWork(&info); err != nil {
				return nil, err
			}
			continue
		}
		if state.NextCell < len(h.PageDigests) {
			if err := t.PutRaw(nativeCustodyReadyQueue, info.ID, []byte("1")); err != nil {
				return nil, err
			}
		} else {
			if err := t.Delete(nativeCustodyReadyQueue, info.ID); err != nil {
				return nil, err
			}
		}
	}
	finished = true
	return segments, nil
}
