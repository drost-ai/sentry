package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"github.com/drost-ai/sentry/internal/catalog"
)

const nativeImportPending = "native_custody_import_pending"

// RebindImportedNativeCustody is only for a stopped copy into an empty owned
// destination marked by migrate. It does not reinterpret/adopt an orphan.
// Every complete root/page and current immutable member header is checked
// before signing the new physical binding; original roots/refs remain intact.
func (s *Store) RebindImportedNativeCustody(ctx context.Context) error {
	var ids []string
	if err := s.custodyView(ctx, func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		ids = ids[:0]
		if !s.UsesSealedCustody() {
			return nil
		}
		if string(tx.GetRaw(bucketMeta, nativeImportPending)) != "v1" {
			return ErrIntegrity
		}
		return tx.ForEach(evidenceGroups, "", "", func(id string, _ []byte) error {
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g != nil && g.SealedCustody() && g.DerivedRetiredAt == nil {
				ids = append(ids, id)
			}
			return nil
		})
	}); err != nil {
		return err
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.Update(func(tx *Tx) error {
			if string(tx.GetRaw(bucketMeta, nativeImportPending)) != "v1" {
				return ErrIntegrity
			}
			g, err := tx.EvidenceGroup(id)
			if err != nil {
				return err
			}
			if g == nil {
				return ErrIntegrity
			}
			var h GroupCustodySeal
			found, err := tx.sealGet(id, "head/"+id, &h)
			if err != nil {
				return err
			}
			if !found {
				var coverage groupCoverageState
				active, err := tx.coverageGet(id, coverageStateKey(id), &coverage)
				if err != nil {
					return err
				}
				if active {
					return ErrIntegrity
				}
				return nil
			}
			if h.Version != 1 || h.Group != id || h.AdmissionMAC != g.Identity.MAC || h.Count != g.Count || len(h.PageDigests) != int((h.Count+255)/256) || len(h.MAC) != 64 || subtle.ConstantTimeCompare([]byte(h.MAC), []byte(s.sealMAC(h))) != 1 {
				return ErrIntegrity
			}
			native, err := tx.nativeGroups()
			if err != nil {
				return err
			}
			state, exists, err := native.GroupState(g.DerivedID())
			if err != nil {
				return err
			}
			if !exists || state.Retired {
				return ErrIntegrity
			}
			expected := map[string]bool{}
			for page, digest := range h.PageDigests {
				raw, err := native.GetGroup(g.DerivedID(), custodyMemberPages, []byte(pageKey(h.MAC, page)))
				if err != nil {
					return err
				}
				if pageDigest(raw) != digest {
					return ErrIntegrity
				}
				var members []CustodyMember
				if json.Unmarshal(raw, &members) != nil || len(members) != int(min(uint64(256), h.Count-uint64(page*256))) {
					return ErrIntegrity
				}
				for index, m := range members {
					if expected[m.EvidenceID] {
						return ErrIntegrity
					}
					expected[m.EvidenceID] = true
					if m.Ordinal != uint64(page*256+index+1) {
						return ErrIntegrity
					}
					raw, err := native.GetGroup(g.DerivedID(), bucketRecords, []byte(m.EvidenceID))
					if err != nil {
						return err
					}
					var row recordEntry
					if raw == nil || json.Unmarshal(raw, &row) != nil || row.Group != g.ID || !groupHolds(g, &row) || row.ExpiredAt != nil || row.EvictedAt != nil || row.DerivedExpiredAt != nil {
						return ErrIntegrity
					}
					actual := memberFromRecord(&row)
					if err := s.validateCustodyMember(g, actual); err != nil {
						return err
					}
					actual.AdmissionMAC = ""
					want, _ := json.Marshal(m)
					got, _ := json.Marshal(actual)
					if string(want) != string(got) {
						return ErrIntegrity
					}
				}
			}
			actualCount := 0
			if err := native.ScanGroup(g.DerivedID(), bucketRecords, catalog.ScanOptions{}, func(key, value []byte) error {
				if !expected[string(key)] {
					return ErrIntegrity
				}
				actualCount++
				return nil
			}); err != nil {
				return err
			}
			if actualCount != len(expected) || uint64(actualCount) != h.Count {
				return ErrIntegrity
			}
			coverage, err := tx.custodyCoverage(&h)
			if err != nil {
				return err
			}
			unfinished, err := tx.countUnfinishedAssignments(&h, coverage)
			if err != nil {
				return err
			}
			if unfinished != *coverage.UnfinishedAssignments {
				return ErrIntegrity
			}
			return tx.installCustodyBinding(&h, custodyNativeBinding{ID: state.ID, Slot: state.Slot, Generation: state.Generation, ValueRevision: state.ValueRevision})
		}); err != nil {
			return err
		}
	}
	return s.Update(func(tx *Tx) error { return tx.Delete(bucketMeta, nativeImportPending) })
}
