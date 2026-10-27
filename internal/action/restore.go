package action

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// Migration validation and restore fencing (E03 SC-12,
// docs/e03-custody-contract.md section 11).

// ValidateIndexes checks the action ledger's secondary indexes: active
// entries name active controls of their target and every active control
// has one, idempotency owners and target indexes name existing actions,
// and active controls' policy revisions exist.
func ValidateIndexes(tx *store.Tx, limit int) ([]store.Problem, error) {
	var out []store.Problem
	add := func(p store.Problem) error {
		out = append(out, p)
		if len(out) >= limit {
			return store.ErrStop
		}
		return nil
	}
	check := func(bucket string, fn func(k string, raw []byte) error) error {
		if err := tx.ForEach(bucket, "", "", fn); err != nil && err != store.ErrStop {
			return err
		}
		return nil
	}
	if err := check(bucketActive, func(k string, _ []byte) error {
		target, id, _ := strings.Cut(k, "\x00")
		rec, err := rawAction(tx, id)
		if err != nil {
			return err
		}
		if rec == nil || rec.Target != target || !contract.IsActiveState(rec.State) {
			return add(store.Problem{Check: "action_active", Subject: id, Detail: "active index entry without an active control of " + target, Repair: "drop the index entry (the control's own record is authoritative)"})
		}
		return nil
	}); err != nil || len(out) >= limit {
		return out, err
	}
	if err := check(bucketActions, func(id string, raw []byte) error {
		var rec actionRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return add(store.Problem{Check: "action", Subject: id, Detail: "undecodable action record", Repair: "restore it from the source catalog"})
		}
		if contract.IsActiveState(rec.State) {
			if tx.GetRaw(bucketActive, rec.Target+"\x00"+id) == nil {
				if err := add(store.Problem{Check: "action_active", Subject: id, Detail: "active control missing from the active index", Repair: "re-add the index entry from the control's record"}); err != nil {
					return err
				}
			}
			if rec.PolicyID != "" && tx.GetRaw(bucketPolicyRevs, fmt.Sprintf("%s\x00%08d", rec.PolicyID, rec.PolicyRevision)) == nil {
				if err := add(store.Problem{Check: "policy_revision", Subject: id, Detail: "active control's policy revision is missing", Repair: "restore the policy revision from the source; a control without it cannot be distributed"}); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil || len(out) >= limit {
		return out, err
	}
	if err := check(bucketIdem, func(k string, raw []byte) error {
		var e idemEntry
		if err := json.Unmarshal(raw, &e); err != nil || tx.GetRaw(bucketActions, e.ActionID) == nil {
			return add(store.Problem{Check: "idempotency_owner", Subject: k, Detail: "idempotency key names a missing action", Repair: "restore the action from the source; do not reassign the key"})
		}
		return nil
	}); err != nil || len(out) >= limit {
		return out, err
	}
	err := check(bucketByTarget, func(k string, _ []byte) error {
		id := k[strings.LastIndexByte(k, 0)+1:]
		if tx.GetRaw(bucketActions, id) == nil {
			return add(store.Problem{Check: "action_by_target", Subject: id, Detail: "target index names a missing action", Repair: "drop the index entry"})
		}
		return nil
	})
	return out, err
}

func rawAction(tx *store.Tx, id string) (*actionRecord, error) {
	var rec actionRecord
	found, err := tx.Get(bucketActions, id, &rec)
	if err != nil || !found {
		return nil, err
	}
	return &rec, nil
}

// RestoreGap is how far a restore advances every target's desired-set
// revision: beyond any revision an executor could have installed from the
// platform before the restore point was lost, so executors install the
// restored set (dropping controls created after the snapshot).
const RestoreGap = 1 << 20

// RestoreFence is what restore fencing changed.
type RestoreFence struct {
	Targets          []string `json:"targets"`
	ActiveControls   int      `json:"active_controls"`
	RecoveryRequired []string `json:"recovery_required_targets"`
}

// FenceRestore prepares a restored ledger, in tx, before any process
// serves it: every target's set revision jumps past anything distributed
// before the restore (a new snapshot of the restored active controls is
// the revision executors install next); executor acknowledgments and
// instances are cleared, so every executor instance registers again and
// every stored verification's scope changes, retiring it to
// superseded_verification for re-verification; and a target with active
// controls starts with new actions stopped until an operator confirms
// (recovery_required). Expired controls expire at the first sweep.
func (s *Service) FenceRestore(tx *store.Tx, restoreID string) (RestoreFence, error) {
	out := RestoreFence{Targets: []string{}, RecoveryRequired: []string{}}
	var targets []string
	if err := tx.ForEach(bucketSets, "", "", func(k string, _ []byte) error { targets = append(targets, k); return nil }); err != nil {
		return out, err
	}
	for _, b := range []string{bucketExecutors, bucketInstances} {
		var keys []string
		if err := tx.ForEach(b, "", "", func(k string, _ []byte) error { keys = append(keys, k); return nil }); err != nil {
			return out, err
		}
		for _, k := range keys {
			if err := tx.Delete(b, k); err != nil {
				return out, err
			}
		}
	}
	ch := changed{}
	for _, target := range targets {
		var st setState
		if _, err := tx.Get(bucketSets, target, &st); err != nil {
			return out, err
		}
		st.Revision += RestoreGap
		st.Acked = 0
		if err := tx.Put(bucketSets, target, st); err != nil {
			return out, err
		}
		if _, err := s.bumpSet(tx, target, ch); err != nil {
			return out, err
		}
		active := 0
		if err := s.forActive(tx, target, func(*actionRecord) error { active++; return nil }); err != nil {
			return out, err
		}
		out.Targets = append(out.Targets, target)
		out.ActiveControls += active
		if active > 0 {
			flags, err := flagsFor(tx, target)
			if err != nil {
				return out, err
			}
			flags.Suspended, flags.Reason, flags.At = true, "recovery_required: restored by "+restoreID+"; confirm with resume-actions", s.now()
			if err := tx.Put(bucketFlags, target, flags); err != nil {
				return out, err
			}
			out.RecoveryRequired = append(out.RecoveryRequired, target)
		}
		if _, err := s.retireStale(tx, target); err != nil {
			return out, err
		}
	}
	return out, nil
}
