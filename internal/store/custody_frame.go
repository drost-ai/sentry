package store

import (
	"encoding/json"

	"github.com/drost-ai/sentry/internal/contract"
)

// AppendCompleteCustodyFrame appends one complete native frame. Current record
// metadata proves that every member belongs to the same live group/target.
// One maximum journal dependency therefore protects every member of the frame.
// Callers still publish all custody rows in this same transaction.
func (t *Tx) AppendCompleteCustodyFrame(target, group string, changes []contract.CustodyEventData) error {
	if len(changes) == 0 || len(changes) > contract.MaxSensorCustodyChanges {
		return ErrIntegrity
	}
	first := changes[0].CustodyRevision
	if first.State != contract.ArchiveCommitted || first.Transition != contract.CustodyCommitted || first.At.IsZero() || !contract.ValidID("sg", first.SegmentID) {
		return ErrIntegrity
	}
	seen := map[string]bool{}
	for _, change := range changes {
		if seen[change.EvidenceID] || change.Revision < 1 || change.State != first.State || change.Transition != first.Transition ||
			change.SegmentID != first.SegmentID || !change.At.Equal(first.At) || change.Reason != "" {
			return ErrIntegrity
		}
		seen[change.EvidenceID] = true
		var row recordEntry
		found, err := t.readRecordEntry(change.EvidenceID, &row)
		if err != nil {
			return err
		}
		if !found || row.EvidenceID != change.EvidenceID || row.Format != contract.FormatSensorRecord || row.Target != target || row.Group != group {
			return ErrIntegrity
		}
	}
	g, err := t.EvidenceGroup(group)
	if err != nil {
		return err
	}
	if g == nil || g.Target != target || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
		return ErrIntegrity
	}
	key := group + "\x00" + target + "\x00" + first.Transition + "\x00" + first.SegmentID + "\x00" + first.State
	data, err := json.Marshal(contract.SensorCustodyBatchData{Format: contract.FormatSensorCustodyBatch, GroupID: group, BatchKey: key, Changes: changes})
	if err != nil {
		return err
	}
	event, err := t.AppendEvent(contract.Event{Type: contract.EventSensorCustodyBatch, Target: target, Subject: contract.Subject{Kind: "evidence_group", ID: group}, Data: data})
	if err != nil {
		return err
	}
	return t.GroupJournalDependency(changes[0].EvidenceID, event.Sequence)
}
