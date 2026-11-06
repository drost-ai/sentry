package store

import (
	"encoding/json"
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
)

// AppendGroupCustodyChange batches only writes in this transaction. A journal
// entry is never amended after commit. Exact changed identities/revisions live
// inside the replay event, so replay does not depend on retained group members.
func (t *Tx) AppendGroupCustodyChange(target, id string, revision contract.CustodyRevision) (uint64, bool, error) {
	if t.s.groupRetention == nil {
		return 0, false, nil
	}
	g, err := t.EvidenceGroupFor(id)
	if err != nil {
		return 0, false, err
	}
	if g == nil {
		return 0, false, nil
	}
	if g.Target != target {
		return 0, false, ErrIntegrity
	}
	key := g.ID + "\x00" + target + "\x00" + revision.Transition + "\x00" + revision.SegmentID + "\x00" + revision.State
	if t.custodyBatches == nil {
		t.custodyBatches = map[string]uint64{}
	}
	seq := t.custodyBatches[key]
	var event contract.Event
	var batch contract.SensorCustodyBatchData
	var old []byte
	if seq > 0 {
		if e := t.ov.writes[bucketJournal][seqKey(seq)]; e != nil && !e.deleted {
			old = e.value
			if err := json.Unmarshal(old, &event); err != nil {
				return 0, false, err
			}
			if event.Type == contract.EventSensorCustodyBatch {
				if err := json.Unmarshal(event.Data, &batch); err != nil {
					return 0, false, err
				}
			}
			// A savepoint may have rolled the frame back and reused its sequence.
			if event.Type != contract.EventSensorCustodyBatch || batch.GroupID != g.ID || batch.BatchKey != key || len(batch.Changes) >= contract.MaxSensorCustodyChanges {
				seq = 0
				old = nil
			}
		} else {
			seq = 0
		}
	}
	change := contract.CustodyEventData{EvidenceID: id, CustodyRevision: revision}
	if seq == 0 {
		batch = contract.SensorCustodyBatchData{Format: contract.FormatSensorCustodyBatch, GroupID: g.ID, BatchKey: key, Changes: []contract.CustodyEventData{change}}
		data, err := json.Marshal(batch)
		if err != nil {
			return 0, false, err
		}
		event, err = t.AppendEvent(contract.Event{Type: contract.EventSensorCustodyBatch, Target: target, Subject: contract.Subject{Kind: "evidence_group", ID: g.ID}, Data: data})
		if err != nil {
			return 0, false, err
		}
		seq = event.Sequence
		t.custodyBatches[key] = seq
	} else {
		batch.Changes = append(batch.Changes, change)
		event.Data, err = json.Marshal(batch)
		if err != nil {
			return 0, false, err
		}
		data, err := json.Marshal(event)
		if err != nil {
			return 0, false, err
		}
		entry := t.ov.writes[bucketJournal][seqKey(seq)]
		if entry.group == "" {
			return 0, false, ErrIntegrity
		}
		journal, err := t.journalGroup(entry.group)
		if err != nil {
			return 0, false, err
		}
		if journal == nil || journal.Retired || journal.SealedAt != nil {
			return 0, false, ErrIntegrity
		}
		delta := int64(len(data) - len(old))
		if delta < 0 {
			return 0, false, fmt.Errorf("%w: custody frame shrank", ErrIntegrity)
		}
		journal.Bytes += uint64(delta)
		if err := t.journalByteDelta(delta); err != nil {
			return 0, false, err
		}
		if err := t.Put(journalGroups, journal.ID, journal); err != nil {
			return 0, false, err
		}
		if err := t.PutRaw(bucketJournal, seqKey(seq), data); err != nil {
			return 0, false, err
		}
	}
	if err := t.GroupJournalDependency(id, seq); err != nil {
		return 0, false, err
	}
	return seq, true, nil
}
