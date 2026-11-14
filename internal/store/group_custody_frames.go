package store

import (
	"encoding/json"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

type NativeCustodyFrameWriter func(group string, ids []string) error

// PublishNativeCustody is the production entry point. Every exact native member
// must appear once in bounded frames before any commitment is installed. The
// callback decides first-occurrence order relative to its other lifecycle work.
// The same current authority/root/cell fences are checked again afterward.
func (t *Tx) PublishNativeCustody(p *PreparedCustodyPublication, authorize func(*Tx, CustodyObjectProof) error, publish func(*Tx, time.Time, NativeCustodyFrameWriter) error) error {
	if publish == nil {
		return ErrIntegrity
	}
	return t.applyCustodyPublication(p, authorize, func(tx *Tx, at time.Time) error {
		members := map[string]CustodyPublicationMember{}
		for _, m := range p.members {
			members[m.Member.EvidenceID] = m
		}
		emitted := map[string]bool{}
		emit := func(group string, ids []string) (err error) {
			defer func() {
				if err != nil {
					tx.fail(err)
				}
			}()
			frameSeen := map[string]bool{}
			if len(ids) == 0 || len(ids) > contract.MaxSensorCustodyChanges {
				return ErrIntegrity
			}
			var changes []contract.CustodyEventData
			target := ""
			for _, id := range ids {
				m, found := members[id]
				if !found || m.Group != group || emitted[id] || frameSeen[id] || at.Before(m.Member.QueuedAt) {
					return ErrIntegrity
				}
				if target == "" {
					target = m.Member.Identity.Target
				}
				if target != m.Member.Identity.Target {
					return ErrIntegrity
				}
				frameSeen[id] = true
				revision, transition := 2, contract.CustodyCommitted
				if m.OverdueAt != nil {
					revision = 3
					transition = contract.CustodyRecovered
					if at.Before(*m.OverdueAt) {
						return ErrIntegrity
					}
				}
				changes = append(changes, contract.CustodyEventData{EvidenceID: id, CustodyRevision: contract.CustodyRevision{Revision: revision, State: contract.ArchiveCommitted, Transition: transition, At: at, SegmentID: p.proof.Segment}})
			}
			g, err := tx.EvidenceGroup(group)
			if err != nil {
				return err
			}
			if g == nil || !g.SealedCustody() || g.Target != target || g.RawRetiredAt != nil || g.DerivedRetiredAt != nil {
				return ErrIntegrity
			}
			for _, change := range changes {
				if change.Transition != changes[0].Transition {
					return ErrIntegrity
				}
			}
			if g.Kind == GroupKindHTTP {
				// HTTP custody changes are a default event type that existing
				// clients receive: each member gets its own custody.changed,
				// exactly as an ordinary record does. A publication covers
				// at most one segment's members, so this is bounded.
				through := g.JournalThrough
				for _, change := range changes {
					data, err := json.Marshal(change)
					if err != nil {
						return err
					}
					event, err := tx.AppendEvent(contract.Event{Type: contract.EventCustodyChanged, Target: target, Subject: contract.Subject{Kind: "observation", ID: change.EvidenceID}, Data: data})
					if err != nil {
						return err
					}
					through = max(through, event.Sequence)
				}
				for _, id := range ids {
					emitted[id] = true
				}
				if through > g.JournalThrough {
					g.JournalThrough = through
					return tx.putEvidenceGroup(g)
				}
				return nil
			}
			key := group + "\x00" + target + "\x00" + changes[0].Transition + "\x00" + p.proof.Segment + "\x00" + contract.ArchiveCommitted
			data, err := json.Marshal(contract.SensorCustodyBatchData{Format: contract.FormatSensorCustodyBatch, GroupID: group, BatchKey: key, Changes: changes})
			if err != nil {
				return err
			}
			event, err := tx.AppendEvent(contract.Event{Type: contract.EventSensorCustodyBatch, Target: target, Subject: contract.Subject{Kind: "evidence_group", ID: group}, Data: data})
			if err != nil {
				return err
			}
			for _, id := range ids {
				emitted[id] = true
			}
			if event.Sequence > g.JournalThrough {
				g.JournalThrough = event.Sequence
				return tx.putEvidenceGroup(g)
			}
			return nil
		}
		if err := publish(tx, at, emit); err != nil {
			return err
		}
		if len(emitted) != len(members) {
			return ErrIntegrity
		}
		return nil
	})
}
