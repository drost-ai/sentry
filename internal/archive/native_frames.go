package archive

import (
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// EnableNativeFramePublicationExperiment keeps ordinary custody storage and
// atomic publication. Eligible native revisions use the segment transaction
// timestamp; each complete frame pays its full size at its first member.
// Set before serving. This is not a capacity qualification or public profile.
func (a *Archiver) EnableNativeFramePublicationExperiment() { a.nativeFrames.Store(true) }

type nativePublicationMember struct {
	custody  *Custody
	group    string
	revision contract.CustodyRevision
	frame    int
}
type nativePublicationFrame struct {
	group   string
	first   string
	changes []contract.CustodyEventData
}
type nativePublicationPlan struct {
	members map[string]nativePublicationMember
	frames  []nativePublicationFrame
}

func (a *Archiver) planNativeFrames(tx *store.Tx, seg *Segment, at time.Time) (*nativePublicationPlan, error) {
	if !a.nativeFrames.Load() || a.st.GroupRetention() == nil || seg.MemberIndex != 1 || seg.NativeMembers == 0 ||
		len(seg.Entries) > 256 || len(seg.Skipped) != 0 || seg.IsolatedCopy != nil {
		return nil, nil
	}
	if err := ValidateMemberIndex(tx, seg); err != nil {
		return nil, err
	}
	tx.PrefetchArchivePlacements(seg.Entries, a.placements.get(seg.ID))
	tx.PrefetchArchiveState(seg.Entries)
	tx.Prefetch(bucketCustody, seg.Entries)
	work.Prefetch(tx, QueueCustody, seg.Entries)
	p := &nativePublicationPlan{members: map[string]nativePublicationMember{}}
	active := map[string]int{}
	for _, id := range seg.Entries {
		facts, err := tx.RecordFacts(id)
		if err != nil {
			return nil, err
		}
		if !facts.Found || facts.Target != seg.Target || facts.Tombstone != nil {
			return nil, nil
		}
		if facts.Group == "" {
			continue
		}
		sensor, err := tx.IsSensorRecord(id)
		if err != nil {
			return nil, err
		}
		if !sensor {
			return nil, store.ErrIntegrity
		}
		c, err := GetCustody(tx, id)
		if err != nil {
			return nil, err
		}
		if c == nil || c.State != contract.ArchivePending || c.SegmentID != seg.ID {
			return nil, nil
		}
		if c.EvidenceID != id || c.Target != seg.Target || c.Class != seg.Class || c.Revision() < 1 {
			return nil, store.ErrIntegrity
		}
		frame, exists := active[facts.Group]
		if !exists || len(p.frames[frame].changes) == contract.MaxSensorCustodyChanges {
			frame = len(p.frames)
			active[facts.Group] = frame
			p.frames = append(p.frames, nativePublicationFrame{group: facts.Group, first: id})
		}
		rev := contract.CustodyRevision{Revision: c.Revision() + 1, State: contract.ArchiveCommitted, Transition: contract.CustodyCommitted, At: at, SegmentID: seg.ID}
		p.frames[frame].changes = append(p.frames[frame].changes, contract.CustodyEventData{EvidenceID: id, CustodyRevision: rev})
		p.members[id] = nativePublicationMember{c, facts.Group, rev, frame}
	}
	if uint64(len(p.members)) != seg.NativeMembers {
		return nil, nil
	}
	return p, nil
}
