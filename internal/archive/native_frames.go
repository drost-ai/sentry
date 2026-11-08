package archive

import (
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// EnableNativeFramePublicationExperiment keeps ordinary custody storage and
// atomic publication. Eligible native revisions use the segment transaction
// timestamp; each complete frame pays its full size at its first member.
// Set before serving. This is not a capacity qualification or public profile.
func (a *Archiver) EnableNativeFramePublicationExperiment() { a.nativeFrames.Store(true) }

// Version-one algorithm selection avoids preparation overhead for tiny native
// publications. It changes neither packing nor the ordinary fallback workload.
const nativeFrameMinimum = 64

type nativeFrameStatistics struct {
	attempts, prepared, committed, members, frames atomic.Uint64
	small, shape, state, membership                atomic.Uint64
}

func (a *Archiver) NativeFramePublicationInfo() map[string]any {
	s := &a.nativeFrameStats
	return map[string]any{"enabled": a.nativeFrames.Load(), "minimum_native_members": nativeFrameMinimum,
		"attempted_plans": s.attempts.Load(), "prepared_attempts": s.prepared.Load(), "committed_plans": s.committed.Load(),
		"committed_native_members": s.members.Load(), "committed_frames": s.frames.Load(),
		"fallback_small": s.small.Load(), "fallback_shape": s.shape.Load(), "fallback_state": s.state.Load(), "fallback_membership": s.membership.Load(),
		"scope": "attempt counters include retries; committed counters advance only after confirmed transaction success"}
}

type nativePublicationMember struct {
	custody  *Custody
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
	if !a.nativeFrames.Load() {
		return nil, nil
	}
	defer writerdiag.Begin(writerdiag.ClassArchive, writerdiag.PhaseArchiveNativePlan)()
	a.nativeFrameStats.attempts.Add(1)
	if seg.NativeMembers < nativeFrameMinimum {
		a.nativeFrameStats.small.Add(1)
		return nil, nil
	}
	if a.st.GroupRetention() == nil || seg.MemberIndex != 1 ||
		len(seg.Entries) > 256 || len(seg.Skipped) != 0 || seg.IsolatedCopy != nil {
		a.nativeFrameStats.shape.Add(1)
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
			a.nativeFrameStats.membership.Add(1)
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
			a.nativeFrameStats.state.Add(1)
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
		p.members[id] = nativePublicationMember{c, rev, frame}
	}
	if uint64(len(p.members)) != seg.NativeMembers {
		a.nativeFrameStats.membership.Add(1)
		return nil, nil
	}
	a.nativeFrameStats.prepared.Add(1)
	return p, nil
}

func (a *Archiver) nativeFramesPublished(tx *store.Tx, p *nativePublicationPlan) {
	if p == nil {
		return
	}
	native, frames := uint64(len(p.members)), uint64(len(p.frames))
	tx.OnCommit(func() {
		a.nativeFrameStats.committed.Add(1)
		a.nativeFrameStats.members.Add(native)
		a.nativeFrameStats.frames.Add(frames)
	})
}
