package archive

import (
	"context"
	"time"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Test-only visibility; no production API/profile is introduced.
func NativeFramePlanForIndependentReview(a *Archiver, tx *store.Tx, seg *Segment, at time.Time) (int, int, error) {
	p, err := a.planNativeFrames(tx, seg, at)
	if err != nil || p == nil {
		return 0, 0, err
	}
	return len(p.members), len(p.frames), nil
}

func CommitNativeFrameForIndependentReview(a *Archiver, lease work.Lease, id string) error {
	var seg *Segment
	if err := a.st.View(func(tx *store.Tx) error { var err error; seg, err = GetSegment(tx, id); return err }); err != nil {
		return err
	}
	return a.commit(context.Background(), lease, seg)
}

func ConflictNativeFrameForIndependentReview(a *Archiver, lease work.Lease, id string) error {
	var seg *Segment
	if err := a.st.View(func(tx *store.Tx) error { var err error; seg, err = GetSegment(tx, id); return err }); err != nil {
		return err
	}
	return a.conflict(lease, seg, "independent stale-assignment disposition")
}

func ClaimRequeuedNativeForIndependentReview(a *Archiver, lease work.Lease, id string) (string, error) {
	var c *Custody
	var item *work.Item
	if err := a.st.Update(func(tx *store.Tx) error {
		var err error
		c, err = GetCustody(tx, id)
		if err != nil {
			return err
		}
		if c == nil || c.SegmentID != "" || !awaiting(c.State) {
			return store.ErrIntegrity
		}
		if err := work.Enqueue(tx, QueueRecords, work.LaneBulk, id, a.st.Now(), recordItem{Target: c.Target, Class: c.Class, Bytes: c.Bytes}); err != nil {
			return err
		}
		item, err = work.Get(tx, QueueRecords, id)
		return err
	}); err != nil {
		return "", err
	}
	return a.claim(lease, c.Target, c.Class, []work.Item{*item})
}
