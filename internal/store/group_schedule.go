package store

import (
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"time"
)

const evidenceGroupDue = "evidence_group_due"

func (t *Tx) scheduleEvidenceGroup(g *EvidenceGroup, at time.Time) error {
	key := TimeKey(at) + "\x00" + g.ID
	if g.DueKey != key {
		if g.DueKey != "" {
			if err := t.Delete(evidenceGroupDue, g.DueKey); err != nil {
				return err
			}
		}
		if err := t.PutRaw(evidenceGroupDue, key, []byte(g.ID)); err != nil {
			return err
		}
		g.DueKey = key
	}
	return t.putEvidenceGroup(g)
}
func (t *Tx) ScheduleEvidenceGroup(id string, at time.Time) error {
	g, err := t.EvidenceGroup(id)
	if err != nil || g == nil {
		return err
	}
	return t.scheduleEvidenceGroup(g, at)
}
func (t *Tx) DueEvidenceGroups(now time.Time, limit int) ([]EvidenceGroup, error) {
	if limit < 1 || limit > 256 {
		return nil, ErrIntegrity
	}
	var out []EvidenceGroup
	end := TimeKey(now) + "\xff"
	err := t.ForEach(evidenceGroupDue, "", "", func(key string, raw []byte) error {
		if key > end {
			return ErrStop
		}
		g, err := t.EvidenceGroup(string(raw))
		if err != nil {
			return err
		}
		if g == nil || g.DueKey != key {
			return ErrIntegrity
		}
		out = append(out, *g)
		if len(out) >= limit {
			return ErrStop
		}
		return nil
	})
	return out, err
}

// SealEvidenceGroup separates closure from post-publication anchoring. Only a
// queue entry present in the underlying committed snapshot can be finalized.
func (t *Tx) SealEvidenceGroup(id string) error {
	g, err := t.EvidenceGroup(id)
	if err != nil || g == nil {
		return err
	}
	if g.SealedAt != nil {
		return nil
	}
	now := t.s.clock()
	if g.Closed {
		committed, err := t.btx.Get(evidenceGroupSealing, []byte(g.ID))
		if err != nil {
			return err
		}
		if committed == nil {
			return nil
		}
		at := now
		if at.Before(g.LastPublishedAt) {
			at = g.LastPublishedAt
		}
		g.SealedAt = &at
		if g.SealedCustody() {
			if err := t.PutRaw(nativeCustodySealQueue, g.ID, []byte("1")); err != nil {
				return err
			}
		}
		if err := t.Delete(evidenceGroupSealing, id); err != nil {
			return err
		}
		return t.scheduleEvidenceGroup(g, at.Add(time.Duration(t.s.groupRetention.RawSeconds)*time.Second))
	}
	if now.Before(g.OpenedAt.Add(time.Duration(t.s.groupRetention.BucketSeconds) * time.Second)) {
		return nil
	}
	key := g.Target + "\x00" + g.Kind
	if string(t.GetRaw(evidenceGroupOpen, key)) != g.ID {
		return ErrIntegrity
	}
	g.Closed = true
	if err := t.Delete(evidenceGroupOpen, key); err != nil {
		return err
	}
	if err := t.PutRaw(evidenceGroupSealing, id, nil); err != nil {
		return err
	}
	return t.scheduleEvidenceGroup(g, now.Add(100*time.Millisecond))
}

// NextGroupAttempt does not poll a completed history row on each worker tick.
// Consumer/source/custody blockers use a bounded retry; policy changes wake
// outstanding groups in the same transaction that installs the policy.
func (t *Tx) NextGroupAttempt(id string, pol *contract.RetentionPolicy, now time.Time) error {
	g, err := t.EvidenceGroup(id)
	if err != nil || g == nil {
		return err
	}
	c := t.s.groupRetention
	at := now.Add(time.Second)
	switch {
	case !g.Closed:
		at = g.OpenedAt.Add(time.Duration(c.BucketSeconds) * time.Second)
	case g.SealedAt == nil:
		at = now.Add(100 * time.Millisecond)
	case g.RawRetiredAt == nil || g.DerivedRetiredAt == nil:
		if pol == nil || !pol.Enabled {
			at = now.Add(time.Minute)
		} else {
			seconds := max(c.RawSeconds, pol.RawSeconds)
			if g.RawRetiredAt != nil {
				seconds = max(c.DerivedSeconds, pol.DerivedSeconds)
			}
			due := g.SealedAt.Add(time.Duration(seconds) * time.Second)
			pending := g.PendingCustody
			if g.SealedCustody() {
				var err error
				pending, err = t.NativeGroupPending(g)
				if err != nil {
					return err
				}
			}
			if g.RawRetiredAt == nil && pending > 0 && !due.After(now) {
				// Last-custody publication wakes this group atomically. Keep a
				// bounded fallback, without polling every unfinished group each
				// second while its archive work is still being produced.
				at = now.Add(30 * time.Second)
			}

			if g.RawRetiredAt != nil && !due.After(now) {
				for _, source := range g.Sources {
					floor, err := t.ReplayFloor(source.Identity)
					if err != nil {
						return err
					}
					if floor < source.Last {
						at = now.Add(30 * time.Second)
						break
					}
				}
			}
			if due.After(at) {
				at = due
			}
		}
	case g.RawCollected && g.DerivedCollected:
		due := g.DerivedRetiredAt.Add(time.Duration(c.HistorySeconds) * time.Second)
		if due.After(at) {
			at = due
		}
	}
	return t.scheduleEvidenceGroup(g, at)
}
func (t *Tx) WakeEvidenceGroups(target string) error {
	var ids []string
	if err := t.ForEach(evidenceGroups, "", "", func(id string, raw []byte) error {
		var g EvidenceGroup
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.Target == target && (g.RawRetiredAt == nil || g.DerivedRetiredAt == nil) {
			ids = append(ids, id)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, id := range ids {
		if err := t.ScheduleEvidenceGroup(id, t.s.clock()); err != nil {
			return err
		}
	}
	return nil
}
