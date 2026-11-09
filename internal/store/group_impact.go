package store

import (
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"strings"
	"time"
)

// GroupRetentionImpact uses one summary per group plus sparse exceptions and
// source floors. Scanned counts represented records, not backend I/O. RawBytes
// here counts sealed sensor envelope bytes; physical pages/WAL/indexes differ.
func (t *Tx) GroupRetentionImpact(target string, rawSeconds, derivedSeconds int64, now time.Time) (contract.RetentionImpact, error) {
	var im contract.RetentionImpact
	if t.s.groupRetention == nil {
		return im, nil
	}
	cfg := t.s.groupRetention
	rawSeconds = max(rawSeconds, cfg.RawSeconds)
	derivedSeconds = max(derivedSeconds, cfg.DerivedSeconds)
	err := t.ForEach(evidenceGroups, "", "", func(_ string, data []byte) error {
		var g EvidenceGroup
		if err := json.Unmarshal(data, &g); err != nil {
			return err
		}
		if g.Target != target || g.DerivedRetiredAt != nil {
			return nil
		}
		im.Scanned += int(g.Count)
		if g.SealedAt == nil {
			return nil
		}
		xs, err := t.groupExceptionsFor(&g)
		if err != nil {
			return err
		}
		rawProtected := uint64(0)
		rawProtectedBytes := int64(0)
		for _, x := range xs {
			held, preserved, raw := false, false, false
			for owner, needsRaw := range x.Owners {
				raw = raw || needsRaw
				held = held || strings.HasPrefix(owner, "hold\x00")
				preserved = preserved || strings.HasPrefix(owner, "preservation\x00") || strings.HasPrefix(owner, "preserved\x00")
			}
			if held {
				im.Held++
			}
			if preserved {
				im.Preserved++
			}
			if raw {
				rawProtected++
				if g.RawRetiredAt == nil {
					rawProtectedBytes += int64(len(t.GetRaw(bucketEnvelopes, x.EvidenceID)))
				}
			}
		}
		pending := g.PendingCustody
		if g.SealedCustody() {
			var err error
			pending, err = t.NativeGroupPending(&g)
			if err != nil {
				return err
			}
		}
		consumerReady := t.protectedFloor() >= g.JournalThrough
		rawReady := g.RawRetiredAt != nil
		if !rawReady && !now.Before(g.SealedAt.Add(time.Duration(rawSeconds)*time.Second)) && pending == 0 && consumerReady {
			im.RawEligible += int(g.Count - rawProtected)
			im.RawBytes += max(int64(0), g.EnvelopeBytes-rawProtectedBytes)
			rawReady = true
		}
		im.ArchivePending += int(pending)
		if rawReady && consumerReady && !now.Before(g.SealedAt.Add(time.Duration(derivedSeconds)*time.Second)) {
			for _, src := range g.Sources {
				floor, err := t.ReplayFloor(src.Identity)
				if err != nil {
					return err
				}
				if floor < src.Last {
					return nil
				}
			}
			im.DerivedEligible += int(g.Count - g.Exceptions)
		}
		return t.err
	})
	return im, err
}
