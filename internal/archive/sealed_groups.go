package archive

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

const nativeReadyCursor = "native_ready_discovery_cursor"

func (a *Archiver) sealNativeDue(ctx context.Context, lease work.Lease, terminal *terminalStagingCollector) error {
	var failures error
	if err := a.sweepNativeOverdue(ctx, lease); err != nil {
		if ctx.Err() != nil || errors.Is(err, work.ErrLeaseLost) {
			return err
		}
		failures = errors.Join(failures, err)
	}
	sealing, err := a.st.HasEvidenceGroupsToSeal(ctx)
	if err != nil {
		return err
	}
	if sealing {
		if err := a.summaryUpdate(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			_, err := tx.SealEvidenceGroups(64)
			return err
		}); err != nil {
			return err
		}
	}

	groups, err := a.st.NativeCustodyQueueGroups(ctx, true, 16)
	if err != nil {
		return err
	}
	for offset := 0; offset < len(groups); offset += 8 {
		var ids []string
		for _, g := range groups[offset:min(offset+8, len(groups))] {
			ids = append(ids, g.ID)
		}
		if err := a.st.SealGroupsCustody(ctx, ids); err != nil {
			if ctx.Err() != nil {
				return err
			}
			// A malformed/stale group does not prevent independent valid
			// groups from finishing their authenticated certificate.
			for _, id := range ids {
				if err := a.st.SealGroupCustody(ctx, id); err != nil {
					failures = errors.Join(failures, err)
				}
			}
		}
	}
	var initial string
	if err := a.st.View(func(tx *store.Tx) error { _, err := tx.Get(bucketMeta, nativeReadyCursor, &initial); return err }); err != nil {
		return errors.Join(failures, err)
	}
	after := initial
	progressed := false
	skipped := map[string]bool{}
	for page := 0; page < 4; page++ {
		groups, err := a.st.NativeCustodyQueueGroupsAfter(ctx, false, after, 64)
		if err != nil {
			return errors.Join(failures, err)
		}
		if len(groups) == 0 {
			if after != "" {
				after = ""
				continue
			}
			break
		}
		id := contract.NewID("sg")
		seg := Segment{ID: id, State: StateBuilding, ObjectKey: "seg/" + id + ".dsa", ManifestKey: "manifests/" + id + ".json", CreatedAt: a.st.Now(), MemberIndex: 2}
		var claims []*store.PreparedCustodyClaim
		// Where each claimed member lives: its claim names its group.
		placed := store.ArchivePlacements{Groups: map[string]string{}}
		var first time.Time
		var size int64
		for _, g := range groups {
			if skipped[g.ID] {
				continue
			}
			if seg.Target != "" && (g.Target != seg.Target || g.Identity.ArchiveClass != seg.Class) {
				continue
			}
			remaining := min(a.cfg.SegmentMaxRecords, 256) - len(seg.Entries)
			if remaining <= 0 {
				break
			}
			claim, err := a.st.PrepareCustodyClaim(ctx, g.ID, id, min(256, remaining))
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, work.ErrLeaseLost) {
					return err
				}
				failures = errors.Join(failures, err)
				skipped[g.ID] = true
				continue
			}
			if claim == nil {
				skipped[g.ID] = true
				continue
			}
			if seg.Target == "" {
				seg.Target = g.Target
				seg.Class = g.Identity.ArchiveClass
			}
			members := claim.Members()
			count := 0
			for _, m := range members {
				if len(seg.Entries)+count > 0 && size+m.EnvelopeBytes > a.cfg.SegmentMaxBytes {
					break
				}
				size += m.EnvelopeBytes
				count++
				if first.IsZero() || m.QueuedAt.Before(first) {
					first = m.QueuedAt
				}
			}
			if count == 0 {
				break
			}
			if count < len(members) {
				claim, err = a.st.ClipCustodyClaim(claim, count)
				if err != nil {
					return err
				}
				members = claim.Members()
			}
			claims = append(claims, claim)
			seg.NativeClaims = append(seg.NativeClaims, claim.Reference())
			for _, m := range members {
				seg.Entries = append(seg.Entries, m.EvidenceID)
				placed.Groups[m.EvidenceID] = claim.Group() + "_d"
			}
			placed.History = claim.Reference().History
		}
		if len(claims) == 0 {
			after = groups[len(groups)-1].ID
			continue
		}
		if len(seg.Entries) < min(a.cfg.SegmentMaxRecords, 256) && size < a.cfg.SegmentMaxBytes && a.st.Now().Before(first.Add(a.cfg.SegmentMaxAge)) {
			for _, p := range claims {
				skipped[p.Group()] = true
			}
			after = claims[len(claims)-1].Group()
			continue
		}
		after = ""
		seg.NativeMembers = uint64(len(seg.Entries))
		seg.Bytes = size
		seg.MemberMAC = memberMAC(a.st, &seg)
		err = a.measuredSummaryUpdate(writerdiag.PhaseArchiveClaimCommitted, writerdiag.PhaseArchiveClaimFailed, func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			for _, p := range claims {
				if err := tx.ApplyCustodyClaim(p, lease.Check); err != nil {
					return err
				}
			}
			if err := tx.Put(bucketSegments, id, seg); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketActive, id, nil); err != nil {
				return err
			}
			return work.Enqueue(tx, QueueSegments, work.LaneBulk, id, a.st.Now(), nil)
		})
		if err != nil {
			return errors.Join(failures, err)
		}
		progressed = true
		a.placements.rememberExact(id, placed)
		if err := terminal.flushFull(); err != nil {
			return errors.Join(failures, err)
		}
		if err := a.advanceSegment(ctx, lease, id, false, terminal); err != nil {
			return errors.Join(failures, err)
		}
	}
	// Keep the ordinary packing order when work progressed. If the entire
	// bounded scan was blocked, rotate its advisory cursor across calls so a
	// prefix of damaged/young groups cannot permanently hide later scopes.
	if progressed {
		after = ""
	}
	if after != initial {
		if err := a.summaryUpdate(func(tx *store.Tx) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			return tx.Put(bucketMeta, nativeReadyCursor, after)
		}); err != nil {
			return errors.Join(failures, err)
		}
	}
	return failures
}
func nativeSegmentSnapshot(st *store.Store, seg *Segment) string {
	raw, _ := json.Marshal(seg)
	return st.MAC([]byte("native-segment-publication-snapshot/v1"), raw)
}
func (a *Archiver) publishNativeSegment(ctx context.Context, lease work.Lease, seg *Segment, manifestVersion string, manifest []byte) error {
	raw, err := base64.StdEncoding.DecodeString(seg.SHA256)
	if err != nil || len(raw) != 32 {
		return store.ErrIntegrity
	}
	sum := sha256.Sum256(manifest)
	proof := store.CustodyObjectProof{Segment: seg.ID, ObjectVersion: seg.VersionID, ObjectSHA256: hex.EncodeToString(raw), ManifestVersion: manifestVersion, ManifestSHA256: hex.EncodeToString(sum[:])}
	if err := a.markNativeOverdue(ctx, lease, seg.NativeClaims); err != nil {
		return err
	}
	prepared, err := a.st.PrepareCustodyPublication(ctx, proof, seg.NativeClaims)
	if err != nil {
		if errors.Is(err, catalog.ErrGroupChanged) {
			return a.conflictVerifiedNative(lease, seg, manifestVersion, proof.ManifestSHA256, "native claim ownership changed before publication")
		}
		return err
	}
	members := prepared.Members()
	if len(members) != len(seg.Entries) {
		return a.conflictVerifiedNative(lease, seg, manifestVersion, proof.ManifestSHA256, "native member became a detached exception before publication")
	}
	byID := map[string]store.CustodyPublicationMember{}
	for _, m := range members {
		if m.Member.Identity.Target != seg.Target {
			return store.ErrIntegrity
		}
		byID[m.Member.EvidenceID] = m
	}
	for _, id := range seg.Entries {
		if _, found := byID[id]; !found {
			return store.ErrIntegrity
		}
	}
	expected := nativeSegmentSnapshot(a.st, seg)
	var trace *SegmentTrace
	err = a.measuredSummaryUpdate(writerdiag.PhaseArchivePublishCommitted, writerdiag.PhaseArchivePublishFailed, func(tx *store.Tx) error {
		trace = nil
		authorize := func(tx *store.Tx, p store.CustodyObjectProof) error {
			if err := lease.Check(tx); err != nil {
				return err
			}
			cur, err := GetSegment(tx, seg.ID)
			if err != nil {
				return err
			}
			if cur == nil {
				return store.ErrIntegrity
			}
			if err := ValidateMemberIndex(tx, cur); err != nil {
				return err
			}
			if cur.State == StateCommitted {
				if cur.VersionID == p.ObjectVersion && cur.ManifestVer == p.ManifestVersion && cur.ManifestSum == p.ManifestSHA256 {
					return nil
				}
				return store.ErrIntegrity
			}
			if cur.State != StateUploaded || nativeSegmentSnapshot(a.st, cur) != expected {
				return store.ErrIntegrity
			}
			return nil
		}
		return tx.PublishNativeCustody(prepared, authorize, func(tx *store.Tx, at time.Time, emit store.NativeCustodyFrameWriter) error {
			// Native-only segments still preserve first-occurrence frame order within
			// their exact authenticated entry sequence, including interleaved groups.
			type frame struct {
				group string
				ids   []string
			}
			var frames []frame
			active := map[string]int{}
			which := map[string]int{}
			for _, id := range seg.Entries {
				m := byID[id]
				frameKey := m.Group
				if m.OverdueAt != nil {
					frameKey += "/recovered"
				}
				i, found := active[frameKey]
				if !found || len(frames[i].ids) == contract.MaxSensorCustodyChanges {
					i = len(frames)
					active[frameKey] = i
					frames = append(frames, frame{group: m.Group})
				}
				frames[i].ids = append(frames[i].ids, id)
				which[id] = i
			}
			counts := map[string]uint64{}
			for _, id := range seg.Entries {
				i := which[id]
				f := frames[i]
				if f.ids[0] == id {
					if err := emit(f.group, f.ids); err != nil {
						return err
					}
				}
				counts[f.group]++
			}
			for group, count := range counts {
				if err := tx.RegisterNativeArchiveReference(group, seg.ID, count); err != nil {
					return err
				}
				if err := a.enqueueNativeEviction(tx, group, at); err != nil {
					return err
				}
			}
			cur, err := GetSegment(tx, seg.ID)
			if err != nil {
				return err
			}
			if cur == nil {
				return store.ErrIntegrity
			}
			cur.State = StateCommitted
			cur.CommittedAt = &at
			cur.ManifestVer = manifestVersion
			cur.ManifestSum = proof.ManifestSHA256
			if err := tx.Put(bucketSegments, cur.ID, cur); err != nil {
				return err
			}
			trace = &SegmentTrace{SegmentID: cur.ID, Target: cur.Target, Class: cur.Class, Records: len(cur.Entries), PlaintextBytes: cur.Bytes, ObjectBytes: cur.Size, ManifestBytes: len(manifest), CreatedAt: cur.CreatedAt, CommittedAt: at, Parts: len(cur.Parts)}
			for _, m := range members {
				q := m.Member.QueuedAt
				if trace.FirstQueuedAt.IsZero() || q.Before(trace.FirstQueuedAt) {
					trace.FirstQueuedAt = q
				}
				if q.After(trace.LastQueuedAt) {
					trace.LastQueuedAt = q
				}
			}
			if cur.SealedAt != nil {
				trace.SealedAt = *cur.SealedAt
			}
			if cur.UploadedAt != nil {
				trace.UploadedAt = *cur.UploadedAt
			}
			return nil
		})
	})
	if err == nil && trace != nil && a.cfg.Trace != nil {
		a.cfg.Trace(*trace)
	}
	return err
}

func (a *Archiver) markNativeOverdue(ctx context.Context, lease work.Lease, refs []store.CustodyClaimReference) error {
	for _, ref := range refs {
		plan, err := a.st.PrepareCustodyOverdue(ctx, ref.Group, ref.Cell)
		if err != nil {
			return err
		}
		if plan == nil {
			continue
		}
		if err := a.summaryUpdate(func(tx *store.Tx) error { return tx.ApplyCustodyOverdue(plan, lease.Check) }); err != nil {
			return err
		}
	}
	return nil
}

func (a *Archiver) sweepNativeOverdue(ctx context.Context, lease work.Lease) error {
	due, err := a.st.DueNativeOverdue(ctx, 8)
	if err != nil {
		return err
	}
	var failures error
	for _, item := range due {
		if err := a.advanceNativeOverdue(ctx, lease, item); err != nil {
			if ctx.Err() != nil || errors.Is(err, work.ErrLeaseLost) {
				return err
			}
			failures = errors.Join(failures, err)
		}
	}
	return failures
}
func (a *Archiver) advanceNativeOverdue(ctx context.Context, lease work.Lease, item store.NativeOverdueWork) error {
	var pages int
	if err := a.st.View(func(tx *store.Tx) error {
		h, err := tx.GroupCustodySeal(item.Group)
		if err != nil {
			return err
		}
		pages = len(h.PageDigests)
		return nil
	}); err != nil {
		return err
	}
	end := min(item.NextCell+4, pages)
	for index := item.NextCell; index < end; index++ {
		plan, err := a.st.PrepareCustodyOverdue(ctx, item.Group, index)
		if err != nil {
			return err
		}
		if plan != nil {
			if err := a.summaryUpdate(func(tx *store.Tx) error { return tx.ApplyCustodyOverdue(plan, lease.Check) }); err != nil {
				return err
			}
		}
	}
	if err := a.summaryUpdate(func(tx *store.Tx) error { return tx.AdvanceNativeOverdue(item, end, lease.Check) }); err != nil {
		return err
	}

	return nil
}
