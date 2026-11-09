package archive

import (
	"fmt"
	"os"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// IsolatedCopySource is sparse exception work, not ordinary membership. The
// source binding and the replacement reservation are checked again at publish.
type IsolatedCopySource struct {
	Group      string `json:"group"`
	EvidenceID string `json:"evidence_id"`
	SegmentID  string `json:"segment_id"`
	VersionID  string `json:"version_id"`
	Revision   int    `json:"custody_revision"`
}

func (a *Archiver) prepareGroupExceptions(tx *store.Tx, g *store.EvidenceGroup, xs []store.GroupException) (bool, error) {
	ready := true
	for _, x := range xs {
		if g.SealedCustody() {
			detached, err := materializeNativeCustody(tx, x.EvidenceID)
			if err != nil {
				return false, err
			}
			if detached {
				ready = false
			}
		}
		raw := false
		for _, v := range x.Owners {
			raw = raw || v
		}
		if !raw {
			continue
		}
		c, err := GetCustody(tx, x.EvidenceID)
		if err != nil {
			return false, err
		}
		if c == nil || c.State != contract.ArchiveCommitted || c.SegmentID == "" || c.VersionID == "" {
			return false, store.ErrIntegrity
		}
		original, err := GetSegment(tx, c.SegmentID)
		if err != nil {
			return false, err
		}
		if original == nil || original.State != StateCommitted || original.Unbound || original.VersionID != c.VersionID || original.Target != g.Target {
			return false, store.ErrIntegrity
		}
		if len(original.Entries) == 1 && original.Entries[0] == x.EvidenceID {
			continue
		}
		ready = false
		if c.ReplacementSegment != "" {
			copy, err := GetSegment(tx, c.ReplacementSegment)
			if err != nil {
				return false, err
			}
			if copy == nil || copy.IsolatedCopy == nil || copy.IsolatedCopy.EvidenceID != c.EvidenceID || copy.IsolatedCopy.Group != g.ID {
				return false, store.ErrIntegrity
			}
			continue
		}
		if _, err := a.queueIsolatedCopy(tx, g.ID, c); err != nil {
			return false, err
		}

	}
	return ready, nil
}

// Called only after commit's exact-version, index and manifest-readback proof,
// inside its current worker's serializable publication transaction.
func (a *Archiver) publishIsolatedCopy(tx *store.Tx, cur, sealed *Segment, manifestVersion, manifestSum string) error {
	src := cur.IsolatedCopy
	if src == nil || len(cur.Entries) != 1 || cur.Entries[0] != src.EvidenceID || len(cur.Skipped) != 0 || cur.VersionID == "" || cur.Target == "" {
		return store.ErrIntegrity
	}
	if sealed.IsolatedCopy == nil || *sealed.IsolatedCopy != *src || len(sealed.Entries) != 1 || sealed.Entries[0] != src.EvidenceID || cur.ID != sealed.ID || cur.Target != sealed.Target || cur.Class != sealed.Class || cur.VersionID != sealed.VersionID || cur.ObjectKey != sealed.ObjectKey || cur.ManifestKey != sealed.ManifestKey || cur.SHA256 != sealed.SHA256 || cur.Checksum != sealed.Checksum || cur.Size != sealed.Size {
		return store.ErrIntegrity
	}
	c, err := GetCustody(tx, src.EvidenceID)
	if err != nil {
		return err
	}
	g, err := tx.EvidenceGroup(src.Group)
	if err != nil {
		return err
	}
	needsRaw, err := tx.GroupNeedsRaw(src.EvidenceID)
	if err != nil {
		return err
	}
	current := c != nil && c.ReplacementSegment == cur.ID && c.State == contract.ArchiveCommitted && c.Target == cur.Target && c.SegmentID == src.SegmentID && c.VersionID == src.VersionID && c.Revision() == src.Revision && g != nil && g.RawRetiredAt == nil && needsRaw
	cur.State = StateCommitted
	cur.ManifestVer, cur.ManifestSum = manifestVersion, manifestSum
	if current {
		c.Isolated = true
		c.SegmentID, c.VersionID, c.CommittedAt, c.ReplacementSegment = cur.ID, cur.VersionID, cur.CommittedAt, ""
		if err := appendRevision(tx, c, contract.ArchiveCommitted, contract.CustodyCommitted, cur.ID, "isolated protected archive copy"); err != nil {
			return err
		}
		if err := putCustody(tx, c); err != nil {
			return err
		}
	} else {
		cur.Unbound = true
		if c != nil && c.ReplacementSegment == cur.ID {
			c.ReplacementSegment = ""
			if err := putCustody(tx, c); err != nil {
				return err
			}
		}
		if err := tx.QueueArchiveOrphan(cur.ID); err != nil {
			return err
		}
	}
	if err := tx.Put(bucketSegments, cur.ID, cur); err != nil {
		return err
	}
	if err := tx.Delete(bucketActive, cur.ID); err != nil {
		return err
	}
	if item, err := work.Get(tx, QueueSegments, cur.ID); err != nil {
		return err
	} else if item != nil {
		if err := work.Complete(tx, *item); err != nil {
			return err
		}
	}
	if cur.Unbound {
		if err := tx.Audit(contract.AuditEntry{Principal: "platform", Operation: "archive.exception_copy", Subject: cur.ID, Outcome: "failed", Code: "source_superseded", Reason: fmt.Sprintf("copy not published for %s: protection or source changed", src.EvidenceID)}); err != nil {
			return err
		}
	}
	tx.OnCommit(func() { os.Remove(a.stagingPath(cur.ID)) })
	return nil
}

func (a *Archiver) queueIsolatedCopy(tx *store.Tx, group string, c *Custody) (string, error) {
	if c.IsolationAttempts >= c.isolationLimit() {
		return "", contract.Errorf(contract.ErrUnavailable, "protected archive replacement exhausted its conflict budget; source remains retained")
	}
	c.IsolationAttempts++

	id := contract.NewID("sg")
	copy := Segment{ID: id, Target: c.Target, Class: c.Class, State: StateBuilding, Entries: []string{c.EvidenceID}, Bytes: c.Bytes, CreatedAt: a.st.Now(), ObjectKey: "seg/" + id + ".dsa", ManifestKey: "manifests/" + id + ".json", IsolatedCopy: &IsolatedCopySource{Group: group, EvidenceID: c.EvidenceID, SegmentID: c.SegmentID, VersionID: c.VersionID, Revision: c.Revision()}}
	if err := a.indexSegmentMembers(tx, &copy); err != nil {
		return "", err
	}
	if err := tx.Put(bucketSegments, id, copy); err != nil {
		return "", err
	}
	if err := tx.PutRaw(bucketActive, id, nil); err != nil {
		return "", err
	}
	if err := work.Enqueue(tx, QueueSegments, work.LaneBulk, id, a.st.Now(), nil); err != nil {
		return "", err
	}
	// Keep the existing remote commitment published until the replacement
	// has independently passed the ordinary object/index/manifest proof.
	c.ReplacementSegment = id
	if err := putCustody(tx, c); err != nil {
		return "", err
	}
	return id, nil
}
