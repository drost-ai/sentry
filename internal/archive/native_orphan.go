package archive

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// This is an irrevocable unpublished disposition, not an inference from a
// conflict flag. It is minted only after object/manifest readback verification,
// exact current segment checks and cancellation of every uncommitted claim.
type NativeOrphanDisposition struct {
	Catalog string `json:"catalog"`
	History string `json:"history"`
	MAC     string `json:"mac"`
}

func nativeOrphanMAC(st *store.Store, s *Segment) string {
	raw, _ := json.Marshal(struct {
		Catalog, History, ID, Target, Class, MemberMAC string
		ObjectKey, ObjectVersion, SHA256, Checksum     string
		ManifestKey, ManifestVersion, ManifestSum      string
		Size                                           int64
	}{s.NativeOrphan.Catalog, s.NativeOrphan.History, s.ID, s.Target, s.Class, s.MemberMAC,
		s.ObjectKey, s.VersionID, s.SHA256, s.Checksum, s.ManifestKey, s.ManifestVer, s.ManifestSum, s.Size})
	return st.MAC([]byte("archive-unpublished-native-disposition/v1"), raw)
}

// ValidateNativeOrphan authenticates terminal deletion authority. Imported
// dispositions keep their signed origin history; current restored headers
// without one cannot synthesize permission from missing or cancelled work.
func ValidateNativeOrphan(tx *store.Tx, seg *Segment) error {
	if seg == nil || seg.MemberIndex != 2 || seg.State != StateConflict || seg.CommittedAt != nil || seg.NativeOrphan == nil || seg.NativeOrphan.Catalog != tx.Store().CatalogID() || seg.NativeOrphan.History == "" || seg.VersionID == "" || seg.ManifestVer == "" || seg.Size <= 0 {
		return store.ErrIntegrity
	}
	if sum, err := hex.DecodeString(seg.ManifestSum); err != nil || len(sum) != 32 {
		return store.ErrIntegrity
	}
	if err := ValidateMemberIndex(tx, seg); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(seg.NativeOrphan.MAC), []byte(nativeOrphanMAC(tx.Store(), seg))) != 1 {
		return store.ErrIntegrity
	}
	return nil
}

// The caller supplies only the exact manifest version just verified by commit.
// Generic corrupt/foreign-object conflicts and restored unfinished grants do
// not pass here and never receive automatic remote-deletion authority.
func (a *Archiver) conflictVerifiedNative(lease work.Lease, seg *Segment, manifestVersion, manifestSum, why string) error {
	expected := nativeSegmentSnapshot(a.st, seg)
	return a.summaryUpdate(func(tx *store.Tx) error {
		if err := lease.Check(tx); err != nil {
			return err
		}
		cur, err := GetSegment(tx, seg.ID)
		if err != nil {
			return err
		}
		if cur == nil || cur.State != StateUploaded || nativeSegmentSnapshot(a.st, cur) != expected || manifestVersion == "" {
			return store.ErrIntegrity
		}
		if err := a.conflictNativeSegment(tx, lease, cur, why); err != nil {
			return err
		}
		cur.ManifestVer, cur.ManifestSum = manifestVersion, manifestSum
		cur.NativeOrphan = &NativeOrphanDisposition{Catalog: a.st.CatalogID(), History: tx.ArchivePlacementHistory()}
		cur.NativeOrphan.MAC = nativeOrphanMAC(a.st, cur)
		if err := ValidateNativeOrphan(tx, cur); err != nil {
			return err
		}
		if err := tx.Put(bucketSegments, cur.ID, cur); err != nil {
			return err
		}
		return tx.QueueArchiveOrphan(cur.ID)
	})
}
