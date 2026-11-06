package archive

import (
	"time"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// CompactDeletedSegment drops recovery-only bytes after exact object deletion.
// Current custody validation still retains its small segment/version header.
func CompactDeletedSegment(tx *store.Tx, id string, at time.Time) error {
	seg, err := GetSegment(tx, id)
	if err != nil || seg == nil {
		return err
	}
	if tx.GetRaw(bucketActive, id) != nil {
		return store.ErrIntegrity
	}
	if item, err := work.Get(tx, QueueSegments, id); err != nil {
		return err
	} else if item != nil {
		return store.ErrIntegrity
	}
	if seg.MetadataRetiredAt != nil {
		return nil
	}
	seg.MetadataRetiredAt = &at
	seg.Entries = nil
	seg.Skipped = nil
	seg.Key = nil
	seg.Parts = nil
	seg.UploadID = ""
	seg.LegacyMembers = nil
	seg.NativeMembers = 0
	seg.MemberMAC = ""
	return tx.Put(bucketSegments, id, seg)
}

func DropDeletedSegmentMetadata(tx *store.Tx, id string) error {
	if tx.GetRaw(bucketActive, id) != nil {
		return store.ErrIntegrity
	}
	return tx.Delete(bucketSegments, id)
}
