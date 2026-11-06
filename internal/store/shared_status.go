package store

import (
	"fmt"
	"math"
)

const sharedStatsKey = "shared_payload_stats"

// SharedPayloadStatus reports committed file lifecycle, not physical erasure
// of backups/WAL or every currently unacknowledged preparation on disk.
type SharedPayloadStatus struct {
	Admission            bool   `json:"admission"`
	FilesPublished       uint64 `json:"files_published"`
	CipherBytesPublished uint64 `json:"cipher_bytes_published"`
	FilesCollected       uint64 `json:"files_collected"`
	CipherBytesUnlinked  uint64 `json:"cipher_bytes_unlinked"`
	FilesDeleting        uint64 `json:"files_deleting"`
	MembersRelocated     uint64 `json:"members_relocated"`
}

func (t *Tx) sharedStats(published, removed, deleting, relocated int, size int64) error {
	var s SharedPayloadStatus
	if _, err := t.Get(bucketMeta, sharedStatsKey, &s); err != nil {
		return err
	}
	if size < 0 {
		return ErrIntegrity
	}
	add := func(p *uint64, n uint64) error {
		if *p > math.MaxUint64-n {
			return fmt.Errorf("%w: shared storage counters overflow", ErrIntegrity)
		}
		*p += n
		return nil
	}
	if published > 0 {
		if err := add(&s.FilesPublished, uint64(published)); err != nil {
			return err
		}
		if err := add(&s.CipherBytesPublished, uint64(size)); err != nil {
			return err
		}
	}
	if removed > 0 {
		if err := add(&s.FilesCollected, uint64(removed)); err != nil {
			return err
		}
		if err := add(&s.CipherBytesUnlinked, uint64(size)); err != nil {
			return err
		}
	}
	if deleting < 0 {
		if s.FilesDeleting < uint64(-deleting) {
			return ErrIntegrity
		}
		s.FilesDeleting -= uint64(-deleting)
	} else if err := add(&s.FilesDeleting, uint64(deleting)); err != nil {
		return err
	}
	if err := add(&s.MembersRelocated, uint64(relocated)); err != nil {
		return err
	}
	if s.FilesCollected > s.FilesPublished || s.CipherBytesUnlinked > s.CipherBytesPublished {
		return ErrIntegrity
	}
	return t.Put(bucketMeta, sharedStatsKey, s)
}
func (s *Store) SharedPayloadStatus() (SharedPayloadStatus, error) {
	var out SharedPayloadStatus
	err := s.View(func(tx *Tx) error { _, err := tx.Get(bucketMeta, sharedStatsKey, &out); return err })
	out.Admission = s.sharedPayloads
	return out, err
}
