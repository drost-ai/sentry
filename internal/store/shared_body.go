package store

import (
	"fmt"
	"strings"

	"github.com/drost-ai/sentry/internal/archive/segment"
)

func (s *Store) sharedBodyDigest(id string, m blobMeta) string {
	return s.MAC([]byte("shared-body-identity/v1"), []byte(id), []byte(m.EvidenceID), []byte(m.Part))
}
func (t *Tx) sharedBlobCipher(id string, m blobMeta) ([]byte, error) {
	if m.Shared == nil {
		return nil, nil
	}
	if m.State == "expired" {
		return nil, ErrExpired
	}
	if m.State == "evicted" {
		return nil, ErrEvicted
	}
	var row sharedFileRow
	found, err := t.Get(bucketSharedFiles, m.Shared.FileID, &row)
	if err != nil {
		return nil, err
	}
	if !found || row.Deleting || row.File.Kind != "blob" || row.File.Target != m.SharedTarget || m.Shared.Part != "blob-"+id {
		return nil, ErrIntegrity
	}
	opened, release, err := t.s.acquireSharedIndex(row.File)
	if err != nil {
		return nil, err
	}
	defer release()
	index := -1
	for i, e := range opened.Entries() {
		if e.EvidenceID == m.EvidenceID && e.Part == m.Shared.Part {
			index = i
			break
		}
	}
	if index < 0 || row.Adopted[index/64]&(uint64(1)<<uint(index%64)) == 0 {
		return nil, ErrIntegrity
	}
	return t.readSharedEnvelope(row.File, *m.Shared, m.SharedTarget, m.EvidenceID, t.s.sharedBodyDigest(id, m))
}
func (t *Tx) bodyCipher(id string) ([]byte, error) {
	if b := t.GetRaw(bucketBodies, id); b != nil {
		return b, nil
	}
	var m blobMeta
	found, err := t.Get(bucketBlobs, id, &m)
	if err != nil || !found {
		return nil, err
	}
	return t.sharedBlobCipher(id, m)
}
func (t *Tx) putSharedBlob(id, target string, slot *preparedSharedSlot) error {
	var m blobMeta
	found, err := t.Get(bucketBlobs, id, &m)
	if err != nil {
		return err
	}
	if !found || slot.file.facts.Kind != "blob" || slot.file.parts[slot.index] != "blob-"+id {
		return ErrIntegrity
	}
	ref, err := t.adoptSharedSlot(m.EvidenceID, target, t.s.sharedBodyDigest(id, m), slot)
	if err != nil {
		return err
	}
	m.Catalog = false
	m.Shared, m.SharedTarget = ref, target
	return t.Put(bucketBlobs, id, m)
}
func (t *Tx) sharedCurrentOwner(row sharedFileRow, entry segment.Entry, index int) (*sharedMoveMember, error) {
	f := row.File
	if f.Kind == "envelope" {
		var rec recordEntry
		found, err := t.readRecordEntry(entry.EvidenceID, &rec)
		if err != nil {
			return nil, err
		}
		if !found || rec.SharedEnvelope == nil || rec.SharedEnvelope.FileID != f.ID || rec.SharedEnvelope.Part != entry.Part {
			return nil, nil
		}
		if row.Adopted[index/64]&(uint64(1)<<uint(index%64)) == 0 || rec.SharedEnvelope.MAC != t.s.sharedLocationMAC(f, rec.EvidenceID, rec.DigestMAC, entry.Part) {
			return nil, ErrIntegrity
		}
		var native bool
		if rec.Group != "" {
			g, err := t.EvidenceGroup(rec.Group)
			if err != nil {
				return nil, err
			}
			if g == nil {
				return nil, ErrIntegrity
			}
			native = g.SealedCustody()
			if g.RawRetiredAt != nil || g.RawEvictedAt != nil {
				return nil, nil
			}
		}
		if rec.ExpiredAt != nil || rec.EvictedAt != nil {
			return nil, ErrIntegrity
		}
		return &sharedMoveMember{id: rec.EvidenceID, old: *rec.SharedEnvelope, digest: rec.DigestMAC, target: rec.Target, immutableNative: native, group: rec.Group}, nil
	}
	if f.Kind != "blob" || !strings.HasPrefix(entry.Part, "blob-") {
		return nil, ErrIntegrity
	}
	key := strings.TrimPrefix(entry.Part, "blob-")
	if !contractSharedID(key) {
		return nil, ErrIntegrity
	}
	var m blobMeta
	found, err := t.Get(bucketBlobs, key, &m)
	if err != nil {
		return nil, err
	}
	if !found || m.Shared == nil || m.Shared.FileID != f.ID || m.Shared.Part != entry.Part {
		return nil, nil
	}
	digest := t.s.sharedBodyDigest(key, m)
	if m.EvidenceID != entry.EvidenceID || m.SharedTarget != f.Target || m.State != "staged" && m.State != "committed" || row.Adopted[index/64]&(uint64(1)<<uint(index%64)) == 0 || m.Shared.MAC != t.s.sharedLocationMAC(f, m.EvidenceID, digest, entry.Part) {
		return nil, ErrIntegrity
	}
	return &sharedMoveMember{id: m.EvidenceID, key: key, old: *m.Shared, digest: digest, target: m.SharedTarget}, nil
}
func (t *Tx) rebindSharedOwner(m sharedMoveMember, p *preparedSharedFile, index int) (bool, error) {
	if m.key == "" {
		var rec recordEntry
		found, err := t.readRecordEntry(m.id, &rec)
		if err != nil {
			return false, err
		}
		if !found || rec.SharedEnvelope == nil || rec.SharedEnvelope.FileID != m.old.FileID {
			return false, nil
		}
		if *rec.SharedEnvelope != m.old || rec.DigestMAC != m.digest || rec.Target != m.target || rec.ExpiredAt != nil || rec.EvictedAt != nil {
			return false, errSharedFileChanged
		}
		if rec.Group != "" {
			g, err := t.EvidenceGroup(rec.Group)
			if err != nil {
				return false, err
			}
			if g == nil {
				return false, ErrIntegrity
			}
			if g.SealedCustody() {
				return false, errSharedFileChanged
			}
		}
		return true, t.putSharedRecord(rec, &preparedSharedSlot{p, index})
	}
	var current blobMeta
	found, err := t.Get(bucketBlobs, m.key, &current)
	if err != nil {
		return false, err
	}
	if !found || current.Shared == nil || current.Shared.FileID != m.old.FileID {
		return false, nil
	}
	if *current.Shared != m.old || current.SharedTarget != m.target || current.EvidenceID != m.id || t.s.sharedBodyDigest(m.key, current) != m.digest {
		return false, errSharedFileChanged
	}
	if err := t.putSharedBlob(m.key, m.target, &preparedSharedSlot{p, index}); err != nil {
		return false, fmt.Errorf("shared body relocation: %w", err)
	}
	return true, nil
}
