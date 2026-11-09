package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

// Local eviction and cold reads (E03 SC-08). Once a record's archive
// commitment is durable, its local bytes (sealed envelope and blob files)
// may be evicted; its catalog row keeps the identity, sizes and keyed
// digests. Raw reads of an evicted record go to the cold reader (the
// archive) and are verified against the record's own digests exactly as
// local reads are: the envelope against the catalog's digest MAC, each
// body against the envelope's SHA-256 and size.

// ColdReader reads evicted record bytes from where they were archived.
type ColdReader interface {
	// Envelope returns the record's archived envelope plaintext.
	Envelope(ctx context.Context, evidenceID string) ([]byte, error)
	// OpenPart streams one archived body part.
	OpenPart(ctx context.Context, evidenceID, part string) (io.ReadCloser, error)
}

// ErrEvicted means a record's local bytes were evicted after archival; a
// transaction cannot read them (reads that may go to the archive run
// outside transactions).
var ErrEvicted = errors.New("record bytes were evicted from local custody")

// ErrBusy means a blob is being read or uploaded; eviction is postponed.
var ErrBusy = errors.New("blob is in use; eviction postponed")

// Retrieval failures (docs/e03-custody-contract.md section 8.5), distinct
// from ErrIntegrity (bytes were read and failed verification).
var (
	// ErrArchiveUnavailable: the archive could not be read (unreachable,
	// denied) and no local copy remains. It proves nothing about loss.
	ErrArchiveUnavailable = errors.New("the archive is temporarily unreachable and no local copy remains")
	// ErrCopyMissing: the required copy is missing (no committed archived
	// version, or the store reports the exact version not found).
	ErrCopyMissing = errors.New("the required copy of the record is missing")
	// ErrKeyUnavailable: the payload key could not be unwrapped.
	ErrKeyUnavailable = errors.New("the record's payload key is unavailable")
	// ErrExpired: the record expired under retention (a tombstone).
	ErrExpired = errors.New("the record expired under retention")
)

// SetColdReader installs the archive's cold reader.
func (s *Store) SetColdReader(c ColdReader) { s.cold = c }

// PreservedReader reads preserved copies (E03 SC-11), the last source of a
// record's bytes after routine expiry or loss.
type PreservedReader interface {
	// Envelope returns the preserved envelope plaintext and the record
	// digest MAC it must match.
	Envelope(ctx context.Context, evidenceID string) ([]byte, string, error)
	OpenPart(ctx context.Context, evidenceID, part string) (io.ReadCloser, error)
}

// SetPreservedReader installs the preserved-copy reader.
func (s *Store) SetPreservedReader(p PreservedReader) { s.preserved = p }

// SourcePreserved names bytes read from a preserved copy.
const SourcePreserved = contract.SourcePreserved

// fallbackToPreserved reports whether a routine read failure may be
// answered from a preserved copy.
func fallbackToPreserved(err error) bool {
	return errors.Is(err, ErrExpired) || errors.Is(err, ErrCopyMissing) || errors.Is(err, ErrArchiveUnavailable) || errors.Is(err, ErrKeyUnavailable) || errors.Is(err, ErrEvicted)
}

// preservedEnvelope reads and verifies a preserved envelope's plaintext.
func (s *Store) preservedEnvelope(evidenceID string) ([]byte, error) {
	if s.preserved == nil {
		return nil, fmt.Errorf("%w: no preserved copy", ErrCopyMissing)
	}
	plain, mac, err := s.preserved.Envelope(context.Background(), evidenceID)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(s.MAC([]byte("record"), plain)), []byte(mac)) != 1 {
		return nil, fmt.Errorf("%w: preserved envelope digest mismatch", ErrIntegrity)
	}
	return plain, nil
}

// decodeProducerEnvelope decodes a producer record envelope, refusing a
// sensor record rather than misreading it.
func decodeProducerEnvelope(plain []byte, evidenceID, where string) (*contract.ProducerRecord, error) {
	var head struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(plain, &head) == nil && head.Format == contract.FormatSensorRecord {
		return nil, ErrSensorRecord
	}
	var rec contract.ProducerRecord
	if err := json.Unmarshal(plain, &rec); err != nil || rec.Identity.EvidenceID() != evidenceID {
		return nil, fmt.Errorf("%w: %s envelope decode", ErrIntegrity, where)
	}
	return &rec, nil
}

// preservedRecord reads and verifies a preserved producer record envelope.
func (s *Store) preservedRecord(evidenceID string) (*contract.ProducerRecord, []byte, error) {
	plain, err := s.preservedEnvelope(evidenceID)
	if err != nil {
		return nil, nil, err
	}
	rec, err := decodeProducerEnvelope(plain, evidenceID, "preserved")
	if err != nil {
		return nil, nil, err
	}
	return rec, plain, nil
}

// EnvelopeBytes returns a record's exact verified envelope plaintext from
// wherever it remains (local, archive or preserved) and the source.
func (s *Store) EnvelopeBytes(evidenceID string) ([]byte, string, error) {
	var plain []byte
	var entry recordEntry
	err := s.View(func(tx *Tx) error {
		var err error
		plain, err = tx.RecordEnvelope(evidenceID)
		if errors.Is(err, ErrEvicted) {
			_, err = tx.readRecordEntry(evidenceID, &entry)
			if err == nil {
				err = ErrEvicted
			}
		}
		return err
	})
	if err == nil {
		return plain, SourceLocal, nil
	}
	if errors.Is(err, ErrEvicted) {
		if s.cold != nil {
			if p, cerr := s.cold.Envelope(context.Background(), evidenceID); cerr == nil {
				if subtle.ConstantTimeCompare([]byte(s.MAC([]byte("record"), p)), []byte(entry.DigestMAC)) != 1 {
					return nil, "", fmt.Errorf("%w: archived envelope digest mismatch", ErrIntegrity)
				}
				return p, SourceArchive, nil
			} else {
				err = cerr
			}
		}
	}
	if !fallbackToPreserved(err) {
		return nil, "", err
	}
	if p, perr := s.preservedEnvelope(evidenceID); perr == nil {
		return p, SourcePreserved, nil
	}
	return nil, "", err
}

// Sources of raw bytes.
const (
	SourceLocal   = contract.SourceLocal
	SourceArchive = contract.SourceArchive
)

// LocalCopy reports whether a record's local bytes are present (false
// after eviction, with the eviction time).
func (t *Tx) LocalCopy(evidenceID string) (present bool, evictedAt *time.Time, err error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	if err != nil || !found {
		return false, nil, err
	}
	return entry.EvictedAt == nil && entry.ExpiredAt == nil, entry.EvictedAt, nil
}

// EvictLocal removes a record's local bytes once allow, run in the
// eviction transaction, confirms it may (it is run even when the record
// is already evicted, so the caller can finish its own bookkeeping). The
// catalog row keeps identity, sizes and keyed digests; the sealed envelope
// is dropped from it and bodies stored in the catalog are deleted with it,
// then the blob files are deleted. A blob being read
// or uploaded postpones the eviction (ErrBusy). A reader that looked the
// record up before the eviction committed and opens the file after it was
// removed falls back to the archive (OpenBody).
func (s *Store) EvictLocal(evidenceID string, allow func(tx *Tx) error) error {
	finish, opErr := s.operation()
	if opErr != nil {
		return opErr
	}
	defer finish()
	var blobs []committedBlob
	err := s.UpdateLane(catalog.LaneRetention, func(tx *Tx) error {
		blobs = nil
		var entry recordEntry
		found, err := tx.readRecordEntry(evidenceID, &entry)
		if err != nil {
			return err
		}
		if !found {
			return os.ErrNotExist
		}
		if err := allow(tx); err != nil {
			return err
		}
		// Authorization may atomically materialize a structural exception.
		found, err = tx.readRecordEntry(evidenceID, &entry)
		if err != nil {
			return err
		}
		if !found {
			return os.ErrNotExist
		}
		if entry.EvictedAt != nil {
			return nil
		}
		if err := tx.requireIndividualCustodyLifecycle(&entry); err != nil {
			return err
		}
		for _, b := range entry.Blobs {
			if s.leases.busy(b.BlobID) {
				return ErrBusy
			}
		}
		now := s.clock()
		if err := tx.dropEnvelope(&entry); err != nil {
			return err
		}
		entry.EvictedAt = &now
		for _, b := range entry.Blobs {
			var meta blobMeta
			if _, err := tx.Get(bucketBlobs, b.BlobID, &meta); err != nil {
				return err
			}
			shared := meta.Shared != nil
			if shared {
				if err := tx.wakeSharedFile(meta.Shared.FileID, false); err != nil {
					return err
				}
				meta.Shared = nil
				meta.SharedTarget = ""
			}
			meta.State = "evicted"
			if err := tx.Put(bucketBlobs, b.BlobID, meta); err != nil {
				return err
			}
			if shared {
				continue
			}
			if meta.Catalog {
				if err := tx.Delete(bucketBodies, b.BlobID); err != nil {
					return err
				}
				continue
			}
			blobs = append(blobs, b)
		}
		return tx.Put(bucketRecords, evidenceID, entry)
	})
	if err != nil {
		return err
	}
	for _, b := range blobs {
		// A reader that leased the file after the eviction committed, or a
		// backup establishing its snapshot, keeps it; orphan collection
		// removes it later.
		if !s.leases.removable(b.BlobID) {
			continue
		}
		if err := os.Remove(s.blobPath(b.BlobID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// coldRecord reads and verifies an evicted record's envelope.
func (s *Store) coldRecord(entry recordEntry) (*contract.ProducerRecord, error) {
	if s.cold == nil {
		return nil, fmt.Errorf("%w: the record was evicted and no archive is configured", ErrCopyMissing)
	}
	plain, err := s.cold.Envelope(context.Background(), entry.EvidenceID)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(s.MAC([]byte("record"), plain)), []byte(entry.DigestMAC)) != 1 {
		return nil, fmt.Errorf("%w: archived envelope digest mismatch", ErrIntegrity)
	}
	return decodeProducerEnvelope(plain, entry.EvidenceID, "archived")
}
