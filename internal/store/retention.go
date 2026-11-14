package store

import (
	"errors"

	"github.com/drost-ai/sentry/internal/contract"
	"os"
	"strings"
	"time"
)

// Retention primitives (E03 SC-10, docs/e03-custody-contract.md section
// 10). Expiry happens in two stages that each leave a tombstone:
//
//   - raw expiry drops the record's sealed envelope (by key, without
//     reading it, for a split row) and marks its blob rows expired in one
//     transaction; the blob files are then removed (waiting for readers).
//     Reads answer ErrExpired.
//   - derived expiry removes the record's projections (observation, its
//     time index entry, the transaction row) and its blob rows, leaving a
//     minimal tombstone: evidence ID, target, kind, observation time and
//     the reason.
//
// Deleting catalog rows does not erase older bytes in database pages,
// write-ahead logs, snapshots or backups; the platform makes no erasure
// claim for them.

// Tombstone is what remains of an expired record.
type Tombstone struct {
	EvidenceID       string     `json:"evidence_id"`
	Target           string     `json:"target"`
	Kind             string     `json:"kind"`
	ObservedAt       time.Time  `json:"observed_at"`
	RawExpiredAt     *time.Time `json:"raw_expired_at,omitempty"`
	DerivedExpiredAt *time.Time `json:"derived_expired_at,omitempty"`
	Reason           string     `json:"reason,omitempty"`
}

// RecordFacts are the catalog facts of a committed record retention needs.
type RecordFacts struct {
	Group      string
	Found      bool
	Target     string
	ObservedAt time.Time
	Bytes      int64
	Tombstone  *Tombstone
}

// PrefetchRecordFacts fetches record metadata only, without sealed envelopes,
// bodies or projections. Callers can release the cache between bounded batches.
func (t *Tx) PrefetchRecordFacts(ids []string) { t.Prefetch(bucketRecords, ids) }

// RecordFacts returns a record's retention facts.
func (t *Tx) RecordFacts(evidenceID string) (RecordFacts, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	if err != nil || !found {
		return RecordFacts{}, err
	}
	f := RecordFacts{Group: entry.Group, Found: true, Target: entry.Target, ObservedAt: entry.ObservedAt, Tombstone: entry.tombstone()}
	for _, b := range entry.Blobs {
		f.Bytes += b.Size
	}
	return f, nil
}

func (e *recordEntry) tombstone() *Tombstone {
	if e.ExpiredAt == nil {
		return nil
	}
	return &Tombstone{EvidenceID: e.EvidenceID, Target: e.Target, Kind: e.Kind, ObservedAt: e.ObservedAt, RawExpiredAt: e.ExpiredAt, DerivedExpiredAt: e.DerivedExpiredAt, Reason: e.ExpiryReason}
}

// RecordTombstone returns a record's tombstone, or nil when it has not
// expired (or does not exist).
func (t *Tx) RecordTombstone(evidenceID string) (*Tombstone, error) {
	f, err := t.RecordFacts(evidenceID)
	if err != nil || f.Found {
		return f.Tombstone, err
	}
	return t.httpGroupTombstone(evidenceID)
}

// PrefetchExpiry reads what expiring records reads, one backend round trip
// per bucket where the backend can (Prefetch): their catalog rows and
// projections (raw expiry records the custody change on the projection,
// derived expiry removes it) and, for raw expiry, their blob rows.
// Retention expires a pass's records in one transaction; read one by one
// on PostgreSQL, each row cost a round trip inside the catalog's single
// writer (KS-19, Q-01).
func (t *Tx) PrefetchExpiry(evidenceIDs []string, derived bool) {
	t.Prefetch(bucketRecords, evidenceIDs)
	t.Prefetch(bucketObservations, evidenceIDs)
	t.PrefetchSensorObservations(evidenceIDs)
	if derived {
		return
	}
	var blobs []string
	for _, id := range evidenceIDs {
		var entry recordEntry
		if found, err := t.readRecordEntry(id, &entry); err == nil && found && entry.ExpiredAt == nil {
			for _, b := range entry.Blobs {
				blobs = append(blobs, b.BlobID)
			}
		}
	}
	t.Prefetch(bucketBlobs, blobs)
}

// ExpireRaw tombstones a record's raw bytes in tx and returns the blob IDs
// whose files the caller removes after the transaction commits
// (RemoveBlobFiles). Expiring an expired record does nothing.
func (t *Tx) ExpireRaw(evidenceID, reason string) ([]string, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, os.ErrNotExist
	}
	if entry.ExpiredAt != nil {
		return nil, nil
	}
	if err := t.requireIndividualCustodyLifecycle(&entry); err != nil {
		return nil, err
	}
	now := t.s.clock()
	// The envelope goes by key: expiry never reads it (layout.go).
	if err := t.dropEnvelope(&entry); err != nil {
		return nil, err
	}
	entry.ExpiredAt, entry.ExpiryReason = &now, reason
	t.expiredRaw++
	var ids []string
	for _, b := range entry.Blobs {
		var meta blobMeta
		if _, err := t.Get(bucketBlobs, b.BlobID, &meta); err != nil {
			return nil, err
		}
		shared := meta.Shared != nil
		if shared {
			if err := t.wakeSharedFile(meta.Shared.FileID, false); err != nil {
				return nil, err
			}
			meta.Shared = nil
			meta.SharedTarget = ""
		}
		meta.State = "expired"
		if err := t.Put(bucketBlobs, b.BlobID, meta); err != nil {
			return nil, err
		}
		if shared {
			continue
		}
		if meta.Catalog {
			// A body stored in the catalog goes with this transaction.
			if err := t.Delete(bucketBodies, b.BlobID); err != nil {
				return nil, err
			}
			continue
		}
		if entry.EvictedAt == nil {
			ids = append(ids, b.BlobID)
		}
	}
	return ids, t.Put(bucketRecords, evidenceID, entry)
}

// RawFiles reports how many blob files expiring a record's raw bytes
// would leave to remove after its transaction (ExpireRaw's result),
// without changing anything: none for a record whose bodies the catalog
// holds, or whose files were evicted, or that has expired.
func (t *Tx) RawFiles(evidenceID string) (int, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	if err != nil || !found || entry.ExpiredAt != nil || entry.EvictedAt != nil {
		return 0, err
	}
	n := 0
	for _, b := range entry.Blobs {
		var meta blobMeta
		if _, err := t.Get(bucketBlobs, b.BlobID, &meta); err != nil {
			return 0, err
		}
		if !meta.Catalog && meta.Shared == nil {
			n++
		}
	}
	return n, nil
}

// RemoveBlobFiles removes expired blob files that nobody is reading; it
// returns the IDs postponed because a reader holds them or a backup is
// establishing its snapshot.
func (s *Store) RemoveBlobFiles(ids []string) (busy []string, err error) {
	finish, opErr := s.operation()
	if opErr != nil {
		return nil, opErr
	}
	defer finish()
	for _, id := range ids {
		if !s.leases.removable(id) {
			busy = append(busy, id)
			continue
		}
		if err := os.Remove(s.blobPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return busy, err
		}
	}
	return busy, nil
}

// ExpireDerived removes a raw-expired record's projections in tx: its
// observation and time index entry, its transaction row and its blob
// rows. The record row keeps only the tombstone fields.
func (t *Tx) ExpireDerived(evidenceID, reason string) error {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	if err != nil {
		return err
	}
	if !found {
		return os.ErrNotExist
	}
	if entry.ExpiredAt == nil {
		return errors.New("derived expiry needs the raw bytes expired first")
	}
	if entry.DerivedExpiredAt != nil {
		return nil
	}
	if err := t.requireIndividualCustodyLifecycle(&entry); err != nil {
		return err
	}
	if entry.Format == contract.FormatSensorRecord {
		if err := t.expireSensorDerived(entry); err != nil {
			return err
		}
	} else if obs, found, err := t.Observation(evidenceID); err != nil {
		return err
	} else if found {
		if obs.HTTP != nil && obs.HTTP.RequestID != "" {
			if err := t.Delete(bucketTransactions, txKey(obs.Target, obs.HTTP.RequestID)); err != nil {
				return err
			}
		}
		if err := t.Delete(bucketObsTime, entry.Target+"\x00"+TimeKey(entry.ObservedAt)+"\x00"+evidenceID); err != nil {
			return err
		}
		if err := t.Delete(bucketObservations, evidenceID); err != nil {
			return err
		}
	}
	for _, b := range entry.Blobs {
		if err := t.Delete(bucketMeta, "blobsha/"+b.BlobID); err != nil {
			return err
		}
		if err := t.Delete(bucketBlobs, b.BlobID); err != nil {
			return err
		}
	}
	now := t.s.clock()
	t.expiredDerived++
	tomb := recordEntry{EvidenceID: entry.EvidenceID, Format: entry.Format, Identity: entry.Identity, JournalSeq: entry.JournalSeq, Target: entry.Target, Kind: entry.Kind, ObservedAt: entry.ObservedAt,
		ExpiredAt: entry.ExpiredAt, DerivedExpiredAt: &now, ExpiryReason: reason}
	return t.Put(bucketRecords, evidenceID, tomb)
}

// ObservationIndex scans a target's observation time index in ascending
// order after the key after (exclusive) up to and including until; fn
// receives each index key and evidence ID.
func (t *Tx) ObservationIndex(target, after string, until time.Time, fn func(key, evidenceID string) error) error {
	prefix := target + "\x00"
	limit := prefix + TimeKey(until) + "\x01"
	return t.ForEach(bucketObsTime, prefix, after, func(k string, _ []byte) error {
		if k > limit {
			return ErrStop
		}
		return fn(k, k[strings.LastIndexByte(k, 0)+1:])
	})
}
