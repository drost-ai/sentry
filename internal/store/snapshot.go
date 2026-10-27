package store

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

// Snapshots and validation (E03 SC-12, docs/e03-custody-contract.md
// section 11).

// Snapshot runs fn in one read transaction with the raw catalog
// transaction and every bucket it holds (a consistent backup).
func (s *Store) Snapshot(ctx context.Context, fn func(tx *Tx, raw catalog.Tx, buckets []string) error) error {
	return s.View(func(tx *Tx) error {
		buckets, err := catalog.ListBuckets(tx.btx)
		if err != nil {
			return err
		}
		return fn(tx, tx.btx, buckets)
	})
}

// KeyID identifies the platform key (never the key itself).
func (s *Store) KeyID() string { return s.key.ID() }

// BlobDir is the catalog's own blob directory.
func (s *Store) BlobDir() string { return filepath.Join(s.dir, "blobs") }

// LeaseCommittedBlobs lists the blob files the catalog references (blob
// rows in state committed) and holds reader leases on them until release,
// so retention and eviction postpone removing them meanwhile.
func (t *Tx) LeaseCommittedBlobs() ([]string, func(), error) {
	var ids []string
	err := t.ForEach(bucketBlobs, "", "", func(k string, raw []byte) error {
		var m blobMeta
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		if m.State == "committed" && !m.Catalog {
			ids = append(ids, k) // catalog-stored bodies travel with the snapshot
		}
		return nil
	})
	if err != nil {
		return nil, func() {}, err
	}
	releases := make([]func(), 0, len(ids))
	for _, id := range ids {
		releases = append(releases, t.s.leases.reading(id))
	}
	return ids, func() {
		for _, r := range releases {
			r()
		}
	}, nil
}

// Problem is an inconsistency validation found, with what could repair it.
// Validation reports; it never invents authoritative records.
type Problem struct {
	Check   string `json:"check"`
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
	Repair  string `json:"repair"`
}

func (p Problem) String() string {
	return fmt.Sprintf("%s %s: %s (repair: %s)", p.Check, p.Subject, p.Detail, p.Repair)
}

// ValidateIndexes checks the store's primary rows and secondary indexes:
// observations against their time index and records, records against
// their blob rows, journal continuity and checkpoints, and transaction
// manifests against their segment records. At most limit problems are
// returned.
func (t *Tx) ValidateIndexes(limit int) ([]Problem, error) {
	var out []Problem
	add := func(p Problem) error {
		out = append(out, p)
		if len(out) >= limit {
			return ErrStop
		}
		return nil
	}
	stop := func(err error) error {
		if err == ErrStop {
			return nil
		}
		return err
	}
	// Time index entries point at observations with the same time.
	if err := stop(t.ForEach(bucketObsTime, "", "", func(k string, _ []byte) error {
		parts := strings.Split(k, "\x00")
		if len(parts) != 3 {
			return add(Problem{"observation_index", k, "malformed time index key", "rebuild the time index from the observations"})
		}
		obs, found, err := t.Observation(parts[2])
		if err != nil {
			return err
		}
		if !found {
			return add(Problem{"observation_index", parts[2], "time index entry without an observation", "drop the index entry or restore the observation from its source"})
		}
		if obs.Target != parts[0] || TimeKey(obs.ObservedAt) != parts[1] {
			return add(Problem{"observation_index", parts[2], "time index entry does not match the observation", "rebuild the time index from the observations"})
		}
		return nil
	})); err != nil {
		return out, err
	}
	if len(out) >= limit {
		return out, nil
	}
	// Observations have a time index entry and a record row whose blobs
	// have blob rows.
	if err := stop(t.ForEach(bucketObservations, "", "", func(id string, raw []byte) error {
		var obs struct {
			Target     string `json:"target"`
			ObservedAt string `json:"observed_at"`
		}
		if err := json.Unmarshal(raw, &obs); err != nil {
			return add(Problem{"observation", id, "undecodable observation", "restore the observation from the source catalog"})
		}
		o, _, err := t.Observation(id)
		if err != nil {
			return err
		}
		if t.GetRaw(bucketObsTime, o.Target+"\x00"+TimeKey(o.ObservedAt)+"\x00"+id) == nil {
			if err := add(Problem{"observation_index", id, "observation without a time index entry", "rebuild the time index from the observations"}); err != nil {
				return err
			}
		}
		var entry recordEntry
		found, err := t.Get(bucketRecords, id, &entry)
		if err != nil {
			return err
		}
		if !found {
			return add(Problem{"record", id, "observation without a record row", "restore the record row and its blobs from the source"})
		}
		for _, b := range entry.Blobs {
			var meta blobMeta
			found, err := t.Get(bucketBlobs, b.BlobID, &meta)
			if err != nil {
				return err
			}
			if !found {
				if err := add(Problem{"blob_reference", id, "record references missing blob row " + b.BlobID, "restore the blob row and file from the source"}); err != nil {
					return err
				}
				continue
			}
			if meta.Catalog && meta.State == "committed" && t.GetRaw(bucketBodies, b.BlobID) == nil {
				if err := add(Problem{"blob_body", id, "catalog-stored body " + b.BlobID + " is missing", "restore the body row from the source catalog"}); err != nil {
					return err
				}
			}
		}
		return nil
	})); err != nil {
		return out, err
	}
	if len(out) >= limit {
		return out, nil
	}
	// Journal continuity: every sequence from floor+1 to head exists, and
	// checkpoints never pass the head.
	head, floor := t.Head()
	for seq := floor + 1; seq <= head; seq++ {
		if t.GetRaw(bucketJournal, seqKey(seq)) == nil {
			if err := add(Problem{"journal", fmt.Sprint(seq), "missing journal event inside the retained range", "restore the journal from the source; continuity cannot be invented"}); err == ErrStop {
				return out, nil
			}
		}
	}
	if err := stop(t.ForEach(bucketCheckpoints, "", "", func(k string, raw []byte) error {
		if seq := t.Checkpoint(k); seq > head {
			return add(Problem{"checkpoint", k, fmt.Sprintf("checkpoint %d is beyond the journal head %d", seq, head), "reset the consumer's checkpoint to the head"})
		}
		return nil
	})); err != nil {
		return out, err
	}
	// Transaction manifests name committed segment records.
	err := stop(t.ForEach(bucketTransactions, "", "", func(k string, raw []byte) error {
		var e TxEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return add(Problem{"transaction", k, "undecodable transaction manifest", "restore it from the source"})
		}
		for part, p := range e.Parts {
			for _, sg := range p.Segments {
				if t.GetRaw(bucketRecords, sg.EvidenceID) == nil {
					if err := add(Problem{"transaction", e.RequestID, "manifest of " + part + " names missing segment record " + sg.EvidenceID, "restore the segment record from the source"}); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}))
	return out, err
}

// ViewBackend runs fn in a read transaction over a catalog backend that no
// Store opened (a stopped source being inspected read-only). Only reads
// that need no key work in it.
func ViewBackend(b catalog.Backend, fn func(*Tx) error) error {
	s := &Store{db: b, clock: time.Now}
	return s.view(fn)
}

// EachLocalRecord calls fn with every record whose bytes are local (not
// evicted or expired).
func (s *Store) EachLocalRecord(fn func(evidenceID string) error) error {
	var ids []string
	if err := s.View(func(tx *Tx) error {
		return tx.ForEach(bucketRecords, "", "", func(k string, raw []byte) error {
			var e recordEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			if e.EvictedAt == nil && e.ExpiredAt == nil {
				ids = append(ids, k)
			}
			return nil
		})
	}); err != nil {
		return err
	}
	for _, id := range ids {
		if err := fn(id); err != nil {
			if err == ErrStop {
				return nil
			}
			return err
		}
	}
	return nil
}

// RestorePoint records one restore: the snapshot it came from and the
// journal head at the snapshot (events after it were lost).
type RestorePoint struct {
	Generation  int       `json:"generation"`
	RestoreID   string    `json:"restore_id"`
	BackupID    string    `json:"backup_id"`
	SnapshotAt  time.Time `json:"snapshot_at"`
	JournalHead uint64    `json:"journal_head"`
	RestoredAt  time.Time `json:"restored_at"`
}

const metaRestorePoints = "restore_points"

// RestorePoints lists the catalog's restores, oldest first (generation n
// began with RestorePoints()[n-1]).
func (t *Tx) RestorePoints() ([]RestorePoint, error) {
	var out []RestorePoint
	if raw := t.GetRaw(bucketMeta, metaRestorePoints); raw != nil {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// BeginRestoreGeneration records a restore and returns the catalog's new
// restore generation. Cursors issued before it stay valid up to its
// journal head; beyond it they are refused as expired.
func (t *Tx) BeginRestoreGeneration(p RestorePoint) (int, error) {
	points, err := t.RestorePoints()
	if err != nil {
		return 0, err
	}
	p.Generation, p.RestoredAt = len(points)+1, t.s.clock()
	points = append(points, p)
	data, err := json.Marshal(points)
	if err != nil {
		return 0, err
	}
	t.s.restoreGen.Store(int64(p.Generation))
	return p.Generation, t.PutRaw(bucketMeta, metaRestorePoints, data)
}

// RestoreGeneration is the catalog's current restore generation (0 for a
// catalog never restored).
func (s *Store) RestoreGeneration() int { return int(s.restoreGen.Load()) }
