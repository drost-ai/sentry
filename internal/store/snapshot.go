package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// Snapshots and validation (E03 SC-12, docs/e03-custody-contract.md
// section 11).

// Snapshot runs fn in one read transaction with the raw catalog
// transaction and every bucket it holds (a consistent backup). From before
// the transaction begins until fn returns no blob file is removed:
// retention, eviction and orphan collection postpone removals, so a file
// that a blob row committed in the snapshot names is still there when fn
// leases it (LeaseCommittedBlobs), even if a later transaction expired or
// evicted it.
func (s *Store) Snapshot(ctx context.Context, fn func(tx *Tx, raw catalog.Tx, buckets []string) error) error {
	finish, opErr := s.operation()
	if opErr != nil {
		return opErr
	}
	defer finish()
	if s.scopedNative {
		release, err := s.nativeReaders.snapshot(ctx)
		if err != nil {
			return err
		}
		defer release()
	}
	leaveSnapshot, err := s.payloads.shared(ctx, true)
	if err != nil {
		return err
	}
	defer leaveSnapshot()
	release := s.leases.snapshot()
	defer release()
	// fn copies into a destination outside the transaction, so it is never
	// started over; the global pin above keeps every slot in place.
	return s.viewOnce(ctx, func(tx *Tx) error {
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
		if m.State == "committed" && !m.Catalog && m.Shared == nil {
			ids = append(ids, k) // catalog-stored bodies travel with the snapshot
		}
		return nil
	})
	if err != nil {
		return nil, func() {}, err
	}
	if err := t.ForEach(bucketSharedFiles, "", "", func(k string, raw []byte) error {
		var row sharedFileRow
		if err := json.Unmarshal(raw, &row); err != nil {
			return err
		}
		if row.File.ID != k || !contract.ValidID("bl", k) {
			return ErrIntegrity
		}
		if !row.Deleting {
			ids = append(ids, k)
		}
		return nil
	}); err != nil {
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
		found, err := t.readRecordEntry(id, &entry)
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
			if meta.Shared != nil && meta.State == "committed" {
				if _, err := t.sharedBlobCipher(b.BlobID, meta); err != nil {
					if err := add(Problem{"shared_body", id, err.Error(), "restore the exact shared body and its metadata"}); err != nil {
						return err
					}
				}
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
	if err := stop(t.validateSensorIndexes(add)); err != nil {
		return out, err
	}
	if len(out) >= limit {
		return out, nil
	}
	if err := stop(t.validateEnvelopes(add)); err != nil {
		return out, err
	}
	if len(out) >= limit {
		return out, nil
	}
	if err := stop(t.validateLifecycleCohorts(add)); err != nil {
		return out, err
	}
	if len(out) >= limit {
		return out, nil
	}
	if err := t.ValidateJournalAccounting(); err != nil {
		if err := add(Problem{"journal_accounting", "journal", err.Error(), "restore consistent journal accounting or rebuild it under an explicit recovery plan"}); err == ErrStop {
			return out, nil
		}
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
	return s.view(func(tx *Tx) error {
		s.inst = string(tx.GetRaw(bucketMeta, "installation"))
		s.catalogID = string(tx.GetRaw(bucketMeta, "catalog_id"))
		return fn(tx)
	})
}

// EachLocalRecord calls fn with every record whose bytes are local (not
// evicted or expired).
func (s *Store) EachLocalRecord(fn func(evidenceID string) error) error {
	var ids []string
	if err := s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		ids = ids[:0]
		return tx.ForEach(bucketRecords, "", "", func(k string, raw []byte) error {
			var e recordEntry
			if err := tx.decodeRecordEntry(k, raw, &e); err != nil {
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
// journal head at the snapshot (events after it were lost). RestoreID is
// unique per restore: it is the incarnation identity of the recovery
// history the restore began, so restoring one backup twice gives two
// histories with the same generation number but different restore IDs.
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
	if p.RestoreID == "" {
		return 0, errors.New("a restore point needs its restore ID")
	}
	points, err := t.RestorePoints()
	if err != nil {
		return 0, err
	}
	for _, q := range points {
		if q.RestoreID == p.RestoreID {
			return 0, fmt.Errorf("restore %s is already recorded", p.RestoreID)
		}
	}
	if t.s.UsesSealedCustody() {
		var open []string
		if err := t.ForEach(evidenceGroupOpen, "", "", func(_ string, raw []byte) error {
			g, err := t.EvidenceGroup(string(raw))
			if err != nil {
				return err
			}
			if g != nil && g.SealedCustody() {
				open = append(open, g.ID)
			}
			return nil
		}); err != nil {
			return 0, err
		}
		for _, id := range open {
			g, err := t.EvidenceGroup(id)
			if err != nil {
				return 0, err
			}
			if g == nil {
				return 0, ErrIntegrity
			}
			g.Closed = true
			if err := t.Delete(evidenceGroupOpen, g.Target+"\x00"+g.Kind); err != nil {
				return 0, err
			}
			if err := t.PutRaw(evidenceGroupSealing, g.ID, nil); err != nil {
				return 0, err
			}
			if err := t.scheduleEvidenceGroup(g, t.s.clock()); err != nil {
				return 0, err
			}
		}
	}
	p.Generation, p.RestoredAt = len(points)+1, t.s.clock()
	points = append(points, p)
	data, err := json.Marshal(points)
	if err != nil {
		return 0, err
	}
	t.OnCommit(func() { t.s.setLineage(points) })
	if err := t.invalidateArchiveSegmentCensus(); err != nil {
		return 0, err
	}
	return p.Generation, t.PutRaw(bucketMeta, metaRestorePoints, data)
}

func (s *Store) setLineage(points []RestorePoint) {
	lineage := make([]string, len(points))
	for i, p := range points {
		lineage[i] = p.RestoreID
	}
	s.lineage.Store(&lineage)
}

// RestoreGeneration is the catalog's current restore generation (0 for a
// catalog never restored).
func (s *Store) RestoreGeneration() int { return len(s.RestoreLineage()) }

// RestoreLineage lists the restore IDs of the catalog's restores, oldest
// first: the recovery history it continues (RestoreLineage()[g-1] began
// generation g).
func (s *Store) RestoreLineage() []string {
	if l := s.lineage.Load(); l != nil {
		return append([]string(nil), (*l)...)
	}
	return nil
}

// Incarnation identifies the catalog's current recovery history: the
// restore ID of its latest restore ("" for a catalog never restored).
func (s *Store) Incarnation() string {
	if l := s.lineage.Load(); l != nil && len(*l) > 0 {
		return (*l)[len(*l)-1]
	}
	return ""
}

// PayloadCheck is the result of verifying the local payloads a catalog
// snapshot requires (VerifyPayloads).
type PayloadCheck struct {
	// Required counts the snapshot's blob rows in state committed.
	Required int
	// Files and Catalog count the verified ones held as files and in the
	// catalog; Bytes is their plaintext size.
	Files, Catalog  int
	SharedEnvelopes int
	GroupEnvelopes  int
	SharedBodies    int
	Bytes           int64
	// Missing and Corrupt name failing payloads as "blob ID (evidence
	// ID part)", sorted, at most 64 each; MissingCount and CorruptCount
	// count all of them.
	Missing, Corrupt           []string
	MissingCount, CorruptCount int
}

// Err describes an incomplete check (nil when every payload verified).
func (c PayloadCheck) Err() error {
	if c.MissingCount == 0 && c.CorruptCount == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d required local payloads are missing and %d fail verification (missing: %s; failing: %s)",
		c.MissingCount, c.Required, c.CorruptCount, strings.Join(c.Missing, ", "), strings.Join(c.Corrupt, ", "))
}

// VerifyPayloads checks every local payload a catalog snapshot requires,
// as the snapshot itself records them: each blob row in state committed
// must have its sealed bytes, in the snapshot's catalog or as a file
// under blobDir (laid out as this store's blob directory), and they must
// authenticate under this store's key with the recorded size and keyed
// digest. Evicted and expired payloads are not required.
func (s *Store) VerifyPayloads(ctx context.Context, snap catalog.Backend, blobDir string) (PayloadCheck, error) {
	var c PayloadCheck
	checker := &Store{hasGroups: s.hasGroups, httpGroups: s.httpGroups, dir: filepath.Dir(blobDir), key: s.key, mac: s.mac, inst: s.inst, catalogID: s.catalogID, clock: s.clock}
	defer checker.sharedIndexes.close()
	note := func(list *[]string, n *int, id string, m blobMeta) {
		if *n++; len(*list) < 64 {
			*list = append(*list, fmt.Sprintf("%s (%s %s)", id, m.EvidenceID, m.Part))
		}
	}
	err := snap.View(ctx, func(tx catalog.Tx) error {
		// Through the store's own reader, so that the blob rows, bodies and
		// digests of exchanges held in HTTP evidence groups are verified
		// like any others. A scan of the ordinary relation alone would pass
		// over them and report a backup verified that was not.
		view := newTx(checker, tx)
		return view.ForEach(bucketBlobs, "", "", func(id string, raw []byte) error {
			var m blobMeta
			if err := json.Unmarshal(raw, &m); err != nil {
				return err
			}
			if m.State != "committed" {
				return nil
			}
			c.Required++
			digest := view.blobDigest(id)
			if view.err != nil {
				return view.err
			}
			var src io.Reader
			if m.Shared != nil {
				sealed, e := newTx(checker, tx).sharedBlobCipher(id, m)
				if e != nil {
					note(&c.Corrupt, &c.CorruptCount, id, m)
					return nil
				}
				src = bytes.NewReader(sealed)
			} else if m.Catalog {
				sealed := view.GetRaw(bucketBodies, id)
				if view.err != nil {
					return view.err
				}
				if sealed == nil {
					note(&c.Missing, &c.MissingCount, id, m)
					return nil
				}
				src = strings.NewReader(string(sealed))
			} else {
				f, err := os.Open(filepath.Join(blobDir, id[3:5], id+".ssb"))
				if errors.Is(err, fs.ErrNotExist) {
					note(&c.Missing, &c.MissingCount, id, m)
					return nil
				}
				if err != nil {
					return err
				}
				defer f.Close()
				src = f
			}
			n, sum, err := s.openSealed(src, blobContext(m.EvidenceID, m.Part))
			if err != nil || n != m.Size || digest == nil || s.MAC([]byte("blob-sha"), []byte(sum)) != string(digest) {
				note(&c.Corrupt, &c.CorruptCount, id, m)
				return nil
			}
			if m.Shared != nil {
				c.SharedBodies++
			} else if m.Catalog {
				c.Catalog++
			} else {
				c.Files++
			}
			c.Bytes += n
			return ctx.Err()
		})
	})
	if err == nil {
		err = snap.View(ctx, func(raw catalog.Tx) error {
			tx := newTx(checker, raw)
			return tx.ForEach(bucketRecords, "", "", func(k string, value []byte) error {
				var e recordEntry
				if err := tx.decodeRecordEntry(k, value, &e); err != nil {
					return err
				}
				if (e.Layout != layoutSharedEnvelope && e.Group == "") || e.ExpiredAt != nil || e.EvictedAt != nil {
					return nil
				}
				c.Required++
				sealed, readErr := tx.sealedEnvelope(&e)
				var plain []byte
				if readErr == nil {
					plain, readErr = seal.OpenBytes(s.key, envelopeContext(k), sealed, MaxEnvelopeBytes)
				}
				if readErr != nil || s.MAC([]byte("record"), plain) != e.DigestMAC {
					c.CorruptCount++
					if len(c.Corrupt) < 64 {
						c.Corrupt = append(c.Corrupt, k+" (shared envelope)")
					}
					return nil
				}
				if e.Group != "" {
					c.GroupEnvelopes++
				} else {
					c.SharedEnvelopes++
				}
				c.Bytes += int64(len(plain))
				return ctx.Err()
			})
		})
	}
	sort.Strings(c.Missing)
	sort.Strings(c.Corrupt)
	return c, err
}

// openSealed authenticates a sealed stream to its end and returns its
// plaintext size and SHA-256 (hex).
func (s *Store) openSealed(src io.Reader, context string) (int64, string, error) {
	r, err := seal.Open(src, s.key, context)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return n, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
