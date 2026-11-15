package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// ProducerBinding is the identity an authenticated producer principal may
// write: exactly one target and producer name in this installation.
type ProducerBinding struct {
	Principal string
	Target    string
	Producer  string
}

func (b ProducerBinding) key() string { return b.Target + "\x00" + b.Producer }

// MaxEnvelopeBytes bounds a decrypted record envelope (headers, URI, claims).
const MaxEnvelopeBytes = 4 << 20

type stagedBlob struct {
	BlobID   string    `json:"blob_id"`
	ShaMAC   string    `json:"sha_mac"`
	Size     int64     `json:"size"`
	StagedAt time.Time `json:"staged_at"`
}

type blobMeta struct {
	Shared       *sharedEnvelopeLocation `json:"shared,omitempty"`
	SharedTarget string                  `json:"shared_target,omitempty"`
	EvidenceID   string                  `json:"evidence_id"`
	Part         string                  `json:"part"`
	Size         int64                   `json:"size"`
	State        string                  `json:"state"` // staged | committed
	StagedAt     time.Time               `json:"staged_at"`
	CommittedAt  *time.Time              `json:"committed_at,omitempty"`
	// Catalog: the sealed bytes are in bucketBodies, not a file.
	Catalog bool `json:"catalog,omitempty"`
}

type committedBlob struct {
	Part   string `json:"part"`
	BlobID string `json:"blob_id"`
	Size   int64  `json:"size"`
}

// recordEntry is the catalog row for a committed record. It holds no
// plaintext request content and no plaintext body digests: the envelope
// (which contains both) is sealed.
type recordEntry struct {
	GroupOrdinal         uint64 `json:"group_ordinal,omitempty"`
	GroupMemberMAC       string `json:"group_member_mac,omitempty"`
	ArchiveEnvelopeBytes int64  `json:"archive_envelope_bytes,omitempty"`
	EvidenceID           string `json:"evidence_id"`
	OriginGroup          string `json:"origin_group,omitempty"`
	Group                string `json:"group,omitempty"`
	// GroupBlobs: the record's blob rows (metadata, catalog bytes, digest)
	// were admitted to its HTTP group with it.
	GroupBlobs     bool     `json:"group_blobs,omitempty"`
	GroupIndexKeys []string `json:"group_index_keys,omitempty"`
	// Format is the record's format when it is not a producer record
	// (E05: sensor records); empty for every E01-E04 record.
	Format         string                    `json:"format,omitempty"`
	Identity       contract.EvidenceIdentity `json:"identity"`
	Kind           string                    `json:"kind"`
	Target         string                    `json:"target"`
	ObservedAt     time.Time                 `json:"observed_at"`
	CompletedAt    time.Time                 `json:"completed_at"`
	SealedAt       time.Time                 `json:"sealed_at"`
	LocalDurableAt time.Time                 `json:"local_durable_at"`
	DigestMAC      string                    `json:"digest_mac"`
	// Envelope is the sealed envelope of a layoutEmbedded row (schema
	// 2); a layoutSplit row keeps it in bucketEnvelopes (layout.go).
	SharedEnvelope *sharedEnvelopeLocation `json:"shared_envelope,omitempty"`
	Envelope       []byte                  `json:"envelope,omitempty"`
	Layout         int                     `json:"layout,omitempty"`
	Blobs          []committedBlob         `json:"blobs"`
	JournalSeq     uint64                  `json:"journal_seq"`
	// EvictedAt is set when the local bytes were evicted after archival
	// (the envelope is then empty and the blob files are gone).
	EvictedAt *time.Time `json:"evicted_at,omitempty"`
	// ExpiredAt is set when retention expired the raw bytes, and
	// DerivedExpiredAt when it removed the projections (E03 SC-10).
	ExpiredAt        *time.Time `json:"expired_at,omitempty"`
	DerivedExpiredAt *time.Time `json:"derived_expired_at,omitempty"`
	ExpiryReason     string     `json:"expiry_reason,omitempty"`
}

var shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func stagedKey(evidenceID, part string) string { return evidenceID + "\x00" + part }

func epochKey(b ProducerBinding, epoch string) string { return b.key() + "\x00" + epoch }

func blobContext(evidenceID, part string) string { return "platform/" + evidenceID + "/" + part }

func envelopeContext(evidenceID string) string { return "platform/" + evidenceID + "/envelope" }

func (s *Store) blobPath(blobID string) string {
	shard := blobID[3:5]
	return filepath.Join(s.dir, "blobs", shard, blobID+".ssb")
}

// RegisterEpoch records a producer epoch. Registering an existing epoch is
// idempotent; a new epoch becomes current.
func (s *Store) RegisterEpoch(b ProducerBinding, epoch string) (contract.ProducerEpoch, error) {
	if !contract.ValidEpoch(epoch) {
		return contract.ProducerEpoch{}, contract.Errorf(contract.ErrInvalidRequest, "invalid epoch")
	}
	var out contract.ProducerEpoch
	err := s.UpdateLane(catalog.LaneIngest, func(tx *Tx) error {
		// An epoch registered before (settled or not) is returned as it
		// is: its history is never begun again.
		var existing epochEntry
		if found, err := tx.Get(bucketEpochs, epochKey(b, epoch), &existing); err != nil || found {
			out = existing.public()
			return err
		}
		ordinal := 0
		err := tx.ForEach(bucketEpochs, b.key()+"\x00", "", func(k string, raw []byte) error {
			var e epochEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			if e.Ordinal > ordinal {
				ordinal = e.Ordinal
			}
			if e.Current {
				e.Current = false
				return tx.Put(bucketEpochs, k, e)
			}
			return nil
		})
		if err != nil {
			return err
		}
		out = contract.ProducerEpoch{Producer: b.Producer, Target: b.Target, Epoch: epoch, Ordinal: ordinal + 1, RegisteredAt: s.clock(), Current: true}
		return tx.Put(bucketEpochs, epochKey(b, epoch), epochEntry{ProducerEpoch: out, MetadataVersion: 5})
	})
	return out, err
}

// ProducerState lists the producer's epochs with committed sequence stats.
func (s *Store) ProducerState(b ProducerBinding) (contract.ProducerState, error) {
	state := contract.ProducerState{SettlementFormats: []string{contract.FormatProducerSettlement, contract.FormatProducerSettlementV2}, Producer: b.Producer, Target: b.Target, Epochs: []contract.ProducerEpoch{}, RestoreIncarnation: s.Incarnation()}
	err := s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		state.Epochs = state.Epochs[:0]
		return tx.ForEach(bucketEpochs, b.key()+"\x00", "", func(_ string, raw []byte) error {
			var e epochEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			state.Epochs = append(state.Epochs, e.public())
			return nil
		})
	})
	return state, err
}

func (s *Store) identity(b ProducerBinding, epoch string, seq uint64) (contract.EvidenceIdentity, error) {
	id := contract.EvidenceIdentity{Installation: s.inst, Target: b.Target, Producer: b.Producer, Epoch: epoch, Sequence: seq}
	if err := id.Validate(); err != nil {
		return id, contract.Errorf(contract.ErrInvalidRequest, "%s", err.Error())
	}
	return id, nil
}

// StageBlob streams one body into a sealed staging blob bound to its
// evidence identity and part. The plaintext digest must equal expectedSHA.
// Re-uploading identical content is idempotent; different content for the
// same identity and part is an identity_conflict.
func (s *Store) StageBlob(b ProducerBinding, epoch string, seq uint64, part, expectedSHA string, body io.Reader) (contract.BlobReceipt, error) {
	finish, opErr := s.operation()
	if opErr != nil {
		return contract.BlobReceipt{}, opErr
	}
	defer finish()
	if !contract.ValidPart(part) {
		return contract.BlobReceipt{}, contract.Errorf(contract.ErrInvalidRequest, "unknown blob part")
	}
	if !shaRE.MatchString(expectedSHA) {
		return contract.BlobReceipt{}, contract.Errorf(contract.ErrInvalidRequest, "Sentry-Content-SHA256 must be 64 lowercase hex digits")
	}
	identity, err := s.identity(b, epoch, seq)
	if err != nil {
		return contract.BlobReceipt{}, err
	}
	evidenceID := identity.EvidenceID()
	shaMAC := s.MAC([]byte("blob-sha"), []byte(expectedSHA))
	if receipt, done, err := s.existingBlob(b, epoch, evidenceID, part, expectedSHA, shaMAC); done || err != nil {
		return receipt, err
	}

	blobID := contract.NewID("bl")
	defer s.leases.inFlight(blobID)()
	tmp := filepath.Join(s.dir, "blobs", "staging", blobID+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return contract.BlobReceipt{}, err
	}
	cleanup := func() { f.Close(); os.Remove(tmp) }
	w, err := seal.NewWriter(f, s.key, blobContext(evidenceID, part))
	if err != nil {
		cleanup()
		return contract.BlobReceipt{}, err
	}
	if _, err := io.Copy(w, body); err != nil {
		cleanup()
		return contract.BlobReceipt{}, contract.Errorf(contract.ErrInvalidRequest, "blob upload interrupted")
	}
	if err := w.Close(); err != nil {
		cleanup()
		return contract.BlobReceipt{}, err
	}
	if subtle.ConstantTimeCompare([]byte(w.Digest()), []byte(expectedSHA)) != 1 {
		cleanup()
		return contract.BlobReceipt{}, contract.Errorf(contract.ErrInvalidRequest, "uploaded bytes do not match Sentry-Content-SHA256").WithDetail("reason", "digest_mismatch")
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return contract.BlobReceipt{}, err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return contract.BlobReceipt{}, err
	}
	if s.faults != nil && s.faults.AfterBlobSync != nil {
		if err := s.faults.AfterBlobSync(); err != nil {
			os.Remove(tmp)
			return contract.BlobReceipt{}, err
		}
	}
	final := s.blobPath(blobID)
	created, err := placeBlob(tmp, final)
	if err != nil {
		os.Remove(tmp)
		return contract.BlobReceipt{}, err
	}
	if err := syncDir(filepath.Dir(final)); err != nil {
		return contract.BlobReceipt{}, err
	}
	if created {
		if err := syncDir(filepath.Dir(filepath.Dir(final))); err != nil {
			return contract.BlobReceipt{}, err
		}
	}
	if s.faults != nil && s.faults.AfterBlobRename != nil {
		if err := s.faults.AfterBlobRename(); err != nil {
			return contract.BlobReceipt{}, err
		}
	}
	size := w.Size()
	receipt := contract.BlobReceipt{BlobID: blobID, Part: part, SHA256: expectedSHA, Size: size}
	var raced *contract.BlobReceipt
	err = s.UpdateGroupedLane(catalog.LaneIngest, func(tx *Tx) error {
		var err error
		raced, err = tx.stageRow(evidenceID, part, expectedSHA, shaMAC, blobID, size, false)
		return err
	})
	if err != nil || raced != nil {
		os.Remove(final)
		if raced != nil {
			return *raced, nil
		}
		return contract.BlobReceipt{}, err
	}
	return receipt, nil
}

// stageRow records a synced blob file as staged for evidenceID/part. If the
// same content is already staged (a concurrent upload won), it returns that
// receipt and the caller removes its own file.
func (t *Tx) stageRow(evidenceID, part, sha, shaMAC, blobID string, size int64, catalog bool) (*contract.BlobReceipt, error) {
	var existing stagedBlob
	if found, err := t.Get(bucketStaged, stagedKey(evidenceID, part), &existing); err != nil {
		return nil, err
	} else if found {
		if existing.ShaMAC != shaMAC {
			return nil, contract.Errorf(contract.ErrIdentityConflict, "different content was already staged for this identity and part")
		}
		return &contract.BlobReceipt{BlobID: existing.BlobID, Part: part, SHA256: sha, Size: existing.Size, Existing: true}, nil
	}
	if t.GetRaw(bucketRecords, evidenceID) != nil {
		return nil, contract.Errorf(contract.ErrIdentityConflict, "record already committed for this identity")
	}
	now := t.s.clock()
	if err := t.Put(bucketStaged, stagedKey(evidenceID, part), stagedBlob{BlobID: blobID, ShaMAC: shaMAC, Size: size, StagedAt: now}); err != nil {
		return nil, err
	}
	// A staged blob has a fresh random ID and is an ordinary row: written as
	// one, without asking every group whether it already holds that ID. A
	// grouped exchange re-homes the rows its own transaction staged.
	return nil, t.PutLegacy(bucketBlobs, blobID, blobMeta{EvidenceID: evidenceID, Part: part, Size: size, State: "staged", StagedAt: now, Catalog: catalog})
}

func (s *Store) existingBlob(b ProducerBinding, epoch, evidenceID, part, sha, shaMAC string) (contract.BlobReceipt, bool, error) {
	var receipt contract.BlobReceipt
	done := false
	err := s.View(func(tx *Tx) error {
		var err error
		receipt, done, err = tx.existingBlob(b, epoch, evidenceID, part, sha, shaMAC)
		return err
	})
	return receipt, done, err
}

// existingBlob is Store.existingBlob in tx.
func (tx *Tx) existingBlob(b ProducerBinding, epoch, evidenceID, part, sha, shaMAC string) (contract.BlobReceipt, bool, error) {
	if tx.GetRaw(bucketEpochs, epochKey(b, epoch)) == nil {
		return contract.BlobReceipt{}, false, contract.Errorf(contract.ErrConflict, "epoch is not registered for this producer").WithDetail("reason", "epoch_unregistered")
	}
	var staged stagedBlob
	if found, err := tx.Get(bucketStaged, stagedKey(evidenceID, part), &staged); err != nil {
		return contract.BlobReceipt{}, false, err
	} else if found {
		if staged.ShaMAC != shaMAC {
			return contract.BlobReceipt{}, false, contract.Errorf(contract.ErrIdentityConflict, "different content was already staged for this identity and part")
		}
		return contract.BlobReceipt{BlobID: staged.BlobID, Part: part, SHA256: sha, Size: staged.Size, Existing: true}, true, nil
	}
	var rec recordEntry
	if found, err := tx.readRecordEntry(evidenceID, &rec); err != nil {
		return contract.BlobReceipt{}, false, err
	} else if found {
		for _, cb := range rec.Blobs {
			if cb.Part == part && string(tx.blobDigest(cb.BlobID)) == shaMAC {
				return contract.BlobReceipt{BlobID: cb.BlobID, Part: part, SHA256: sha, Size: cb.Size, Existing: true}, true, nil
			}
		}
		return contract.BlobReceipt{}, false, contract.Errorf(contract.ErrIdentityConflict, "record already committed for this identity with different content")
	}
	return contract.BlobReceipt{}, false, nil
}

// Projector derives the safe projected observation (and any derived rows such
// as features) inside the committing transaction.
type Projector func(tx *Tx, rec *contract.ProducerRecord, evidenceID string) (contract.Observation, error)

// CommitRecord atomically publishes a sealed producer record: it binds every
// referenced staged blob, seals the envelope, stores the projection, appends
// the journal event and updates producer statistics in one transaction.
// Committing an identical record again returns the original receipt with
// duplicate=true; different content for the same identity is rejected.
func (s *Store) CommitRecord(b ProducerBinding, rec *contract.ProducerRecord, project Projector) (contract.RecordReceipt, error) {
	res, err := s.CommitRecords(b, []*contract.ProducerRecord{rec}, project)
	if err != nil {
		return contract.RecordReceipt{}, err
	}
	return res[0].Receipt, res[0].Err
}

// CommitResult is one record's outcome in CommitRecords: a durable receipt
// or the contract error that rejected it.
type CommitResult struct {
	Receipt contract.RecordReceipt
	Err     error
}

// CommitRecords commits records in order within one catalog transaction
// (group-committed with concurrent callers). Each record runs under its own
// savepoint: a record rejected with a contract error (identity conflict,
// transaction order, unregistered epoch, missing blob) rolls back only its
// own writes and is reported in its result; any other failure fails the
// whole call and commits nothing. The results are returned only after the
// transaction is durable.
// prepared is a record of a batch ready to commit (or its error).
type prepared struct {
	evidenceID, digestMAC string
	canonical             []byte
	envelope              []byte
	shared                *preparedSharedSlot
	err                   error
}

func (s *Store) CommitRecords(b ProducerBinding, recs []*contract.ProducerRecord, project Projector) ([]CommitResult, error) {
	return s.commitRecords(b, recs, project, nil)
}

func (s *Store) commitRecords(b ProducerBinding, recs []*contract.ProducerRecord, project Projector, inline *preparedInlineBatch) ([]CommitResult, error) {
	finish, opErr := s.operation()
	if opErr != nil {
		return nil, opErr
	}
	defer finish()
	preps := make([]prepared, len(recs))
	for i, rec := range recs {
		switch {
		case rec.Identity.Installation != s.inst:
			preps[i].err = contract.Errorf(contract.ErrTargetOutOfScope, "record names a different installation")
		case rec.Identity.Target != b.Target || rec.Identity.Producer != b.Producer:
			preps[i].err = contract.Errorf(contract.ErrTargetOutOfScope, "producer credential is not bound to this target/producer")
		default:
			canonical, err := json.Marshal(rec)
			if err != nil {
				return nil, err
			}
			preps[i] = prepared{evidenceID: rec.Identity.EvidenceID(), canonical: canonical, digestMAC: s.MAC([]byte("record"), canonical)}
		}
	}
	if s.sharedPayloads {
		values := make([]*prepared, len(preps))
		for i := range preps {
			values[i] = &preps[i]
			if preps[i].err != nil {
				continue
			}
			sealed, err := seal.SealBytes(s.key, envelopeContext(preps[i].evidenceID), preps[i].canonical)
			if err != nil {
				return nil, err
			}
			preps[i].envelope = sealed
		}
		files, err := s.attachSharedEnvelopes(b.Target, values)
		if err != nil {
			return nil, err
		}
		defer func() {
			for _, file := range files {
				file.release()
			}
		}()
	}
	results := make([]CommitResult, len(recs))
	err := s.UpdateGroupedLane(catalog.LaneIngest, func(tx *Tx) error {
		tx.prefetchCommit(recs, preps)
		var stageErrors map[int]error
		if inline != nil {
			var err error
			stageErrors, err = inline.stage(tx)
			if err != nil {
				return err
			}
		}
		for i, rec := range recs {
			results[i] = CommitResult{}
			if err := stageErrors[i]; err != nil {
				results[i].Err = err
				continue
			}
			if preps[i].err != nil {
				results[i].Err = preps[i].err
				continue
			}
			sp := tx.Savepoint()
			receipt, err := tx.commitRecord(b, rec, project, preps[i].evidenceID, preps[i].canonical, preps[i].digestMAC, preps[i].shared)
			if err != nil {
				var apiErr *contract.APIError
				if errors.As(err, &apiErr) && tx.err == nil && !retryableJournalError(err) {
					tx.RollbackTo(sp)
					results[i].Err = err
					continue
				}
				return err
			}
			results[i].Receipt = receipt
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if s.faults != nil && s.faults.AfterRecordCommit != nil {
		for _, r := range results {
			if r.Err == nil && !r.Receipt.Duplicate {
				s.faults.AfterRecordCommit()
			}
		}
	}
	return results, nil
}

// AddPrefetcher registers fn to read, at the start of a record batch's
// transaction, the rows a projection will read for the batch's evidence
// IDs (Tx.Prefetch). Register before records are committed.
func (s *Store) AddPrefetcher(fn func(tx *Tx, evidenceIDs []string)) {
	s.prefetchers = append(s.prefetchers, fn)
}

// AddTargetPrefetcher registers fn to read, at the start of a record
// batch's transaction, the rows a projection reads per target for the
// batch's targets. Register before records are committed.
func (s *Store) AddTargetPrefetcher(fn func(tx *Tx, targets []string)) {
	s.targetPrefetchers = append(s.targetPrefetchers, fn)
}

// prefetchCommit reads the rows committing the batch will read, a few
// round trips for the whole batch instead of several per record where the
// backend reads in batches (PostgreSQL); elsewhere it does nothing.
func (t *Tx) prefetchCommit(recs []*contract.ProducerRecord, preps []prepared) {
	if _, ok := t.btx.(catalog.BatchReader); !ok {
		return
	}
	var ids, staged, txs, targets []string
	for i, rec := range recs {
		if preps[i].err != nil {
			continue
		}
		ids = append(ids, preps[i].evidenceID)
		if !slices.Contains(targets, rec.Identity.Target) {
			targets = append(targets, rec.Identity.Target)
		}
		for _, p := range []string{contract.PartRequestBody, contract.PartResponseBody, contract.PartUpgradeClient, contract.PartUpgradeServer} {
			staged = append(staged, stagedKey(preps[i].evidenceID, p))
		}
		if rec.HTTP != nil && rec.HTTP.RequestID != "" {
			txs = append(txs, txKey(rec.Identity.Target, rec.HTTP.RequestID))
		}
	}
	t.Prefetch(bucketRecords, ids)
	t.Prefetch(bucketStaged, staged)
	t.Prefetch(bucketTransactions, txs)
	var blobs []string
	for _, k := range staged {
		var sb stagedBlob
		if raw := t.reads[bucketStaged][k]; raw != nil && json.Unmarshal(raw, &sb) == nil {
			blobs = append(blobs, sb.BlobID)
		}
	}
	t.Prefetch(bucketBlobs, blobs)
	// The bodies the catalog holds, which projection reads to derive
	// features (KS-19 Q-01: one backend round trip per record otherwise).
	t.Prefetch(bucketBodies, blobs)
	for _, fn := range t.s.prefetchers {
		fn(t, ids)
	}
	for _, fn := range t.s.targetPrefetchers {
		fn(t, targets)
	}
}

// commitRecord publishes one record inside tx (see CommitRecords).
func (t *Tx) commitRecord(b ProducerBinding, rec *contract.ProducerRecord, project Projector, evidenceID string, canonical []byte, digestMAC string, shared ...*preparedSharedSlot) (contract.RecordReceipt, error) {
	s, tx := t.s, t
	var receipt contract.RecordReceipt
	err := func() error {
		var epoch epochEntry
		if found, err := tx.Get(bucketEpochs, epochKey(b, rec.Identity.Epoch), &epoch); err != nil {
			return err
		} else if !found {
			return contract.Errorf(contract.ErrConflict, "epoch is not registered for this producer").WithDetail("reason", "epoch_unregistered")
		}
		var existing recordEntry
		if found, err := tx.readRecordEntry(evidenceID, &existing); err != nil {
			return err
		} else if !found && epoch.Replay.fences(rec.Identity.Sequence) {
			return epoch.Replay.belowFloor(s.Incarnation())
		} else if found {
			if existing.DigestMAC != digestMAC {
				return contract.Errorf(contract.ErrIdentityConflict, "a different record was already committed for this identity")
			}
			archive := contract.ArchiveLocalOnly
			if obs, found, err := tx.Observation(evidenceID); err == nil && found && obs.Durability.Archive != "" {
				archive = obs.Durability.Archive
			}
			receipt = contract.RecordReceipt{EvidenceID: evidenceID, JournalSeq: existing.JournalSeq, LocalDurableAt: existing.LocalDurableAt, Archive: archive, Duplicate: true, Domain: s.DurabilityDomain()}
			return nil
		}
		if err := tx.checkJournalAdmission(0); err != nil {
			return err
		}
		referenced := map[string]bool{}
		var blobs []committedBlob
		for _, ref := range rec.Blobs {
			referenced[ref.Part] = true
			var staged stagedBlob
			found, err := tx.Get(bucketStaged, stagedKey(evidenceID, ref.Part), &staged)
			if err != nil {
				return err
			}
			if !found || staged.ShaMAC != s.MAC([]byte("blob-sha"), []byte(ref.SHA256)) || staged.Size != ref.Size {
				return contract.Errorf(contract.ErrConflict, "blob %s is not staged with the referenced digest and size", ref.Part).WithDetail("reason", "blob_not_staged")
			}
			blobs = append(blobs, committedBlob{Part: ref.Part, BlobID: staged.BlobID, Size: staged.Size})
		}
		for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody, contract.PartUpgradeClient, contract.PartUpgradeServer} {
			if !referenced[part] && tx.GetRaw(bucketStaged, stagedKey(evidenceID, part)) != nil {
				return contract.Errorf(contract.ErrConflict, "staged blob %s is not referenced by the record", part).WithDetail("reason", "unreferenced_staged_blob")
			}
		}
		var group *EvidenceGroup
		// Bodies go with the exchange only when they were staged in this
		// same transaction as catalog bytes. A body staged earlier, or held
		// as a file, keeps the whole record on the ordinary path.
		grouped := tx.groupedHTTPRecord(rec, len(shared) > 0 && shared[0] != nil) && tx.blobsStagedHere(blobs)
		if grouped && rec.HTTP != nil && rec.HTTP.RequestID != "" {
			// A request ID that already has a transaction row (an open
			// stage published earlier) keeps that transaction, and with it
			// this record, on the ordinary path: one transaction never
			// spans the two layouts.
			existing, err := tx.Transaction(rec.Identity.Target, rec.HTTP.RequestID)
			if err != nil {
				return err
			}
			grouped = existing == nil
		}
		if grouped {
			g, restore, err := tx.beginHTTPGroup(rec, evidenceID)
			if errors.Is(err, errHTTPGroupsFull) {
				grouped = false
				tx.OnCommit(func() { s.groupedHTTPFullRecords.Add(1) })
			} else if err != nil {
				return err
			}
			defer restore()
			group = g
		}
		if grouped {
			if err := tx.moveStagedBlobsToGroup(group, blobs); err != nil {
				return err
			}
		}
		var envelope []byte
		var err error
		if len(shared) == 0 || shared[0] == nil {
			envelope, err = seal.SealBytes(s.key, envelopeContext(evidenceID), canonical)
			if err != nil {
				return err
			}
		}
		now := s.clock()
		obs, err := project(tx, rec, evidenceID)
		if err != nil {
			return err
		}
		txEntry, err := tx.applyTransaction(b, rec, evidenceID, now, obs.Source)
		if err != nil {
			return err
		}
		if rec.Kind == contract.KindStreamSegment && txEntry != nil {
			// A segment carries no identity of its own; it projects its
			// transaction's source.
			obs.Source = txEntry.Source
		}
		eventType := contract.EventObservationRecorded
		if rec.Kind == contract.KindCaptureGap {
			eventType = contract.EventCaptureGap
		}
		ev := contract.ObservationEventData{EvidenceID: evidenceID, Kind: rec.Kind, ObservedAt: rec.ObservedAt, LocalDurableAt: now, Probe: obs.Probe, Completeness: rec.Completeness.Status}
		switch {
		case rec.HTTP != nil:
			ev.RequestID, ev.Stage = rec.HTTP.RequestID, rec.Stage()
		case rec.Segment != nil:
			ev.RequestID = rec.Segment.RequestID
		}
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		event, err := tx.AppendEvent(contract.Event{Type: eventType, Target: rec.Identity.Target, Subject: contract.Subject{Kind: "observation", ID: evidenceID}, Data: data})
		if err != nil {
			return err
		}
		obs.Format = contract.FormatObservation
		obs.EvidenceID = evidenceID
		obs.Identity = rec.Identity
		obs.Kind = rec.Kind
		obs.Target = rec.Identity.Target
		obs.ObservedAt = rec.ObservedAt
		obs.CompletedAt = rec.CompletedAt
		obs.Completeness = rec.Completeness
		obs.CapturePolicy = rec.CapturePolicy
		// A projection extender (the archive) may have set the record's
		// initial archive state; without one it is local_only.
		archive := obs.Durability.Archive
		if archive == "" {
			archive = contract.ArchiveLocalOnly
		}
		obs.Durability = contract.Durability{State: contract.DurabilityLocalDurable, Archive: archive, ProducerSealed: rec.SealedAt, LocalDurable: &now}
		obs.JournalSeq = event.Sequence
		if err := tx.Put(bucketObservations, evidenceID, obs); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketObsTime, rec.Identity.Target+"\x00"+TimeKey(rec.ObservedAt)+"\x00"+evidenceID, nil); err != nil {
			return err
		}
		entry := recordEntry{
			EvidenceID: evidenceID, Identity: rec.Identity, Kind: rec.Kind, Target: rec.Identity.Target,
			ObservedAt: rec.ObservedAt, CompletedAt: rec.CompletedAt, SealedAt: rec.SealedAt, LocalDurableAt: now,
			DigestMAC: digestMAC, Blobs: blobs, JournalSeq: event.Sequence,
		}
		if group != nil {
			if err := tx.putHTTPTombstone(evidenceID, rec.Kind, rec.ObservedAt); err != nil {
				return err
			}
			entry.Group = group.ID
			entry.GroupBlobs = len(blobs) > 0
			if group.SealedCustody() {
				// The authenticated admission header of a sealed-custody
				// member, as for a sensor record. Its archive size is the
				// envelope and every body it carries.
				entry.GroupOrdinal = group.Count + 1
				entry.ArchiveEnvelopeBytes = int64(len(canonical))
				for _, cb := range blobs {
					entry.ArchiveEnvelopeBytes += cb.Size
				}
				entry.GroupMemberMAC = tx.memberAdmissionMAC(group, &entry)
			}
		}
		if len(shared) > 0 && shared[0] != nil {
			if err := tx.putSharedRecord(entry, shared[0]); err != nil {
				return err
			}
		} else if err := tx.putRecord(entry, envelope); err != nil {
			return err
		}
		for _, cb := range blobs {
			if err := tx.Delete(bucketStaged, stagedKey(evidenceID, cb.Part)); err != nil {
				return err
			}
			var meta blobMeta
			if _, err := tx.Get(bucketBlobs, cb.BlobID, &meta); err != nil {
				return err
			}
			meta.State = "committed"
			meta.CommittedAt = &now
			if err := tx.Put(bucketBlobs, cb.BlobID, meta); err != nil {
				return err
			}
			for _, ref := range rec.Blobs {
				if ref.Part == cb.Part {
					if err := tx.putBlobDigest(group != nil, cb.BlobID, []byte(s.MAC([]byte("blob-sha"), []byte(ref.SHA256)))); err != nil {
						return err
					}
				}
			}
		}
		epoch.markMetadata()
		if rec.Identity.Sequence > epoch.LastSequence {
			epoch.LastSequence = rec.Identity.Sequence
		}
		epoch.CommittedCount++
		epoch.LastCommitAt = &now
		if err := tx.Put(bucketEpochs, epochKey(b, rec.Identity.Epoch), epoch); err != nil {
			return err
		}
		if err := tx.finishEvidenceGroup(group, rec.Identity, event.Sequence, len(envelope)); err != nil {
			return err
		}
		if s.faults != nil && s.faults.BeforeRecordCommit != nil {
			if err := s.faults.BeforeRecordCommit(); err != nil {
				return err
			}
		}
		eligible, taken := groupedHTTPEligibleShape(rec), group != nil
		tx.OnCommit(func() {
			s.producerRecords.Add(1)
			if eligible {
				s.groupedEligibleRecords.Add(1)
			}
			if taken {
				s.groupedHTTPRecords.Add(1)
			}
		})
		receipt = contract.RecordReceipt{EvidenceID: evidenceID, JournalSeq: event.Sequence, LocalDurableAt: now, Archive: archive, Domain: s.DurabilityDomain()}
		return nil
	}()
	return receipt, err
}

// DurabilityDomain names what makes a committed record durable: the catalog
// backend and the platform host's blob files (a database commit does not
// replicate them).
func (s *Store) DurabilityDomain() string {
	return "catalog=" + s.db.Describe().Kind + ";blobs=platform-host"
}

// ErrIntegrity wraps any authentication/digest failure of stored evidence.
var ErrIntegrity = errors.New("stored evidence failed integrity verification")

// RecordMeta is non-sensitive catalog metadata about a record.
type RecordMeta struct {
	// Source is where the envelope was read from (local or archive).
	Source         string
	EvidenceID     string
	Target         string
	Kind           string
	ObservedAt     time.Time
	LocalDurableAt time.Time
	JournalSeq     uint64
	Parts          []string
}

// Observation returns the stored projection.
func (t *Tx) Observation(evidenceID string) (contract.Observation, bool, error) {
	var obs contract.Observation
	found, err := t.Get(bucketObservations, evidenceID, &obs)
	if err != nil || !found || !t.s.httpGroups || !t.s.structuralCustody.Load() {
		return obs, found, err
	}
	// A member of a sealed-custody group has no custody row that rewrites
	// its projection: its archive state is what the group's authenticated
	// coverage says now, as for a sensor record. A projection read from the
	// ordinary relation (an ordinary record, or an exchange copied out of
	// its group) carries its own state, maintained with its custody row.
	if where := t.groupLocation(bucketObservations, evidenceID); !strings.HasPrefix(where, "eg_") {
		return obs, true, t.err
	}
	c, handled, err := t.ResolveNativeCustody(evidenceID)
	if err != nil {
		return obs, false, err
	}
	if handled && c != nil && !c.Ordinary {
		obs.Durability.Archive = c.State
	}
	return obs, true, nil
}

// Observation returns the stored projection of a committed record.
func (s *Store) Observation(evidenceID string) (obs contract.Observation, found bool, err error) {
	err = s.View(func(tx *Tx) error {
		obs, found, err = tx.Observation(evidenceID)
		return err
	})
	return obs, found, err
}

// RawRecord decrypts and authenticates a committed record envelope.
func (t *Tx) RawRecord(evidenceID string) (*contract.ProducerRecord, RecordMeta, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	if err != nil {
		return nil, RecordMeta{}, err
	}
	if !found {
		return nil, RecordMeta{}, os.ErrNotExist
	}
	if entry.ExpiredAt != nil {
		return nil, RecordMeta{}, ErrExpired
	}
	if entry.Format != "" {
		return nil, RecordMeta{}, ErrSensorRecord
	}
	if entry.EvictedAt != nil {
		return nil, RecordMeta{}, ErrEvicted
	}
	sealed, err := t.sealedEnvelope(&entry)
	if err != nil {
		return nil, RecordMeta{}, err
	}
	plain, err := seal.OpenBytes(t.s.key, envelopeContext(evidenceID), sealed, MaxEnvelopeBytes)
	if err != nil {
		return nil, RecordMeta{}, fmt.Errorf("%w: envelope: %v", ErrIntegrity, err)
	}
	if t.s.MAC([]byte("record"), plain) != entry.DigestMAC {
		return nil, RecordMeta{}, fmt.Errorf("%w: envelope digest mismatch", ErrIntegrity)
	}
	var rec contract.ProducerRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return nil, RecordMeta{}, fmt.Errorf("%w: envelope decode", ErrIntegrity)
	}
	if rec.Identity.EvidenceID() != evidenceID {
		return nil, RecordMeta{}, fmt.Errorf("%w: identity mismatch", ErrIntegrity)
	}
	meta := RecordMeta{EvidenceID: evidenceID, Target: entry.Target, Kind: entry.Kind, ObservedAt: entry.ObservedAt, LocalDurableAt: entry.LocalDurableAt, JournalSeq: entry.JournalSeq}
	for _, b := range entry.Blobs {
		meta.Parts = append(meta.Parts, b.Part)
	}
	return &rec, meta, nil
}

// RecordEnvelope returns the verified plaintext envelope of a committed
// record: the exact canonical bytes committed (its digest MAC is checked).
func (t *Tx) RecordEnvelope(evidenceID string) ([]byte, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, os.ErrNotExist
	}
	if entry.ExpiredAt != nil {
		return nil, ErrExpired
	}
	if entry.EvictedAt != nil {
		return nil, ErrEvicted
	}
	sealed, err := t.sealedEnvelope(&entry)
	if err != nil {
		return nil, err
	}
	plain, err := seal.OpenBytes(t.s.key, envelopeContext(evidenceID), sealed, MaxEnvelopeBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: envelope: %v", ErrIntegrity, err)
	}
	if t.s.MAC([]byte("record"), plain) != entry.DigestMAC {
		return nil, fmt.Errorf("%w: envelope digest mismatch", ErrIntegrity)
	}
	return plain, nil
}

// RecordIdentity returns a committed record's evidence identity and
// format from its catalog row (any format).
func (t *Tx) RecordIdentity(evidenceID string) (contract.EvidenceIdentity, string, bool, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	return entry.Identity, entry.Format, found, err
}

// RecordDigestMAC is the keyed digest of a committed record's envelope.
func (t *Tx) RecordDigestMAC(evidenceID string) (string, bool, error) {
	var entry recordEntry
	found, err := t.readRecordEntry(evidenceID, &entry)
	return entry.DigestMAC, found, err
}

// PrefetchArchiveState loads the record type and both projected-state formats
// for one bounded chunk in the committing transaction's snapshot. It does not
// decrypt payloads or fetch separately stored envelopes/bodies; legacy embedded
// envelopes may still be present in the record metadata rows.
func (t *Tx) PrefetchArchiveState(evidenceIDs []string) {
	t.Prefetch(bucketRecords, evidenceIDs)
	t.Prefetch(bucketObservations, evidenceIDs)
	t.Prefetch(bucketSensorObs, evidenceIDs)
}

// SetArchiveState updates a committed record's projected archive state
// (an HTTP observation or, E05, a sensor observation).
func (t *Tx) SetArchiveState(evidenceID, state string) error {
	obs, found, err := t.Observation(evidenceID)
	if err != nil {
		return err
	}
	if !found {
		return t.reflectSensorArchiveState(evidenceID, state)
	}
	obs.Durability.Archive = state
	return t.Put(bucketObservations, evidenceID, obs)
}

// RawRecord is the non-transactional form of Tx.RawRecord. An evicted
// record is read from the archive (outside any transaction) and verified
// against the catalog's digest MAC; meta.Source says which.
func (s *Store) RawRecord(evidenceID string) (rec *contract.ProducerRecord, meta RecordMeta, err error) {
	var entry recordEntry
	err = s.View(func(tx *Tx) error {
		rec, meta, err = tx.RawRecord(evidenceID)
		if errors.Is(err, ErrEvicted) {
			_, err = tx.readRecordEntry(evidenceID, &entry)
			if err == nil {
				err = ErrEvicted
			}
		}
		return err
	})
	if err == nil {
		meta.Source = SourceLocal
		return rec, meta, nil
	}
	if errors.Is(err, ErrEvicted) {
		rec, err = s.coldRecord(entry)
	}
	if err != nil {
		if !fallbackToPreserved(err) {
			return nil, RecordMeta{}, err
		}
		prec, _, perr := s.preservedRecord(evidenceID)
		if perr != nil {
			return nil, RecordMeta{}, err
		}
		meta = RecordMeta{EvidenceID: evidenceID, Target: prec.Identity.Target, Kind: prec.Kind, ObservedAt: prec.ObservedAt, Source: SourcePreserved}
		for _, b := range prec.Blobs {
			meta.Parts = append(meta.Parts, b.Part)
		}
		return prec, meta, nil
	}
	meta = RecordMeta{EvidenceID: evidenceID, Target: entry.Target, Kind: entry.Kind, ObservedAt: entry.ObservedAt, LocalDurableAt: entry.LocalDurableAt, JournalSeq: entry.JournalSeq, Source: SourceArchive}
	for _, b := range entry.Blobs {
		meta.Parts = append(meta.Parts, b.Part)
	}
	return rec, meta, nil
}

// BodyReader streams a decrypted blob and verifies its digest and size at
// EOF. Read returns ErrIntegrity instead of io.EOF if verification fails, so
// callers can abort rather than present unverified bytes as complete.
type BodyReader struct {
	f        *os.File
	release  func()
	r        *seal.Reader
	sha      string
	size     int64
	Size     int64
	verified bool
	// Source is where the bytes come from (local or archive).
	Source string
	// cold reads (archive): the stream, its own digest and count.
	cold      io.ReadCloser
	coldHash  hash.Hash
	coldCount int64
}

func (b *BodyReader) Read(p []byte) (int, error) {
	if b.cold != nil {
		n, err := b.cold.Read(p)
		b.coldHash.Write(p[:n])
		b.coldCount += int64(n)
		if err == io.EOF {
			if b.coldCount != b.size || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(b.coldHash.Sum(nil))), []byte(b.sha)) != 1 {
				return n, fmt.Errorf("%w: archived body digest mismatch", ErrIntegrity)
			}
			b.verified = true
		}
		return n, err
	}
	n, err := b.r.Read(p)
	if err == io.EOF {
		if b.r.Size() != b.size || subtle.ConstantTimeCompare([]byte(b.r.Digest()), []byte(b.sha)) != 1 {
			return n, fmt.Errorf("%w: body digest mismatch", ErrIntegrity)
		}
		b.verified = true
		return n, io.EOF
	}
	if err != nil {
		return n, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	return n, nil
}

// Verified reports whether the full body was read and verified.
func (b *BodyReader) Verified() bool { return b.verified }

// Close releases the file and its reader lease.
func (b *BodyReader) Close() error {
	if b.release != nil {
		b.release()
	}
	if b.cold != nil {
		return b.cold.Close()
	}
	if b.f == nil {
		return nil // a body stored in the catalog
	}
	return b.f.Close()
}

// catalogBody returns a blob's sealed bytes when the catalog holds them
// (nil for a blob file).
func (s *Store) catalogBody(blobID string) ([]byte, error) {
	var sealed []byte
	err := s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		sealed = nil
		raw, err := tx.bodyCipher(blobID)
		if err != nil {
			return err
		}
		if raw != nil {
			sealed = append([]byte(nil), raw...)
		}
		return nil
	})
	return sealed, err
}

// OpenBody opens one committed body part for verified streaming.
func (s *Store) OpenBody(evidenceID, part string) (*BodyReader, error) {
	rec, meta, err := s.RawRecord(evidenceID)
	if err != nil {
		return nil, err
	}
	if meta.Source == SourcePreserved {
		return s.preservedBody(evidenceID, part, rec)
	}
	b, err := s.openBody(evidenceID, part, rec)
	if err != nil && fallbackToPreserved(err) && s.preserved != nil {
		if pb, perr := s.preservedBody(evidenceID, part, rec); perr == nil {
			return pb, nil
		}
	}
	return b, err
}

// preservedBody opens a part from the record's preserved copy.
func (s *Store) preservedBody(evidenceID, part string, rec *contract.ProducerRecord) (*BodyReader, error) {
	var expected *contract.BlobRef
	for i := range rec.Blobs {
		if rec.Blobs[i].Part == part {
			expected = &rec.Blobs[i]
		}
	}
	if expected == nil {
		return nil, os.ErrNotExist
	}
	if s.preserved == nil {
		return nil, fmt.Errorf("%w: no preserved copy", ErrCopyMissing)
	}
	r, err := s.preserved.OpenPart(context.Background(), evidenceID, part)
	if err != nil {
		return nil, err
	}
	return &BodyReader{cold: r, coldHash: sha256.New(), sha: expected.SHA256, size: expected.Size, Size: expected.Size, Source: SourcePreserved}, nil
}

func (s *Store) openBody(evidenceID, part string, rec *contract.ProducerRecord) (*BodyReader, error) {
	return s.openBodyPlaced(evidenceID, part, rec, ArchivePlacements{})
}

// OpenRecordBody opens one body part of a record the caller has already read
// and authenticated (rec), for the archiver. It does not read the record's
// envelope again, and it reads the record row, with the caller's placement
// hints, and a catalog-held body in one transaction. Hints are locality
// only: a wrong or stale hint falls back to the global lookup.
func (s *Store) OpenRecordBody(evidenceID, part string, rec *contract.ProducerRecord, hints ArchivePlacements) (*BodyReader, error) {
	if rec == nil {
		return nil, ErrIntegrity
	}
	return s.openBodyPlaced(evidenceID, part, rec, hints)
}

func (s *Store) openBodyPlaced(evidenceID, part string, rec *contract.ProducerRecord, hints ArchivePlacements) (*BodyReader, error) {
	var entry recordEntry
	var blobID string
	var held []byte
	heldRead := false
	if err := s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		entry, blobID, held, heldRead = recordEntry{}, "", nil, false
		tx.PrefetchArchivePlacements([]string{evidenceID}, hints)
		if _, err := tx.readRecordEntry(evidenceID, &entry); err != nil {
			return err
		}
		if entry.EvictedAt != nil {
			return nil
		}
		for _, b := range entry.Blobs {
			if b.Part == part {
				blobID = b.BlobID
			}
		}
		if blobID == "" {
			return nil
		}
		// A body held in the catalog is read here, beside its record row,
		// instead of in a transaction of its own that would have to find
		// the record again.
		raw, err := tx.bodyCipher(blobID)
		if err != nil {
			return err
		}
		if raw != nil {
			held = append([]byte(nil), raw...)
		}
		heldRead = true
		return nil
	}); err != nil {
		return nil, err
	}
	if entry.EvictedAt != nil {
		return s.coldBody(evidenceID, part, rec)
	}
	var expected *contract.BlobRef
	for i := range rec.Blobs {
		if rec.Blobs[i].Part == part {
			expected = &rec.Blobs[i]
		}
	}
	if blobID == "" || expected == nil {
		return nil, os.ErrNotExist
	}
	release := s.leases.reading(blobID)
	sealed := held
	if !heldRead {
		var err error
		if sealed, err = s.catalogBody(blobID); err != nil {
			release()
			return nil, err
		}
	}
	if sealed != nil {
		r, err := seal.Open(bytes.NewReader(sealed), s.key, blobContext(evidenceID, part))
		if err != nil {
			release()
			return nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
		}
		return &BodyReader{release: release, r: r, sha: expected.SHA256, size: expected.Size, Size: expected.Size, Source: SourceLocal}, nil
	}
	f, err := os.Open(s.blobPath(blobID))
	if errors.Is(err, os.ErrNotExist) {
		release()
		// The record may have been expired or evicted after it was looked
		// up; otherwise its only copy is missing.
		var now recordEntry
		if verr := s.View(func(tx *Tx) error { _, err := tx.readRecordEntry(evidenceID, &now); return err }); verr == nil {
			switch {
			case now.ExpiredAt != nil:
				return nil, ErrExpired
			case now.EvictedAt != nil:
				return s.coldBody(evidenceID, part, rec)
			}
		}
		return nil, fmt.Errorf("%w: the local blob file is missing", ErrCopyMissing)
	}
	if err != nil {
		release()
		return nil, fmt.Errorf("%w: blob file: %v", ErrIntegrity, err)
	}
	r, err := seal.Open(f, s.key, blobContext(evidenceID, part))
	if err != nil {
		release()
		f.Close()
		return nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	return &BodyReader{f: f, release: release, r: r, sha: expected.SHA256, size: expected.Size, Size: expected.Size, Source: SourceLocal}, nil
}

// coldBody opens an evicted record's part from the archive, verified
// against the record's own digest and size at EOF.
func (s *Store) coldBody(evidenceID, part string, rec *contract.ProducerRecord) (*BodyReader, error) {
	var expected *contract.BlobRef
	for i := range rec.Blobs {
		if rec.Blobs[i].Part == part {
			expected = &rec.Blobs[i]
		}
	}
	if expected == nil {
		return nil, os.ErrNotExist
	}
	if s.cold == nil {
		return nil, fmt.Errorf("%w: the record was evicted and no archive is configured", ErrCopyMissing)
	}
	r, err := s.cold.OpenPart(context.Background(), evidenceID, part)
	if err != nil {
		return nil, err
	}
	return &BodyReader{cold: r, coldHash: sha256.New(), sha: expected.SHA256, size: expected.Size, Size: expected.Size, Source: SourceArchive}, nil
}

func (s *Store) localCopy(evidenceID string) (present bool, evictedAt *time.Time, err error) {
	err = s.View(func(tx *Tx) error {
		present, evictedAt, err = tx.LocalCopy(evidenceID)
		return err
	})
	return present, evictedAt, err
}

// VerifyRecord authenticates the envelope and every body of a record.
func (s *Store) VerifyRecord(evidenceID string) error {
	rec, _, err := s.RawRecord(evidenceID)
	if errors.Is(err, ErrSensorRecord) {
		// A sensor record keeps its source bytes in its sealed envelope
		// (it has no blobs): opening and decoding it verifies it.
		_, _, err = s.RawSensorRecord(evidenceID)
		return err
	}
	if err != nil {
		return err
	}
	for _, ref := range rec.Blobs {
		body, err := s.OpenBody(evidenceID, ref.Part)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(io.Discard, body)
		body.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

// ObservationScan is a bounded scan over a target's observations.
type ObservationScan struct {
	Target    string
	Since     *time.Time
	Until     *time.Time
	After     string // opaque page token from a previous scan
	Limit     int
	ScanLimit int
	Keep      func(*contract.Observation) bool
}

// ErrBadPageToken means a page token was malformed or for another target.
var ErrBadPageToken = errors.New("invalid page token")

// QueryObservations scans observations in observed_at order.
func (s *Store) QueryObservations(q ObservationScan) (out []contract.Observation, next string, scanned int, err error) {
	prefix := q.Target + "\x00"
	start := ""
	if q.After != "" {
		raw, decodeErr := hex.DecodeString(strings.TrimPrefix(q.After, "o1_"))
		if decodeErr != nil || !strings.HasPrefix(q.After, "o1_") {
			return nil, "", 0, ErrBadPageToken
		}
		start = prefix + string(raw)
	} else if q.Since != nil {
		start = prefix + TimeKey(*q.Since)
	}
	out = []contract.Observation{}
	err = s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out, next, scanned = out[:0], "", 0
		visit := func(k string, _ []byte) error {
			if q.Since != nil && k < prefix+TimeKey(*q.Since) {
				return nil
			}
			if q.Until != nil && k > prefix+TimeKey(*q.Until)+"\x01" {
				return ErrStop
			}
			scanned++
			id := k[strings.LastIndexByte(k, 0)+1:]
			obs, found, err := tx.Observation(id)
			if err != nil {
				return err
			}
			if found && (q.Keep == nil || q.Keep(&obs)) {
				out = append(out, obs)
			}
			if len(out) == q.Limit || scanned >= q.ScanLimit {
				next = "o1_" + hex.EncodeToString([]byte(k[len(prefix):]))
				return ErrStop
			}
			return nil
		}
		if q.After != "" {
			return tx.ForEach(bucketObsTime, prefix, start, visit)
		}
		if start != "" {
			return tx.forEachFrom(bucketObsTime, prefix, start, visit)
		}
		return tx.ForEach(bucketObsTime, prefix, "", visit)
	})
	return out, next, scanned, err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// BlobPrefix returns up to max decrypted bytes of a staged or committed blob
// for evidenceID/part using only this transaction (no nested read
// transaction), so projections can inspect bodies inside the commit. The
// prefix is authenticated frame by frame; a short read of a longer blob is
// not a digest verification of the whole body.
func (t *Tx) BlobPrefix(evidenceID, part string, max int) ([]byte, error) {
	blobID := ""
	var staged stagedBlob
	if found, err := t.Get(bucketStaged, stagedKey(evidenceID, part), &staged); err != nil {
		return nil, err
	} else if found {
		blobID = staged.BlobID
	} else {
		var entry recordEntry
		if found, err := t.readRecordEntry(evidenceID, &entry); err != nil {
			return nil, err
		} else if found {
			if entry.ExpiredAt != nil {
				return nil, ErrExpired
			}
			if entry.EvictedAt != nil {
				return nil, ErrEvicted
			}
			for _, b := range entry.Blobs {
				if b.Part == part {
					blobID = b.BlobID
				}
			}
		}
	}
	if blobID == "" {
		return nil, os.ErrNotExist
	}
	defer t.s.leases.reading(blobID)()
	var src io.Reader
	sealed, bodyErr := t.bodyCipher(blobID)
	if bodyErr != nil {
		return nil, bodyErr
	}
	if sealed != nil {
		src = bytes.NewReader(sealed)
	} else {
		f, err := os.Open(t.s.blobPath(blobID))
		if err != nil {
			return nil, fmt.Errorf("%w: blob file: %v", ErrIntegrity, err)
		}
		defer f.Close()
		src = f
	}
	r, err := seal.Open(src, t.s.key, blobContext(evidenceID, part))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	buf, err := io.ReadAll(io.LimitReader(r, int64(max)))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	return buf, nil
}

// BodyPrefix is BlobPrefix outside a transaction; an evicted record's
// prefix is read from the archive (authenticated frame by frame).
func (s *Store) BodyPrefix(evidenceID, part string, max int) (out []byte, err error) {
	err = s.View(func(tx *Tx) error {
		out, err = tx.BlobPrefix(evidenceID, part, max)
		return err
	})
	if !errors.Is(err, ErrEvicted) {
		return out, err
	}
	body, err := s.OpenBody(evidenceID, part)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return io.ReadAll(io.LimitReader(body, int64(max)))
}

// AllProducerEpochs lists every registered producer epoch.
func (s *Store) AllProducerEpochs() ([]contract.ProducerEpoch, error) {
	var out []contract.ProducerEpoch
	err := s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		return tx.ForEach(bucketEpochs, "", "", func(_ string, raw []byte) error {
			var e epochEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			out = append(out, e.public())
			return nil
		})
	})
	return out, err
}

// RecentObservations calls fn for a target's observations, newest first,
// observed at or after since, up to max entries.
func (t *Tx) RecentObservations(target string, since time.Time, max int, fn func(contract.Observation) error) error {
	n := 0
	floor := target + "\x00" + TimeKey(since)
	return t.ForEachReverse(bucketObsTime, target+"\x00", func(k string, _ []byte) error {
		if k < floor || n >= max {
			return ErrStop
		}
		n++
		obs, found, err := t.Observation(k[strings.LastIndexByte(k, 0)+1:])
		if err != nil || !found {
			return err
		}
		return fn(obs)
	})
}
