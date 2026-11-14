package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

const bucketMetadataReferences = "metadata_evidence_references"

// MetadataRecord is the non-payload state needed for provenance compaction.
// Legacy terminal rows may have no identity: never infer one from an opaque ID.
type MetadataRecord struct {
	Found                          bool
	EvidenceID, Target, Kind       string
	Identity                       contract.EvidenceIdentity
	ObservedAt                     time.Time
	RawExpiredAt, DerivedExpiredAt *time.Time
}

func (t *Tx) MetadataRecord(id string) (MetadataRecord, error) {
	var e recordEntry
	found, err := t.readRecordEntry(id, &e)
	if err != nil || !found {
		return MetadataRecord{}, err
	}
	if e.EvidenceID != id || !contract.ValidEvidenceID(id) || !contract.ValidName(e.Target) || e.Kind == "" || e.ObservedAt.IsZero() {
		return MetadataRecord{}, fmt.Errorf("invalid metadata identity for %s", id)
	}
	if e.Identity != (contract.EvidenceIdentity{}) {
		if e.Identity.Installation != t.s.inst || e.Identity.Target != e.Target || !contract.ValidName(e.Identity.Producer) || !contract.ValidEpoch(e.Identity.Epoch) || e.Identity.Sequence == 0 || e.Identity.EvidenceID() != id {
			return MetadataRecord{}, fmt.Errorf("inconsistent producer identity for %s", id)
		}
	} else if !e.completedTombstone() {
		return MetadataRecord{}, fmt.Errorf("nonterminal record %s has no producer identity", id)
	}
	if e.DerivedExpiredAt != nil && (e.ExpiredAt == nil || len(e.Blobs) != 0 || len(e.Envelope) != 0 || e.DigestMAC != "") {
		return MetadataRecord{}, fmt.Errorf("inconsistent terminal metadata for %s", id)
	}
	return MetadataRecord{Found: true, EvidenceID: id, Target: e.Target, Kind: e.Kind, Identity: e.Identity, ObservedAt: e.ObservedAt, RawExpiredAt: e.ExpiredAt, DerivedExpiredAt: e.DerivedExpiredAt}, nil
}

// ProtectEvidence records references in the same transaction as their owner.
// Unknown IDs and cross-target claims do not pin future or foreign records.
func (t *Tx) ProtectEvidence(kind, owner, target string, ids []string) error {
	if (kind != "action" && kind != "assessment") || owner == "" || !contract.ValidName(target) || len(ids) > 256 {
		return errors.New("invalid metadata reference scope")
	}
	t.Prefetch(bucketRecords, ids)
	for _, id := range ids {
		rec, err := t.MetadataRecord(id)
		if err != nil {
			return err
		}
		if !rec.Found || rec.Target != target {
			continue
		}
		// A record that has already expired has nothing left to protect in a
		// group; the reference still pins its provenance row below. Failing
		// here would fail every later change of an action or assessment
		// whose cited evidence has expired, including the gateway's fetch of
		// its policy set.
		if err := t.ProtectGroupEvidence(id, kind, owner, false); err != nil && !errors.Is(err, ErrExpired) {
			return err
		}
		if t.GetRaw(bucketMetadataReferences, id) != nil {
			continue
		}
		if err := t.PutRaw(bucketMetadataReferences, id, []byte(kind+"\x00"+owner+"\x00"+target)); err != nil {
			return err
		}
	}
	return nil
}

// MetadataReferenced is independent of retention: provenance cannot be
// forgotten while an incident, action or assessment still refers to it.
func (t *Tx) MetadataReferenced(id string) (bool, error) {
	if t.s.groupRetention != nil && t.GetRaw(groupProtectedByID, id) != nil {
		return true, t.err
	}
	if t.GetRaw("incident_by_evidence", id) != nil {
		return true, t.err
	}
	return t.GetRaw(bucketMetadataReferences, id) != nil, t.err
}

func (t *Tx) ReplayFloor(identity contract.EvidenceIdentity) (uint64, error) {
	if identity.Installation != t.s.inst {
		return 0, errors.New("replay floor belongs to another installation")
	}
	var e epochEntry
	found, err := t.Get(bucketEpochs, epochKey(ProducerBinding{Target: identity.Target, Producer: identity.Producer}, identity.Epoch), &e)
	if err != nil || !found || e.Replay == nil {
		return 0, err
	}
	return e.Replay.Floor, nil
}

// ForEachReverseFrom seeks directly to a bounded index position; it does not
// walk newer history to reach an older producer sequence.
func (t *Tx) ForEachReverseFrom(bucket, prefix, at string, fn func(string, []byte) error) error {
	return t.scan(bucket, catalog.ScanOptions{Prefix: []byte(prefix), Start: []byte(at), Reverse: true}, fn)
}

// SeekReverse returns the greatest matching key at or before at, including
// this transaction's writes and deletes. A one-row fetch hint avoids loading
// a whole page when a predecessor lookup only needs one result.
func (t *Tx) SeekReverse(bucket, prefix, at string) (string, []byte, bool, error) {
	return t.seek(bucket, catalog.ScanOptions{Prefix: []byte(prefix), Start: []byte(at), Reverse: true, PageRows: 1})
}

// SeekAfter returns the least matching key strictly after after, including
// the transaction's own writes and deletes.
func (t *Tx) SeekAfter(bucket, prefix, after string) (string, []byte, bool, error) {
	return t.seek(bucket, catalog.ScanOptions{Prefix: []byte(prefix), Start: []byte(after), Exclusive: true, PageRows: 1})
}
func (t *Tx) seek(bucket string, opts catalog.ScanOptions) (key string, value []byte, found bool, err error) {
	err = t.scan(bucket, opts, func(k string, v []byte) error { key, value, found = k, v, true; return ErrStop })
	return
}

// PrefetchMetadataReferences makes protection checks one read per index for
// a batch. Reference markers are monotonic while owners are retained; owner
// history deletion must explicitly rebuild them before clearing one.
func (t *Tx) PrefetchMetadataReferences(ids []string) {
	t.PrefetchGroupProtection(ids)
	t.Prefetch(bucketMetadataReferences, ids)
	t.Prefetch("incident_by_evidence", ids)
}

// BackfillMetadataIdentities recovers only identity that can be independently
// derived from a registered epoch and verified against a fenced record key.
// It visits one bounded chunk of one epoch; cursors and rewrites commit with
// the caller. An unsettled or absent sequence is never invented as a record.
func (t *Tx) BackfillMetadataIdentities(limit int) (scanned, changed uint64, err error) {
	if limit < 1 || limit > 1024 {
		return 0, 0, errors.New("metadata identity backfill limit must be within1–1024")
	}
	const bucket = "metadata_lifecycle"
	after := string(t.GetRaw(bucket, "identity_epoch_cursor"))
	var key string
	var epoch epochEntry
	err = t.ForEach(bucketEpochs, "", after, func(k string, raw []byte) error {
		key = k
		if err := json.Unmarshal(raw, &epoch); err != nil {
			return err
		}
		return ErrStop
	})
	if err != nil {
		return 0, 0, err
	}
	if key == "" {
		return 0, 0, t.PutRaw(bucket, "identity_epoch_cursor", nil)
	}
	binding := ProducerBinding{Target: epoch.Target, Producer: epoch.Producer}
	if !contract.ValidName(epoch.Target) || !contract.ValidName(epoch.Producer) || !contract.ValidEpoch(epoch.Epoch) || epochKey(binding, epoch.Epoch) != key {
		return 0, 0, errors.New("invalid producer epoch in metadata backfill")
	}
	if epoch.MetadataVersion < 5 {
		epoch.markMetadata()
		if err := t.Put(bucketEpochs, key, epoch); err != nil {
			return 0, 0, err
		}
	}
	var cursor uint64
	ck := "identity_sequence/" + key
	if _, err := t.Get(bucket, ck, &cursor); err != nil {
		return 0, 0, err
	}
	floor := uint64(0)
	if epoch.Replay != nil {
		floor = epoch.Replay.Floor
	}
	ceiling := min(epoch.LegacyMetadataThrough, floor)
	if cursor > epoch.LegacyMetadataThrough {
		return 0, 0, errors.New("metadata identity cursor exceeds its legacy boundary")
	}
	if cursor < ceiling {
		end := cursor + min(uint64(limit), ceiling-cursor)
		ids := make([]string, 0, end-cursor)
		for seq := cursor + 1; ; seq++ {
			ids = append(ids, contract.EvidenceIdentity{Installation: t.s.inst, Target: epoch.Target, Producer: epoch.Producer, Epoch: epoch.Epoch, Sequence: seq}.EvidenceID())
			if seq == end {
				break
			}
		}
		t.Prefetch(bucketRecords, ids)
		for i, id := range ids {
			rec, err := t.MetadataRecord(id)
			if err != nil {
				return 0, 0, err
			}
			scanned++
			if !rec.Found || rec.Identity != (contract.EvidenceIdentity{}) {
				continue
			}
			identity := contract.EvidenceIdentity{Installation: t.s.inst, Target: epoch.Target, Producer: epoch.Producer, Epoch: epoch.Epoch, Sequence: cursor + 1 + uint64(i)}
			if rec.Target != epoch.Target || rec.DerivedExpiredAt == nil || rec.RawExpiredAt == nil {
				return 0, 0, errors.New("legacy metadata does not match its fenced producer identity")
			}
			var row recordEntry
			if _, err := t.readRecordEntry(id, &row); err != nil {
				return 0, 0, err
			}
			row.Identity = identity
			if err := t.Put(bucketRecords, id, row); err != nil {
				return 0, 0, err
			}
			changed++
		}
		if err := t.Put(bucket, ck, end); err != nil {
			return 0, 0, err
		}
	}
	return scanned, changed, t.PutRaw(bucket, "identity_epoch_cursor", []byte(key))
}

// DropMetadataTombstone removes only fully expired, replay-fenced metadata.
// The retention caller must also check current domain protections and exact
// completed-deletion provenance: both retained receipts, or the terminal intent
// pair after all configured history horizons. No body or envelope is removed here.
func (t *Tx) DropMetadataTombstone(id string) error {
	if _, yes, err := t.RecordLifecycleReference(id); err != nil {
		return err
	} else if yes {
		return errors.New("cohort member must retire through its checked group rewrite")
	}
	if err := t.checkMetadataTombstoneRetirement(id); err != nil {
		return err
	}
	return t.Delete(bucketRecords, id)
}

func (t *Tx) checkMetadataTombstoneRetirement(id string) error {
	rec, err := t.MetadataRecord(id)
	if err != nil {
		return err
	}
	if !rec.Found {
		return nil
	}
	if rec.RawExpiredAt == nil || rec.DerivedExpiredAt == nil || rec.Identity == (contract.EvidenceIdentity{}) {
		return errors.New("record is not a complete identified tombstone")
	}
	floor, err := t.ReplayFloor(rec.Identity)
	if err != nil {
		return err
	}
	if floor < rec.Identity.Sequence {
		return errors.New("tombstone has no replay fence")
	}
	if protected, err := t.MetadataReferenced(id); err != nil {
		return err
	} else if protected {
		return errors.New("tombstone is referenced")
	}
	if t.GetRaw(bucketEnvelopes, id) != nil {
		return errors.New("tombstone still has an envelope")
	}
	return nil
}

// SettledAbsentAt finds a source's retained loss assertion without walking
// all of its older intervals. It does not create or infer membership.
func (t *Tx) SettledAbsentAt(identity contract.EvidenceIdentity) (out *contract.AbsentInterval, err error) {
	prefix := epochKey(ProducerBinding{Target: identity.Target, Producer: identity.Producer}, identity.Epoch) + "\x00"
	err = t.ForEachReverseFrom(bucketSettledAbsent, prefix, prefix+seqKey(identity.Sequence), func(_ string, raw []byte) error {
		var r absentRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.From == 0 || r.From > r.To {
			return errors.New("invalid settled-absent interval")
		}
		if r.From <= identity.Sequence && identity.Sequence <= r.To {
			a := r.AbsentInterval
			out = &a
		}
		return ErrStop
	})
	return
}
