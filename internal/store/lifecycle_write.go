package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/lifecyclecohort"
)

// LifecycleImage is immutable preparation for a transaction-local publication.
// Retention owns outcome validation, source-row consumption, aliases and indexes.
// Store owns terminal-record validation, frame bytes and record locators.
type LifecycleImage struct {
	ID         string
	Source     lifecyclecohort.Source
	Members    []lifecyclecohort.Member
	References []LifecycleReference
}

func (t *Tx) ReadLifecycleCohort(id string) (LifecycleImage, error) {
	c, err := t.lifecycleCohort(id)
	if err != nil {
		return LifecycleImage{}, err
	}
	out := LifecycleImage{ID: id, Source: c.Source()}
	refs := c.References()
	keys := make([]string, len(refs))
	for i, ref := range refs {
		keys[i] = ref.Identity.EvidenceID()
	}
	// Validate every locator in this transaction, but fetch the bounded set in
	// one backend read rather than one round trip per immutable member.
	t.Prefetch(bucketRecords, keys)
	for _, ref := range refs {
		m, err := c.Resolve(ref)
		if err != nil {
			return LifecycleImage{}, err
		}
		key := ref.Identity.EvidenceID()
		current, yes, err := ParseLifecycleReference(t.GetRaw(bucketRecords, key))
		if err != nil {
			return LifecycleImage{}, err
		}
		if !yes || current.Part != LifecycleRecord || current.CohortID != id || current.Slot != ref.Slot {
			return LifecycleImage{}, fmt.Errorf("%w: cohort record locator changed", ErrIntegrity)
		}
		var record recordEntry
		if err := t.decodeRecordEntry(key, t.GetRaw(bucketRecords, key), &record); err != nil {
			return LifecycleImage{}, err
		}
		out.Members = append(out.Members, m)
		out.References = append(out.References, current)
	}
	return out, t.err
}

// IndividualTerminalRecord returns the exact current standalone row. It never
// adopts a live record or silently unwraps a member already owned by a cohort.
func (t *Tx) IndividualTerminalRecord(id string) (MetadataRecord, []byte, bool, error) {
	raw := t.GetRaw(bucketRecords, id)
	if raw == nil {
		return MetadataRecord{}, nil, false, t.err
	}
	if _, yes, err := ParseLifecycleReference(raw); err != nil || yes {
		return MetadataRecord{}, nil, false, err
	}
	rec, err := t.MetadataRecord(id)
	if err != nil {
		return rec, nil, false, err
	}
	if !rec.Found || rec.Identity == (contract.EvidenceIdentity{}) || rec.RawExpiredAt == nil || rec.DerivedExpiredAt == nil {
		return rec, nil, false, nil
	}
	var entry recordEntry
	if err := t.decodeRecordEntry(id, raw, &entry); err != nil {
		return rec, nil, false, err
	}
	if err := checkEmbedded(id, &entry); err != nil {
		return rec, nil, false, err
	}
	if t.GetRaw(bucketEnvelopes, id) != nil {
		return rec, nil, false, errors.New("terminal cohort source still has an envelope")
	}
	return rec, bytes.Clone(raw), true, t.err
}

// PublishLifecycleCohort consumes only matching terminal record rows, inside
// the caller's existing transaction. It changes no expiry, replay or outcome
// count. Retention must validate and consume its exact individual outcomes in
// this same transaction and publish matching aliases/indexes before commit.
func (t *Tx) PublishLifecycleCohort(source lifecyclecohort.Source, members []lifecyclecohort.Member) (LifecycleImage, error) {
	if string(t.GetRaw(bucketMeta, "schema_version")) != fmt.Sprint(SchemaVersion) {
		return LifecycleImage{}, errors.New("lifecycle publication requires the current writer fence")
	}
	if source.Installation != t.s.inst {
		return LifecycleImage{}, ErrIntegrity
	}
	id, frame, refs, err := lifecyclecohort.Encode(source, members)
	if err != nil {
		return LifecycleImage{}, err
	}
	ids := make([]string, len(refs))
	for i, r := range refs {
		ids[i] = r.Identity.EvidenceID()
	}
	t.Prefetch(bucketRecords, ids)
	t.Prefetch(bucketEnvelopes, ids)
	bySequence := map[uint64]lifecyclecohort.Member{}
	for _, m := range members {
		if _, err := t.DecodedTerminalFacts(source, m); err != nil {
			return LifecycleImage{}, err
		}
		bySequence[m.Sequence] = m
	}
	for _, ref := range refs {
		rec, raw, yes, err := t.IndividualTerminalRecord(ref.Identity.EvidenceID())
		if err != nil {
			return LifecycleImage{}, err
		}
		if !yes || rec.Identity != ref.Identity || !bytes.Equal(raw, bySequence[ref.Identity.Sequence].Record) {
			return LifecycleImage{}, errors.New("cohort source changed before publication")
		}
	}
	if t.GetRaw(lifecycleCohortBucket, id) != nil {
		return LifecycleImage{}, errors.New("cohort publication already has a frame")
	}
	if err := t.PutRaw(lifecycleCohortBucket, id, frame); err != nil {
		return LifecycleImage{}, err
	}
	for _, r := range refs {
		raw, err := EncodeLifecycleReference(LifecycleReference{CohortID: id, Slot: r.Slot, Part: LifecycleRecord})
		if err != nil {
			return LifecycleImage{}, err
		}
		if err := t.PutRaw(bucketRecords, r.Identity.EvidenceID(), raw); err != nil {
			return LifecycleImage{}, err
		}
	}
	return t.ReadLifecycleCohort(id)
}

func sameOrRemoved(id string, body []byte, oldID string, oldBody []byte) bool {
	return id == "" && len(body) == 0 || id == oldID && bytes.Equal(body, oldBody)
}

// RewriteLifecycleCohort removes only completed phase facts or eligible record
// members. It never changes retained bytes or adds a member. The retention
// caller checks domain guards and exact receipt publication before calling it,
// then retargets its remaining aliases and due index in the same transaction.
// An empty result means the complete frame was retired. No transaction is opened.
func (t *Tx) RewriteLifecycleCohort(id string, remaining []lifecyclecohort.Member) (LifecycleImage, error) {
	old, err := t.ReadLifecycleCohort(id)
	if err != nil {
		return LifecycleImage{}, err
	}
	originals := map[uint64]lifecyclecohort.Member{}
	for _, m := range old.Members {
		originals[m.Sequence] = m
	}
	kept := map[uint64]bool{}
	for _, m := range remaining {
		prior, yes := originals[m.Sequence]
		if !yes || kept[m.Sequence] || !bytes.Equal(prior.Record, m.Record) || !sameOrRemoved(m.RawID, m.RawOutcome, prior.RawID, prior.RawOutcome) || !sameOrRemoved(m.DerivedID, m.DerivedOutcome, prior.DerivedID, prior.DerivedOutcome) {
			return LifecycleImage{}, errors.New("cohort rewrite changed retained facts or membership")
		}
		kept[m.Sequence] = true
	}
	// Reuse the primitive replay/reference/envelope checks for every removal.
	// Outcome and custody checks remain the retention caller's responsibility.
	for _, m := range old.Members {
		if kept[m.Sequence] {
			continue
		}
		key := contract.EvidenceIdentity{Installation: old.Source.Installation, Target: old.Source.Target, Producer: old.Source.Producer, Epoch: old.Source.Epoch, Sequence: m.Sequence}.EvidenceID()
		if err := t.checkMetadataTombstoneRetirement(key); err != nil {
			return LifecycleImage{}, err
		}
	}

	var newID string
	var frame []byte
	var refs []lifecyclecohort.Reference
	if len(remaining) > 0 {
		newID, frame, refs, err = lifecyclecohort.Encode(old.Source, remaining)
		if err != nil {
			return LifecycleImage{}, err
		}
		if newID == id {
			return old, nil
		}
		if t.GetRaw(lifecycleCohortBucket, newID) != nil {
			return LifecycleImage{}, errors.New("rewritten cohort collides with an existing frame")
		}
		if err := t.PutRaw(lifecycleCohortBucket, newID, frame); err != nil {
			return LifecycleImage{}, err
		}
	}
	for _, m := range old.Members {
		key := contract.EvidenceIdentity{Installation: old.Source.Installation, Target: old.Source.Target, Producer: old.Source.Producer, Epoch: old.Source.Epoch, Sequence: m.Sequence}.EvidenceID()
		if !kept[m.Sequence] {
			if err := t.Delete(bucketRecords, key); err != nil {
				return LifecycleImage{}, err
			}
		}
	}
	for _, ref := range refs {
		raw, err := EncodeLifecycleReference(LifecycleReference{CohortID: newID, Slot: ref.Slot, Part: LifecycleRecord})
		if err != nil {
			return LifecycleImage{}, err
		}
		if err := t.PutRaw(bucketRecords, ref.Identity.EvidenceID(), raw); err != nil {
			return LifecycleImage{}, err
		}
	}
	if err := t.Delete(lifecycleCohortBucket, id); err != nil {
		return LifecycleImage{}, err
	}
	if newID == "" {
		return LifecycleImage{}, t.err
	}
	return t.ReadLifecycleCohort(newID)
}

// RecordLifecycleReference lets the domain worker distinguish its cohort queue
// from the legacy per-record cleanup queue without decoding captured evidence.
func (t *Tx) RecordLifecycleReference(id string) (LifecycleReference, bool, error) {
	raw := t.GetRaw(bucketRecords, id)
	if t.err != nil {
		return LifecycleReference{}, false, t.err
	}
	return ParseLifecycleReference(raw)
}

// DecodedTerminalFacts returns record metadata from a member without loading a
// second copy of the cohort. This is representation validation, not permission
// to retire the record.
func (t *Tx) DecodedTerminalFacts(source lifecyclecohort.Source, m lifecyclecohort.Member) (MetadataRecord, error) {
	var e recordEntry
	if err := json.Unmarshal(m.Record, &e); err != nil {
		return MetadataRecord{}, err
	}
	expected := contract.EvidenceIdentity{Installation: source.Installation, Target: source.Target, Producer: source.Producer, Epoch: source.Epoch, Sequence: m.Sequence}
	if source.Installation != t.s.inst || e.Identity != expected || !e.completedTombstone() {
		return MetadataRecord{}, ErrIntegrity
	}
	if err := checkEmbedded(expected.EvidenceID(), &e); err != nil {
		return MetadataRecord{}, err
	}
	return MetadataRecord{Found: true, EvidenceID: e.EvidenceID, Target: e.Target, Kind: e.Kind, Identity: e.Identity, ObservedAt: e.ObservedAt, RawExpiredAt: e.ExpiredAt, DerivedExpiredAt: e.DerivedExpiredAt}, nil
}
