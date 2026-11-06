package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
)

// readRecordEntry is the single point-read boundary for record metadata.
// Existence-only reads may remain raw. It uses the transaction overlay and
// sticky error semantics, so savepoint rollback and aborted retries cannot
// serve a separately cached view of a record.
func (t *Tx) readRecordEntry(key string, out *recordEntry) (bool, error) {
	raw := t.GetRaw(bucketRecords, key)
	if raw == nil {
		return false, t.err
	}
	return true, t.decodeRecordEntry(key, raw, out)
}

// decodeRecordEntry is also used by snapshot, layout and validation scans.
// Legacy JSON retains caller-specific validation. Cohort references are
// classified explicitly and require matching terminal facts; a decoding
// failure never selects a legacy fallback.
func (t *Tx) decodeRecordEntry(key string, raw []byte, out *recordEntry) error {
	if cached, ok := t.decodedRecords[key]; ok && bytes.Equal(cached.raw, raw) {
		*out = cloneRecordEntry(cached.value)
		return t.groupRawExpiry(key, out)
	}
	ref, recognized, err := ParseLifecycleReference(raw)
	if err != nil {
		return err
	}
	if !recognized {
		if err := json.Unmarshal(raw, out); err != nil {
			return err
		}
		t.rememberDecodedRecord(key, out, raw)
		return t.groupRawExpiry(key, out)
	}
	if ref.Part != LifecycleRecord {
		return fmt.Errorf("%w: wrong cohort reference part", ErrIntegrity)
	}
	cohort, err := t.lifecycleCohort(ref.CohortID)
	if err != nil {
		return err
	}
	member, err := cohort.ResolveEvidence(t.s.inst, key, ref.Slot)
	if err != nil {
		return fmt.Errorf("%w: cohort member reference", ErrIntegrity)
	}
	if err := json.Unmarshal(member.Record, out); err != nil {
		return fmt.Errorf("%w: cohort record facts", ErrIntegrity)
	}
	source := cohort.Source()
	expected := contract.EvidenceIdentity{Installation: source.Installation, Target: source.Target, Producer: source.Producer, Epoch: source.Epoch, Sequence: member.Sequence}
	if out.Identity != expected || !out.completedTombstone() {
		return fmt.Errorf("%w: cohort record is not the matching terminal identity", ErrIntegrity)
	}
	if err := checkEmbedded(key, out); err != nil {
		return err
	}
	return nil
}
