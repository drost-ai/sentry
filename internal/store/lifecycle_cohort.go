package store

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/drost-ai/sentry/internal/lifecyclecohort"
)

const lifecycleCohortBucket = "record_lifecycle_cohorts"
const lifecycleReferencePrefix = "\x03lcr\x01"
const lifecycleReferenceBytes = len(lifecycleReferencePrefix) + 32 + 2 + 1
const maxCachedLifecycleCohorts = 8

type LifecyclePart byte

const (
	LifecycleRecord  LifecyclePart = 1
	LifecycleRaw     LifecyclePart = 2
	LifecycleDerived LifecyclePart = 3
)

// LifecycleReference is internal catalog metadata, never a public token.
type LifecycleReference struct {
	CohortID string
	Slot     uint16
	Part     LifecyclePart
}

func (r LifecycleReference) valid() bool {
	if r.Slot >= lifecyclecohort.MaxMembers || r.Part < LifecycleRecord || r.Part > LifecycleDerived || len(r.CohortID) != 68 || !strings.HasPrefix(r.CohortID, "lc1_") || strings.ToLower(r.CohortID) != r.CohortID {
		return false
	}
	b, err := hex.DecodeString(r.CohortID[4:])
	return err == nil && len(b) == 32
}
func EncodeLifecycleReference(r LifecycleReference) ([]byte, error) {
	if !r.valid() {
		return nil, fmt.Errorf("%w: invalid lifecycle reference", ErrIntegrity)
	}
	digest, _ := hex.DecodeString(r.CohortID[4:])
	out := append([]byte(lifecycleReferencePrefix), digest...)
	out = binary.BigEndian.AppendUint16(out, r.Slot)
	return append(out, byte(r.Part)), nil
}

// ParseLifecycleReference classifies by its explicit discriminator. A malformed
// discriminator/version is an error, not permission to try a legacy decoder.
func ParseLifecycleReference(raw []byte) (LifecycleReference, bool, error) {
	if len(raw) == 0 || raw[0] != lifecycleReferencePrefix[0] {
		return LifecycleReference{}, false, nil
	}
	invalid := func() (LifecycleReference, bool, error) {
		return LifecycleReference{}, true, fmt.Errorf("%w: malformed lifecycle reference", ErrIntegrity)
	}
	if len(raw) != lifecycleReferenceBytes || !bytes.HasPrefix(raw, []byte(lifecycleReferencePrefix)) {
		return invalid()
	}
	offset := len(lifecycleReferencePrefix)
	r := LifecycleReference{CohortID: "lc1_" + hex.EncodeToString(raw[offset:offset+32]), Slot: binary.BigEndian.Uint16(raw[offset+32 : offset+34]), Part: LifecyclePart(raw[offset+34])}
	if !r.valid() {
		return invalid()
	}
	return r, true, nil
}

type cachedLifecycleCohort struct {
	encoded []byte
	decoded *lifecyclecohort.Cohort
}

// A cache hit still compares the current transaction-visible frame. This
// catches in-transaction corruption/deletion and respects savepoint rollback.
// The map is bounded and belongs to one attempt, never the store or worker.
func (t *Tx) lifecycleCohort(id string) (*lifecyclecohort.Cohort, error) {
	raw := t.GetRaw(lifecycleCohortBucket, id)
	if t.err != nil {
		return nil, t.err
	}
	if raw == nil {
		return nil, fmt.Errorf("%w: missing lifecycle cohort", ErrIntegrity)
	}
	if c, ok := t.cohorts[id]; ok && bytes.Equal(c.encoded, raw) {
		return c.decoded, nil
	}
	c, err := lifecyclecohort.Decode(id, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: lifecycle cohort frame: %w", ErrIntegrity, err)
	}
	if c.Source().Installation != t.s.inst {
		return nil, fmt.Errorf("%w: foreign lifecycle cohort", ErrIntegrity)
	}
	if len(t.cohorts) >= maxCachedLifecycleCohorts {
		t.cohorts = nil
	}
	if t.cohorts == nil {
		t.cohorts = map[string]cachedLifecycleCohort{}
	}
	t.cohorts[id] = cachedLifecycleCohort{encoded: bytes.Clone(raw), decoded: c}
	return c, nil
}

// LifecycleMember is a transaction-local read for retention's mixed-layout
// adapter. It validates the locator against the actual evidence key and phase.
// It does not authorize compaction, deletion or a public raw-evidence read.
func (t *Tx) LifecycleMember(evidenceID string, part LifecyclePart, raw []byte) (lifecyclecohort.Member, bool, error) {
	ref, yes, err := ParseLifecycleReference(raw)
	if err != nil || !yes {
		return lifecyclecohort.Member{}, yes, err
	}
	if ref.Part != part {
		return lifecyclecohort.Member{}, true, fmt.Errorf("%w: lifecycle phase mismatch", ErrIntegrity)
	}
	c, err := t.lifecycleCohort(ref.CohortID)
	if err != nil {
		return lifecyclecohort.Member{}, true, err
	}
	m, err := c.ResolveEvidence(t.s.inst, evidenceID, ref.Slot)
	if err != nil {
		return lifecyclecohort.Member{}, true, fmt.Errorf("%w: lifecycle identity mismatch", ErrIntegrity)
	}
	return m, true, nil
}

// PrefetchLifecycleRecords fetches only the frames referenced by already-read
// record rows. Legacy rows cause no additional frame query. No body or envelope
// is read, and a malformed reference fails the surrounding transaction.
func (t *Tx) PrefetchLifecycleRecords(ids []string) error {
	frames := map[string]bool{}
	for _, id := range ids {
		ref, yes, err := ParseLifecycleReference(t.GetRaw(bucketRecords, id))
		if err != nil {
			return err
		}
		if yes {
			if ref.Part != LifecycleRecord {
				return errors.New("record has a non-record lifecycle reference")
			}
			frames[ref.CohortID] = true
		}
	}
	if t.err != nil {
		return t.err
	}
	keys := make([]string, 0, len(frames))
	for id := range frames {
		keys = append(keys, id)
	}
	t.Prefetch(lifecycleCohortBucket, keys)
	return t.err
}

// validateLifecycleCohorts checks reverse membership, including orphan frames
// that a point read could never discover. Every stored member has one matching
// record locator until an atomic repack or retirement removes it.
func (t *Tx) validateLifecycleCohorts(add func(Problem) error) error {
	return t.ForEach(lifecycleCohortBucket, "", "", func(id string, raw []byte) error {
		bad := func(detail string) error {
			return add(Problem{"lifecycle_cohort", id, detail, "restore the cohort and its locators from one consistent backup"})
		}
		c, err := lifecyclecohort.Decode(id, raw)
		if err != nil {
			return bad("invalid cohort frame")
		}
		if c.Source().Installation != t.s.inst {
			return bad("cohort belongs to another installation")
		}
		refs := c.References()
		keys := make([]string, len(refs))
		for i, ref := range refs {
			keys[i] = ref.Identity.EvidenceID()
		}
		t.Prefetch(bucketRecords, keys)
		for i, ref := range refs {
			loc, yes, err := ParseLifecycleReference(t.GetRaw(bucketRecords, keys[i]))
			if err != nil {
				return bad("invalid member locator")
			}
			if !yes || loc.Part != LifecycleRecord || loc.CohortID != id || loc.Slot != ref.Slot {
				return bad("cohort member has no matching record locator")
			}
			var record recordEntry
			if _, err := t.readRecordEntry(keys[i], &record); err != nil {
				return bad("cohort member facts are inconsistent")
			}
		}
		return t.err
	})
}
