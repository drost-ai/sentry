package store

import (
	"bytes"
	"encoding/json"
)

// EvictNativeGroupRaw removes only the base group's local copy, after complete
// remote custody. It neither expires evidence nor releases its remote proof.
// Sparse protected members first get independent ordinary references. The
// caller keeps a durable group job until physical collection also completes.
func (t *Tx) EvictNativeGroupRaw(id string, authorize func(*Tx) error) (deferred string, err error) {
	finished := false
	defer func() {
		if !finished || err != nil {
			if err != nil {
				t.fail(err)
			} else {
				t.fail(ErrIntegrity)
			}
		}
	}()
	deferred, err = t.evictNativeGroupRaw(id, authorize)
	finished = true
	return
}

func (t *Tx) evictNativeGroupRaw(id string, authorize func(*Tx) error) (deferred string, err error) {
	if authorize == nil {
		return "", ErrIntegrity
	}
	if err := authorize(t); err != nil {
		return "", err
	}
	g, err := t.EvidenceGroup(id)
	if err != nil {
		return "", err
	}
	if g == nil || !g.SealedCustody() {
		return "", ErrIntegrity
	}
	if g.RawEvictedAt != nil || g.RawRetiredAt != nil {
		return "", nil
	}
	if !g.Closed || g.SealedAt == nil {
		return "membership_open", nil
	}
	h, err := t.GroupCustodySeal(id)
	if err != nil {
		return "", err
	}
	coverage, err := t.custodyCoverage(h)
	if err != nil {
		return "", err
	}
	if coverage.Committed+coverage.Excluded != g.Count {
		return "pending_custody", nil
	}
	exceptions, err := t.groupExceptionsFor(g)
	if err != nil {
		return "", err
	}
	owners, _ := json.Marshal(exceptions)
	for _, prepare := range t.s.groupRawPrepare {
		ready, err := prepare(t, g, exceptions)
		if err != nil {
			return "", err
		}
		if !ready {
			return "protected_archive_copy", nil
		}
	}
	if err := authorize(t); err != nil {
		return "", err
	}
	current, err := t.EvidenceGroup(id)
	if err != nil {
		return "", err
	}
	if current == nil || current.RawRetiredAt != nil || current.RawEvictedAt != nil {
		return "", ErrIntegrity
	}
	nowOwners, err := t.groupExceptionsFor(current)
	if err != nil {
		return "", err
	}
	rawOwners, _ := json.Marshal(nowOwners)
	if !bytes.Equal(owners, rawOwners) {
		return "protection_changed", nil
	}
	h, err = t.GroupCustodySeal(id)
	if err != nil {
		return "", err
	}
	coverage, err = t.custodyCoverage(h)
	if err != nil {
		return "", err
	}
	if coverage.Committed+coverage.Excluded != current.Count {
		return "pending_custody", nil
	}
	if err := t.RetireCatalogGroup(current.RawID()); err != nil {
		return "", err
	}
	now := t.s.clock()
	current.RawEvictedAt = &now
	if err := t.putEvidenceGroup(current); err != nil {
		return "", err
	}
	return "", t.wakeGroupPayloads(current.ID)
}
