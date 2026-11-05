package retention

import (
	"errors"
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const (
	catalogPairBucket = "deletion_catalog_pairs"
	catalogPairDue    = "deletion_catalog_pair_due"
)

// A pair replaces two terminal intent rows and their two subject aliases.
// Both deletions already committed atomically in this catalog. External work,
// cancelled attempts, and individually completed phases keep their old format.
// A nil phase means that phase was compacted into an exact receipt, not that
// deletion failed or never happened. The record remains pinned by outcomeRefs.
type catalogOutcome struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
type catalogPair struct {
	Version int             `json:"version"`
	Target  string          `json:"target"`
	Subject string          `json:"subject"`
	Policy  int             `json:"policy_revision"`
	Raw     *catalogOutcome `json:"raw,omitempty"`
	Derived *catalogOutcome `json:"derived,omitempty"`
}

func (p *catalogPair) intent(kind string) *Intent {
	var o *catalogOutcome
	switch kind {
	case KindRaw:
		o = p.Raw
	case KindDerived:
		o = p.Derived
	}
	if o == nil {
		return nil
	}
	return &Intent{ID: o.ID, Kind: kind, Target: p.Target, Subject: p.Subject, State: contract.IntentDone, Policy: p.Policy, CreatedAt: o.CreatedAt, UpdatedAt: o.UpdatedAt, CatalogOnly: true}
}
func (p *catalogPair) count() int {
	n := 0
	if p.Raw != nil {
		n++
	}
	if p.Derived != nil {
		n++
	}
	return n
}
func (p *catalogPair) dueKey() string {
	var at time.Time
	for _, o := range []*catalogOutcome{p.Raw, p.Derived} {
		if o != nil && (at.IsZero() || o.UpdatedAt.Before(at)) {
			at = o.UpdatedAt
		}
	}
	return store.TimeKey(at) + "\x00" + p.Subject
}
func (p *catalogPair) validate(key string) error {
	if p.Version != 1 || p.Subject != key || !contract.ValidEvidenceID(key) || !contract.ValidName(p.Target) || p.Policy < 1 || p.count() == 0 {
		return errors.New("invalid catalog deletion pair")
	}
	for _, o := range []*catalogOutcome{p.Raw, p.Derived} {
		if o != nil && (!contract.ValidID("dl", o.ID) || o.CreatedAt.IsZero() || o.UpdatedAt.Before(o.CreatedAt)) {
			return errors.New("invalid catalog deletion outcome")
		}
	}
	if p.Raw != nil && p.Derived != nil && p.Raw.ID == p.Derived.ID {
		return errors.New("catalog deletion phases reuse an identity")
	}
	return nil
}
func readCatalogPair(tx *store.Tx, id string) (*catalogPair, error) {
	var p catalogPair
	found, err := tx.Get(catalogPairBucket, id, &p)
	if err != nil || !found {
		return nil, err
	}
	if err := p.validate(id); err != nil {
		return nil, err
	}
	return &p, nil
}
func validatePairRecord(tx *store.Tx, p *catalogPair) (store.MetadataRecord, error) {
	r, err := tx.MetadataRecord(p.Subject)
	if err != nil {
		return r, err
	}
	if !r.Found || r.Target != p.Target || r.RawExpiredAt == nil || r.DerivedExpiredAt == nil || r.Identity == (contract.EvidenceIdentity{}) {
		return r, errors.New("catalog deletion pair lacks matching expired record")
	}
	for _, kind := range []string{KindRaw, KindDerived} {
		if p.intent(kind) != nil {
			if tx.GetRaw(bucketIntentOf, kind+"\x00"+p.Subject) != nil {
				return r, errors.New("catalog deletion phase has two representations")
			}
		} else {
			receipt, err := doneReceipt(tx, r.Identity, kind)
			if err != nil {
				return r, err
			}
			if receipt == nil {
				return r, errors.New("compacted catalog deletion phase lacks an exact receipt")
			}
		}
	}
	var refs int
	if _, err := tx.Get(outcomeRefs, p.Subject, &refs); err != nil {
		return r, err
	}
	if refs < p.count() {
		return r, errors.New("catalog deletion pair has missing outcome references")
	}
	return r, nil
}

// putCatalogPair is only for two fresh, successful, catalog-only outcomes. A
// pre-existing individual attempt uses the original path, including its exact
// cancelled history. No shared grant or protection decision is cached here.
func putCatalogPair(tx *store.Tx, raw, derived *Intent) (bool, error) {
	if raw == nil || derived == nil || raw.Kind != KindRaw || derived.Kind != KindDerived || raw.Subject != derived.Subject || raw.Target != derived.Target || raw.Policy != derived.Policy || raw.State != contract.IntentDone || derived.State != contract.IntentDone || !raw.CatalogOnly || !derived.CatalogOnly || raw.Reason != "" || derived.Reason != "" || raw.Attempts != 0 || derived.Attempts != 0 || len(raw.Blobs) != 0 || len(derived.Blobs) != 0 {
		return false, errors.New("invalid atomic catalog deletion pair")
	}
	for _, in := range []*Intent{raw, derived} {
		if tx.GetRaw(bucketIntentOf, in.Kind+"\x00"+in.Subject) != nil {
			return false, nil
		}
	}
	if existing, err := readCatalogPair(tx, raw.Subject); err != nil {
		return false, err
	} else if existing != nil {
		return false, errors.New("catalog deletion pair already exists")
	}
	r, err := tx.MetadataRecord(raw.Subject)
	if err != nil {
		return false, err
	}
	if !r.Found || r.Target != raw.Target || r.RawExpiredAt == nil || r.DerivedExpiredAt == nil || r.Identity == (contract.EvidenceIdentity{}) {
		return false, errors.New("catalog deletion is not fully expired")
	}
	now := tx.Store().Now()
	raw.UpdatedAt, derived.UpdatedAt = now, now
	p := catalogPair{Version: 1, Target: raw.Target, Subject: raw.Subject, Policy: raw.Policy, Raw: &catalogOutcome{raw.ID, raw.CreatedAt, raw.UpdatedAt}, Derived: &catalogOutcome{derived.ID, derived.CreatedAt, derived.UpdatedAt}}
	if err := p.validate(p.Subject); err != nil {
		return false, err
	}
	if err := tx.Put(catalogPairBucket, p.Subject, p); err != nil {
		return false, err
	}
	if err := tx.PutRaw(catalogPairDue, p.dueKey(), []byte(p.Subject)); err != nil {
		return false, err
	}
	for _, in := range []*Intent{raw, derived} {
		if err := changeOutcomeRefs(tx, in, 1); err != nil {
			return false, err
		}
	}
	var n int
	key := p.Target + "\x00" + contract.IntentDone
	if _, err := tx.Get(bucketCounts, key, &n); err != nil {
		return false, err
	}
	return true, tx.Put(bucketCounts, key, n+2)
}

// removeCatalogPhase removes only the exact phase used to build the receipt.
// Its sibling stays queryable until it too has a committed receipt. Index
// replacement, reference counts and receipt creation share the transaction.
func removeCatalogPhase(tx *store.Tx, in Intent) error {
	p, err := readCatalogPair(tx, in.Subject)
	if err != nil {
		return err
	}
	if p == nil {
		return errors.New("catalog deletion pair disappeared during compaction")
	}
	current := p.intent(in.Kind)
	if current == nil || current.ID != in.ID || current.Policy != in.Policy || current.Target != in.Target || !current.CreatedAt.Equal(in.CreatedAt) || !current.UpdatedAt.Equal(in.UpdatedAt) {
		return errors.New("catalog deletion outcome changed during compaction")
	}
	if err := tx.Delete(catalogPairDue, p.dueKey()); err != nil {
		return err
	}
	switch in.Kind {
	case KindRaw:
		p.Raw = nil
	case KindDerived:
		p.Derived = nil
	default:
		return fmt.Errorf("invalid paired phase %s", in.Kind)
	}
	if p.count() == 0 {
		return tx.Delete(catalogPairBucket, p.Subject)
	}
	if err := tx.Put(catalogPairBucket, p.Subject, p); err != nil {
		return err
	}
	return tx.PutRaw(catalogPairDue, p.dueKey(), []byte(p.Subject))
}
