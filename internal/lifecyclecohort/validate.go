package lifecyclecohort

import (
	"context"
	"encoding/json"

	"github.com/drost-ai/sentry/internal/catalog"
)

// Validate checks the isolated prototype in one consistent snapshot. It is an
// offline/integration verifier, not a bounded production health request.
func (r *Repository) Validate(ctx context.Context) error { return r.db.View(ctx, r.validate) }
func (r *Repository) validate(tx catalog.Tx) error {
	if err := r.check(tx, false); err != nil {
		return err
	}
	if err := tx.Scan(cohortBucket, catalog.ScanOptions{}, func(k, v []byte) error {
		c, err := Decode(string(k), v)
		if err != nil {
			return err
		}
		if c.source.Installation != r.installation {
			return ErrReference
		}
		return checkLocations(tx, c)
	}); err != nil {
		return err
	}
	if err := tx.Scan(exceptionBucket, catalog.ScanOptions{}, func(k, v []byte) error {
		var loc location
		ok, err := getJSON(tx, locationBucket, string(k), &loc)
		if err != nil {
			return err
		}
		if !ok || loc.Kind != "exception" || loc.Slot != 0 {
			return ErrInvalid
		}
		c, err := Decode(loc.CohortID, v)
		if err != nil {
			return err
		}
		if c.Len() != 1 || c.source.Installation != r.installation || c.source.identity(c.members[0].Sequence).EvidenceID() != string(k) {
			return ErrInvalid
		}
		return nil
	}); err != nil {
		return err
	}
	if err := tx.Scan(locationBucket, catalog.ScanOptions{}, func(k, v []byte) error {
		var loc location
		if json.Unmarshal(v, &loc) != nil {
			return ErrInvalid
		}
		bucket, key := cohortBucket, loc.CohortID
		switch loc.Kind {
		case "cohort":
		case "exception":
			bucket, key = exceptionBucket, string(k)
		default:
			return ErrInvalid
		}
		raw, err := tx.Get(bucket, []byte(key))
		if err != nil {
			return err
		}
		if raw == nil {
			return ErrInvalid
		}
		c, err := Decode(loc.CohortID, raw)
		if err != nil {
			return err
		}
		if int(loc.Slot) >= c.Len() || c.source.Installation != r.installation || loc.Kind == "exception" && (loc.Slot != 0 || c.Len() != 1) {
			return ErrInvalid
		}
		m := c.members[loc.Slot]
		if c.source.identity(m.Sequence).EvidenceID() != string(k) {
			return ErrInvalid
		}
		for phase, id := range map[string]string{"raw": m.RawID, "derived": m.DerivedID} {
			var alias outcomeLocation
			ok, err := getJSON(tx, outcomeBucket, id, &alias)
			if err != nil {
				return err
			}
			if !ok || alias.EvidenceID != string(k) || alias.Phase != phase {
				return ErrInvalid
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := tx.Scan(outcomeBucket, catalog.ScanOptions{}, func(k, v []byte) error {
		var alias outcomeLocation
		if json.Unmarshal(v, &alias) != nil {
			return ErrInvalid
		}
		var loc location
		ok, err := getJSON(tx, locationBucket, alias.EvidenceID, &loc)
		if err != nil {
			return err
		}
		if !ok {
			return ErrInvalid
		}
		bucket, key := cohortBucket, loc.CohortID
		if loc.Kind == "exception" {
			bucket, key = exceptionBucket, alias.EvidenceID
		}
		raw, err := tx.Get(bucket, []byte(key))
		if err != nil {
			return err
		}
		c, err := Decode(loc.CohortID, raw)
		if err != nil {
			return err
		}
		if int(loc.Slot) >= c.Len() {
			return ErrInvalid
		}
		m := c.members[loc.Slot]
		switch alias.Phase {
		case "raw":
			if m.RawID != string(k) {
				return ErrInvalid
			}
		case "derived":
			if m.DerivedID != string(k) {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
		return nil
	}); err != nil {
		return err
	}
	return tx.Scan(retirementBucket, catalog.ScanOptions{}, func(k, v []byte) error {
		var done retirementRecord
		if json.Unmarshal(v, &done) != nil {
			return ErrInvalid
		}
		if err := done.validate(string(k), r.installation); err != nil {
			return err
		}
		if frame, err := tx.Get(cohortBucket, k); err != nil {
			return err
		} else if frame != nil {
			return ErrInvalid
		}
		for _, seq := range done.Retired {
			if loc, err := tx.Get(locationBucket, []byte(done.Source.identity(seq).EvidenceID())); err != nil {
				return err
			} else if loc != nil {
				return ErrInvalid
			}
		}
		return nil
	})
}
