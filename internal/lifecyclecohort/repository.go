package lifecyclecohort

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

// These namespaces are isolated prototype state, not a production migration.
const (
	rootBucket       = "prototype_cohort_root"
	cohortBucket     = "prototype_cohort_frames"
	locationBucket   = "prototype_cohort_locations"
	outcomeBucket    = "prototype_cohort_outcomes"
	exceptionBucket  = "prototype_cohort_exceptions"
	retirementBucket = "prototype_cohort_retirements"
)

var (
	ErrUnavailable = errors.New("cohort facts are not within retained prototype history")
	ErrHistory     = errors.New("cohort repository incarnation changed")
	ErrConflict    = errors.New("cohort publication conflicts with current state")
)

type rootState struct {
	Version               int
	Installation, History string
}
type location struct {
	Kind, CohortID string
	Slot           uint16
}
type outcomeLocation struct{ EvidenceID, Phase string }

// Result is published only after commit. Completed retirements have a durable,
// immutable result so a lost response can be retried without repeating work.
type Result struct {
	CohortID          string
	Retired, Retained int
	Complete          bool
}

// Repository tests the representation protocol on real catalog transactions.
// It inherits catalog owner fencing. The caller's validators/eligibility checks
// must read current authority, policy, consumption, settlement and custody in
// the supplied transaction; this prototype does not implement those services.
// Full application integration, phase-specific history compaction and bounded
// retirement-result history are still required before it can be deployed.
type Repository struct {
	db                    catalog.Backend
	installation, history string
}

// ClaimPublication must validate and consume the exact current standalone
// source facts in this transaction. It also rechecks applicable authority.
// Leaving a reusable source behind would permit resurrection under a different
// cohort ID; this is an explicit integration obligation, tested below.
type ClaimPublication func(catalog.Tx, Source, []Member) error
type DecideRetirement func(catalog.Tx, Source, []Member) ([]bool, error)

func Initialize(ctx context.Context, db catalog.Backend, installation, history string) (*Repository, error) {
	if !contract.ValidName(installation) || history == "" || len(history) > 128 {
		return nil, ErrInvalid
	}
	r := &Repository{db: db, installation: installation, history: history}
	err := db.Update(ctx, func(tx catalog.Tx) error {
		raw, err := tx.Get(rootBucket, []byte("root"))
		if err != nil {
			return err
		}
		if raw != nil {
			return r.check(tx, true)
		}
		return putJSON(tx, rootBucket, "root", rootState{Version: 1, Installation: installation, History: history})
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}
func (r *Repository) check(tx catalog.Tx, write bool) error {
	var raw []byte
	var err error
	if write {
		raw, err = tx.GetForShare(rootBucket, []byte("root"))
	} else {
		raw, err = tx.Get(rootBucket, []byte("root"))
	}
	if err != nil {
		return err
	}
	var root rootState
	if raw == nil || json.Unmarshal(raw, &root) != nil || root.Version != 1 || root.Installation != r.installation {
		return ErrInvalid
	}
	if root.History != r.history {
		return ErrHistory
	}
	return nil
}

func (r *Repository) History() string { return r.history }

// Reincarnate is the prototype's restore fence, not a backup/restore command.
// A restore must copy one consistent catalog snapshot before changing history.
func (r *Repository) Reincarnate(ctx context.Context) (*Repository, error) {
	// Generate outside the retry callback. Every restore gets a fresh random
	// incarnation; a caller cannot choose an old history and revive stale work.
	history := contract.NewEpoch()
	for history == r.history {
		history = contract.NewEpoch()
	}
	err := r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		return putJSON(tx, rootBucket, "root", rootState{Version: 1, Installation: r.installation, History: history})
	})
	if err != nil {
		return nil, err
	}
	return &Repository{db: r.db, installation: r.installation, history: history}, nil
}
func putJSON(tx catalog.Tx, bucket, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Put(bucket, []byte(key), b)
}
func getJSON(tx catalog.Tx, bucket, key string, v any) (bool, error) {
	b, err := tx.Get(bucket, []byte(key))
	if err != nil || b == nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, ErrInvalid
	}
	return true, nil
}
func (c *Cohort) copies() []Member {
	ms := make([]Member, c.Len())
	for i, ref := range c.References() {
		ms[i], _ = c.Resolve(ref)
	}
	return ms
}

// Publish prepares only immutable bytes before writer admission. The required claim
// runs inside each new-publication attempt. Replaying an existing immutable
// publication checks the current owner/history and every locator. It consumes
// no source again. No mutable eligibility is cached.
func (r *Repository) Publish(ctx context.Context, source Source, members []Member, claim ClaimPublication) (string, error) {
	if claim == nil || source.Installation != r.installation {
		return "", ErrInvalid
	}
	// This isolated repository implements complete-pair publication only.
	// Version-2 phase transitions belong to the production retention adapter.
	for _, m := range members {
		if m.RawID == "" || m.DerivedID == "" {
			return "", ErrInvalid
		}
	}

	id, encoded, refs, err := Encode(source, members)
	if err != nil {
		return "", err
	}
	c, err := Decode(id, encoded)
	if err != nil {
		return "", err
	}
	err = r.db.Update(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, true); err != nil {
			return err
		}
		var done retirementRecord
		if found, err := getJSON(tx, retirementBucket, id, &done); err != nil {
			return err
		} else if found {
			return ErrConflict
		}
		old, err := tx.Get(cohortBucket, []byte(id))
		if err != nil {
			return err
		}
		if old != nil {
			if !bytes.Equal(old, encoded) {
				return ErrInvalid
			}
			return checkLocations(tx, c)
		}
		if err := claim(tx, source, c.copies()); err != nil {
			return err
		}
		keys := make([]string, len(refs))
		outcomes := make([]string, 0, len(refs)*2)
		for i, ref := range refs {
			keys[i] = ref.Identity.EvidenceID()
			outcomes = append(outcomes, c.members[i].RawID, c.members[i].DerivedID)
		}
		locations, err := getMany(tx, locationBucket, keys)
		if err != nil {
			return err
		}
		aliases, err := getMany(tx, outcomeBucket, outcomes)
		if err != nil {
			return err
		}
		if len(locations) != 0 || len(aliases) != 0 {
			return ErrConflict
		}
		var changes mutations

		if err := changes.put(cohortBucket, id, encoded); err != nil {
			return err
		}
		for i, ref := range refs {
			key := ref.Identity.EvidenceID()
			m := c.members[i]
			if err := changes.putJSON(locationBucket, key, location{Kind: "cohort", CohortID: id, Slot: ref.Slot}); err != nil {
				return err
			}
			if err := changes.putJSON(outcomeBucket, m.RawID, outcomeLocation{EvidenceID: key, Phase: "raw"}); err != nil {
				return err
			}
			if err := changes.putJSON(outcomeBucket, m.DerivedID, outcomeLocation{EvidenceID: key, Phase: "derived"}); err != nil {
				return err
			}
		}
		return changes.apply(tx)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}
func checkLocations(tx catalog.Tx, c *Cohort) error {
	keys := make([]string, c.Len())
	outcomes := make([]string, 0, c.Len()*2)
	for i, ref := range c.References() {
		keys[i] = ref.Identity.EvidenceID()
		outcomes = append(outcomes, c.members[i].RawID, c.members[i].DerivedID)
	}
	locations, err := getMany(tx, locationBucket, keys)
	if err != nil {
		return err
	}
	aliases, err := getMany(tx, outcomeBucket, outcomes)
	if err != nil {
		return err
	}
	for i, key := range keys {
		var loc location
		if json.Unmarshal(locations[key], &loc) != nil || loc != (location{Kind: "cohort", CohortID: c.id, Slot: uint16(i)}) {
			return ErrInvalid
		}
		for phase, id := range map[string]string{"raw": c.members[i].RawID, "derived": c.members[i].DerivedID} {
			var out outcomeLocation
			if json.Unmarshal(aliases[id], &out) != nil || out.EvidenceID != key || out.Phase != phase {
				return ErrInvalid
			}
		}
	}
	return nil
}

func (r *Repository) read(tx catalog.Tx, identity contract.EvidenceIdentity) (Member, location, error) {
	if identity.Validate() != nil || identity.Installation != r.installation {
		return Member{}, location{}, ErrReference
	}
	key := identity.EvidenceID()
	var loc location
	ok, err := getJSON(tx, locationBucket, key, &loc)
	if err != nil {
		return Member{}, loc, err
	}
	if !ok {
		return Member{}, loc, ErrUnavailable
	}
	bucket, objectKey := cohortBucket, loc.CohortID
	switch loc.Kind {
	case "cohort":
	case "exception":
		bucket, objectKey = exceptionBucket, key
		if loc.Slot != 0 {
			return Member{}, loc, ErrInvalid
		}
	default:
		return Member{}, loc, ErrInvalid
	}
	raw, err := tx.Get(bucket, []byte(objectKey))
	if err != nil {
		return Member{}, loc, err
	}
	if raw == nil {
		return Member{}, loc, ErrInvalid
	}
	c, err := Decode(loc.CohortID, raw)
	if err != nil {
		return Member{}, loc, err
	}
	if loc.Kind == "exception" && c.Len() != 1 {
		return Member{}, loc, ErrInvalid
	}
	m, err := c.Resolve(Reference{CohortID: loc.CohortID, Slot: loc.Slot, Identity: identity})
	return m, loc, err
}
func (r *Repository) Read(ctx context.Context, identity contract.EvidenceIdentity) (Member, error) {
	var out Member
	err := r.db.View(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, false); err != nil {
			return err
		}
		var err error
		out, _, err = r.read(tx, identity)
		return err
	})
	if err != nil {
		return Member{}, err
	}
	return out, nil
}
func (r *Repository) ReadOutcome(ctx context.Context, identity contract.EvidenceIdentity, phase, id string) ([]byte, error) {
	if phase != "raw" && phase != "derived" {
		return nil, ErrReference
	}
	var out []byte
	err := r.db.View(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, false); err != nil {
			return err
		}
		var alias outcomeLocation
		ok, err := getJSON(tx, outcomeBucket, id, &alias)
		if err != nil {
			return err
		}
		if !ok {
			return ErrUnavailable
		}
		if alias.EvidenceID != identity.EvidenceID() || alias.Phase != phase {
			return ErrReference
		}
		m, _, err := r.read(tx, identity)
		if err != nil {
			return err
		}
		if phase == "raw" {
			if m.RawID != id {
				return ErrInvalid
			}
			out = m.RawOutcome
		} else {
			if m.DerivedID != id {
				return ErrInvalid
			}
			out = m.DerivedOutcome
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func removeMember(changes *mutations, id string, m Member) {
	changes.remove(locationBucket, id)
	changes.remove(outcomeBucket, m.RawID)
	changes.remove(outcomeBucket, m.DerivedID)
}

// Retire removes eligible members and materializes exact single-member
// exceptions for the others before dropping their shared frame, all atomically.
// An all-retained cohort is left alone. The required batch decision callback
// runs inside the transaction and must return one current decision per member.
func (r *Repository) Retire(ctx context.Context, id string, decide DecideRetirement) (Result, error) {
	if decide == nil {
		return Result{}, ErrInvalid
	}
	var result Result
	err := r.db.Update(ctx, func(tx catalog.Tx) error {
		result = Result{} // failed attempts never publish counts
		if err := r.check(tx, true); err != nil {
			return err
		}
		var done retirementRecord
		if found, err := getJSON(tx, retirementBucket, id, &done); err != nil {
			return err
		} else if found {
			if err := done.validate(id, r.installation); err != nil {
				return err
			}
			if raw, err := tx.Get(cohortBucket, []byte(id)); err != nil {
				return err
			} else if raw != nil {
				return ErrInvalid
			}
			result = done.result()
			return nil
		}
		raw, err := tx.Get(cohortBucket, []byte(id))
		if err != nil {
			return err
		}
		if raw == nil {
			return ErrUnavailable
		}
		c, err := Decode(id, raw)
		if err != nil {
			return err
		}
		if c.source.Installation != r.installation {
			return ErrReference
		}
		if err := checkLocations(tx, c); err != nil {
			return err
		}
		decisions, err := decide(tx, c.source, c.copies())
		if err != nil {
			return err
		}
		if len(decisions) != c.Len() {
			return ErrInvalid
		}
		result = Result{CohortID: id}
		for _, yes := range decisions {
			if yes {
				result.Retired++
			} else {
				result.Retained++
			}
		}
		if result.Retired == 0 {
			return nil
		}
		var changes mutations
		done = retirementRecord{CohortID: id, Source: c.source}
		for i, ref := range c.References() {
			key := ref.Identity.EvidenceID()
			m := c.members[i]
			if decisions[i] {
				removeMember(&changes, key, m)
				done.Retired = append(done.Retired, m.Sequence)
				continue
			}
			done.Retained = append(done.Retained, m.Sequence)
			if old, err := tx.Get(exceptionBucket, []byte(key)); err != nil {
				return err
			} else if old != nil {
				return ErrInvalid
			}
			exceptionID, frame, _, err := Encode(c.source, []Member{m})
			if err != nil {
				return err
			}
			if err := changes.put(exceptionBucket, key, frame); err != nil {
				return err
			}
			if err := changes.putJSON(locationBucket, key, location{Kind: "exception", CohortID: exceptionID}); err != nil {
				return err
			}
		}
		changes.remove(cohortBucket, id)
		result = done.result()
		if err := changes.putJSON(retirementBucket, id, done); err != nil {
			return err
		}
		return changes.apply(tx)
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// Check resolves a member and its original aliases in one catalog snapshot.
func (r *Repository) Check(ctx context.Context, identity contract.EvidenceIdentity) error {
	return r.db.View(ctx, func(tx catalog.Tx) error {
		if err := r.check(tx, false); err != nil {
			return err
		}
		m, _, err := r.read(tx, identity)
		if err != nil {
			return err
		}
		for phase, id := range map[string]string{"raw": m.RawID, "derived": m.DerivedID} {
			var alias outcomeLocation
			ok, err := getJSON(tx, outcomeBucket, id, &alias)
			if err != nil {
				return err
			}
			if !ok || alias.EvidenceID != identity.EvidenceID() || alias.Phase != phase {
				return ErrInvalid
			}
		}
		return nil
	})
}
