package retention

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/lifecyclecohort"
	"github.com/drost-ai/sentry/internal/store"
)

const lifecycleDue = "retention_lifecycle_cohort_due"
const lifecycleIndex = "retention_lifecycle_cohort_index"

func lifecyclePart(phase string) store.LifecyclePart {
	if phase == KindRaw {
		return store.LifecycleRaw
	}
	return store.LifecycleDerived
}
func lifecycleIntent(source lifecyclecohort.Source, m lifecyclecohort.Member, phase string) (*Intent, error) {
	id, raw := m.RawID, m.RawOutcome
	if phase == KindDerived {
		id, raw = m.DerivedID, m.DerivedOutcome
	}
	if id == "" && len(raw) == 0 {
		return nil, nil
	}
	var in Intent
	expected := contract.EvidenceIdentity{Installation: source.Installation, Target: source.Target, Producer: source.Producer, Epoch: source.Epoch, Sequence: m.Sequence}.EvidenceID()
	if json.Unmarshal(raw, &in) != nil || in.ID != id || !contract.ValidID("dl", in.ID) || in.Kind != phase || in.Subject != expected || in.Target != source.Target || in.State != contract.IntentDone || !in.CatalogOnly || in.Policy < 1 || in.CreatedAt.IsZero() || in.UpdatedAt.Before(in.CreatedAt) || len(in.Blobs) != 0 || in.Attempts != 0 || in.Reason != "" {
		return nil, errors.New("invalid completed cohort outcome")
	}
	return &in, nil
}
func lifecycleBase(tx *store.Tx, image store.LifecycleImage) (time.Time, error) {
	var at time.Time
	take := func(t time.Time) {
		if at.IsZero() || t.Before(at) {
			at = t
		}
	}
	for _, m := range image.Members {
		r, err := tx.DecodedTerminalFacts(image.Source, m)
		if err != nil {
			return at, err
		}
		take(*r.DerivedExpiredAt)
		for _, phase := range []string{KindRaw, KindDerived} {
			in, err := lifecycleIntent(image.Source, m, phase)
			if err != nil {
				return at, err
			}
			if in != nil {
				take(in.UpdatedAt)
			}
		}
	}
	if at.IsZero() {
		return at, errors.New("cohort has no due facts")
	}
	return at, nil
}
func indexLifecycle(tx *store.Tx, image store.LifecycleImage) error {
	at, err := lifecycleBase(tx, image)
	if err != nil {
		return err
	}
	key := store.TimeKey(at) + "\x00" + image.ID
	if err := tx.PutRaw(lifecycleDue, key, []byte(image.ID)); err != nil {
		return err
	}
	return tx.PutRaw(lifecycleIndex, image.ID, []byte(key))
}
func unindexLifecycle(tx *store.Tx, id string) error {
	key := tx.GetRaw(lifecycleIndex, id)
	if key == nil {
		return errors.New("cohort lacks its due index")
	}
	if !bytes.Equal(tx.GetRaw(lifecycleDue, string(key)), []byte(id)) {
		return errors.New("cohort due index is inconsistent")
	}
	if err := tx.Delete(lifecycleDue, string(key)); err != nil {
		return err
	}
	return tx.Delete(lifecycleIndex, id)
}

// packLifecycle groups only fresh, complete catalog-only pairs already checked
// and expired in this same transaction. Existing pairs, references, incomplete
// work and legacy records remain in their current representation.
func (s *Service) packLifecycle(tx *store.Tx, ids []string) error {
	if !s.catalogCohorts {
		return nil
	}
	type group struct {
		source  lifecyclecohort.Source
		members []lifecyclecohort.Member
		keys    [][2]string
	}
	groups := map[string]*group{}
	prefetchIntents(tx, KindRaw, ids)
	prefetchIntents(tx, KindDerived, ids)
	for _, id := range ids {
		rec, raw, yes, err := tx.IndividualTerminalRecord(id)
		if err != nil {
			return err
		}
		if !yes {
			continue
		}
		if tx.GetRaw(catalogPairBucket, id) != nil {
			continue
		}
		keys := [2]string{}
		outs := [2]*Intent{}
		encoded := [2][]byte{}
		eligible := true
		for i, phase := range []string{KindRaw, KindDerived} {
			alias := tx.GetRaw(bucketIntentOf, phase+"\x00"+id)
			if !bytes.HasPrefix(alias, []byte(completedPrefix)) {
				eligible = false
				break
			}
			keys[i] = string(alias)
			encoded[i] = bytes.Clone(tx.GetRaw(bucketIntents, keys[i]))
			var in Intent
			if json.Unmarshal(encoded[i], &in) != nil {
				return errors.New("cohort source outcome is undecodable")
			}
			if in.Kind != phase || in.Subject != id || in.Target != rec.Target || in.State != contract.IntentDone || !in.CatalogOnly || in.Attempts != 0 || len(in.Blobs) != 0 || in.Reason != "" {
				eligible = false
				break
			}
			if completedKey(&in) != keys[i] || !contract.ValidID("dl", in.ID) || in.Policy < 1 || in.CreatedAt.IsZero() || in.UpdatedAt.Before(in.CreatedAt) {
				return errors.New("cohort source outcome key is inconsistent")
			}
			outs[i] = &in
		}
		if !eligible {
			continue
		}
		source := lifecyclecohort.Source{Installation: rec.Identity.Installation, Target: rec.Identity.Target, Producer: rec.Identity.Producer, Epoch: rec.Identity.Epoch}
		name := strings.Join([]string{source.Installation, source.Target, source.Producer, source.Epoch}, "\x00")
		g := groups[name]
		if g == nil {
			g = &group{source: source}
			groups[name] = g
		}
		g.members = append(g.members, lifecyclecohort.Member{Sequence: rec.Identity.Sequence, Record: raw, RawID: outs[0].ID, RawOutcome: encoded[0], DerivedID: outs[1].ID, DerivedOutcome: encoded[1]})
		g.keys = append(g.keys, keys)
	}
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		g := groups[name]
		for len(g.members) > 0 {
			// The cohort bound includes framing, not just record payloads.
			// Large valid members keep the existing representation rather than
			// blocking the already-authorized expiry transaction.
			n, bytes := 0, 512
			for n < len(g.members) && n < lifecyclecohort.MaxMembers {
				m := g.members[n]
				size := 8 + 2 + len(m.RawID) + 2 + len(m.DerivedID) + 12 + len(m.Record) + len(m.RawOutcome) + len(m.DerivedOutcome)
				if bytes+size > lifecyclecohort.MaxDecoded {
					break
				}
				bytes += size
				n++
			}
			if n == 0 {
				g.members = g.members[1:]
				g.keys = g.keys[1:]
				continue
			}
			image, err := tx.PublishLifecycleCohort(g.source, g.members[:n])
			if err != nil {
				return err
			}
			for _, keys := range g.keys[:n] {
				for _, key := range keys {
					if err := tx.Delete(bucketIntents, key); err != nil {
						return err
					}
				}
			}
			if err := retargetLifecycle(tx, image); err != nil {
				return err
			}
			if err := indexLifecycle(tx, image); err != nil {
				return err
			}
			g.members = g.members[n:]
			g.keys = g.keys[n:]
		}
	}
	return nil
}
func retargetLifecycle(tx *store.Tx, image store.LifecycleImage) error {
	for i, m := range image.Members {
		id := contract.EvidenceIdentity{Installation: image.Source.Installation, Target: image.Source.Target, Producer: image.Source.Producer, Epoch: image.Source.Epoch, Sequence: m.Sequence}.EvidenceID()
		for _, phase := range []string{KindRaw, KindDerived} {
			in, err := lifecycleIntent(image.Source, m, phase)
			if err != nil {
				return err
			}
			if in == nil {
				continue
			}
			raw, err := store.EncodeLifecycleReference(store.LifecycleReference{CohortID: image.ID, Slot: image.References[i].Slot, Part: lifecyclePart(phase)})
			if err != nil {
				return err
			}
			if err := tx.PutRaw(bucketIntentOf, phase+"\x00"+id, raw); err != nil {
				return err
			}
		}
	}
	return nil
}
func readLifecycleIntent(tx *store.Tx, phase, subject string, raw []byte) (*Intent, bool, error) {
	m, yes, err := tx.LifecycleMember(subject, lifecyclePart(phase), raw)
	if err != nil || !yes {
		return nil, yes, err
	}
	rec, err := tx.MetadataRecord(subject)
	if err != nil {
		return nil, true, err
	}
	if !rec.Found {
		return nil, true, errors.New("cohort outcome has no record")
	}
	source := lifecyclecohort.Source{Installation: rec.Identity.Installation, Target: rec.Identity.Target, Producer: rec.Identity.Producer, Epoch: rec.Identity.Epoch}
	in, err := lifecycleIntent(source, m, phase)
	if err == nil && in == nil {
		err = errors.New("cohort alias refers to a compacted phase")
	}
	return in, true, err
}

func validateLifecycle(tx *store.Tx, add func(string, string) error) error {
	if err := tx.ForEach(lifecycleIndex, "", "", func(id string, raw []byte) error {
		image, err := tx.ReadLifecycleCohort(id)
		if err != nil {
			return add(id, err.Error())
		}
		at, err := lifecycleBase(tx, image)
		if err != nil {
			return add(id, err.Error())
		}
		key := store.TimeKey(at) + "\x00" + id
		if string(raw) != key || string(tx.GetRaw(lifecycleDue, key)) != id {
			return add(id, "cohort queue is inconsistent")
		}
		for _, m := range image.Members {
			evidenceID := contract.EvidenceIdentity{Installation: image.Source.Installation, Target: image.Source.Target, Producer: image.Source.Producer, Epoch: image.Source.Epoch, Sequence: m.Sequence}.EvidenceID()
			for _, phase := range []string{KindRaw, KindDerived} {
				expected, err := lifecycleIntent(image.Source, m, phase)
				if err != nil {
					return add(evidenceID, err.Error())
				}
				if expected != nil {
					actual, err := intentOf(tx, phase, evidenceID)
					if err != nil || actual == nil || actual.ID != expected.ID {
						return add(evidenceID, "cohort outcome alias is inconsistent")
					}
				} else {
					r, err := doneReceipt(tx, contract.EvidenceIdentity{Installation: image.Source.Installation, Target: image.Source.Target, Producer: image.Source.Producer, Epoch: image.Source.Epoch, Sequence: m.Sequence}, phase)
					if err != nil || r == nil {
						return add(evidenceID, "compacted cohort phase has no exact receipt")
					}
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := tx.ForEach("record_lifecycle_cohorts", "", "", func(id string, _ []byte) error {
		if tx.GetRaw(lifecycleIndex, id) == nil {
			return add(id, "cohort frame lacks a cleanup owner")
		}
		return nil
	}); err != nil {
		return err
	}
	if err := tx.ForEach(bucketIntentOf, "", "", func(key string, raw []byte) error {
		ref, yes, err := store.ParseLifecycleReference(raw)
		if err != nil {
			return add(key, err.Error())
		}
		if !yes {
			return nil
		}
		phase, subject, ok := strings.Cut(key, "\x00")
		if !ok || (phase != KindRaw && phase != KindDerived) || ref.Part != lifecyclePart(phase) {
			return add(key, "cohort alias has invalid scope")
		}
		in, _, err := readLifecycleIntent(tx, phase, subject, raw)
		if err != nil || in == nil {
			return add(key, "cohort alias has no matching phase")
		}
		return nil
	}); err != nil {
		return err
	}
	return tx.ForEach(lifecycleDue, "", "", func(key string, raw []byte) error {
		if string(tx.GetRaw(lifecycleIndex, string(raw))) != key {
			return add(key, "cohort due entry has no owner")
		}
		return nil
	})
}

func lifecycleKey(phase string, seq uint64) string { return fmt.Sprintf("%s/%016x", phase, seq) }
