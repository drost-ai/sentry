package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/lifecyclecohort"
)

// Store-level fixture: the domain retention protocol is tested separately.
// These sensor records are fully expired before their representation changes.
func installRecordCohort(t *testing.T, s *Store, ids []string) (string, []byte, map[string][]byte) {
	t.Helper()
	old := map[string][]byte{}
	var source lifecyclecohort.Source
	var members []lifecyclecohort.Member
	if err := s.Update(func(tx *Tx) error {
		for _, id := range ids {
			if _, err := tx.ExpireRaw(id, "cohort test"); err != nil {
				return err
			}
			if err := tx.ExpireDerived(id, "cohort test"); err != nil {
				return err
			}
			rec, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			sc := lifecyclecohort.Source{Installation: rec.Identity.Installation, Target: rec.Identity.Target, Producer: rec.Identity.Producer, Epoch: rec.Identity.Epoch}
			if len(members) == 0 {
				source = sc
			} else if source != sc {
				return errors.New("cross-source fixture")
			}
			old[id] = bytes.Clone(tx.GetRaw(bucketRecords, id))
			rawID, derivedID := contract.NewID("dl"), contract.NewID("dl")
			raw, _ := json.Marshal(map[string]any{"intent_id": rawID, "subject": id, "kind": "raw", "state": "done"})
			derived, _ := json.Marshal(map[string]any{"intent_id": derivedID, "subject": id, "kind": "derived", "state": "done"})
			members = append(members, lifecyclecohort.Member{Sequence: rec.Identity.Sequence, Record: old[id], RawID: rawID, RawOutcome: raw, DerivedID: derivedID, DerivedOutcome: derived})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	id, frame, refs, err := lifecyclecohort.Encode(source, members)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		if err := tx.PutRaw(lifecycleCohortBucket, id, frame); err != nil {
			return err
		}
		for _, ref := range refs {
			raw, err := EncodeLifecycleReference(LifecycleReference{CohortID: id, Slot: ref.Slot, Part: LifecycleRecord})
			if err != nil {
				return err
			}
			if err := tx.PutRaw(bucketRecords, ref.Identity.EvidenceID(), raw); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id, frame, old
}
func TestLifecycleReferenceEncodingIsExplicitAndBounded(t *testing.T) {
	ref := LifecycleReference{CohortID: "lc1_" + fmt.Sprintf("%064x", 1), Slot: 127, Part: LifecycleRecord}
	raw, err := EncodeLifecycleReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	got, yes, err := ParseLifecycleReference(raw)
	if err != nil || !yes || got != ref {
		t.Fatal("reference changed", got, yes, err)
	}
	if _, yes, err := ParseLifecycleReference([]byte(`{"evidence_id":"old"}`)); err != nil || yes {
		t.Fatal("legacy row reclassified")
	}
	for _, mode := range []string{"version", "short", "long", "slot", "part"} {
		t.Run(mode, func(t *testing.T) {
			b := bytes.Clone(raw)
			switch mode {
			case "version":
				b[4]++
			case "short":
				b = b[:len(b)-1]
			case "long":
				b = append(b, 0)
			case "slot":
				b[len(b)-3] = 1
			case "part":
				b[len(b)-1] = 0
			}
			if _, yes, err := ParseLifecycleReference(b); !yes || !errors.Is(err, ErrIntegrity) {
				t.Fatal("bad reference fell through", yes, err)
			}
		})
	}
}
func TestLifecycleRecordReadersAndSavepoints(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2), commitSensor(t, s, 3)}
	live := stageAndCommit(t, s, 1, []byte("legacy live body")).EvidenceID
	cohortID, frame, old := installRecordCohort(t, s, ids)
	if err := s.Update(func(tx *Tx) error {
		for _, id := range ids {
			var got recordEntry
			if found, err := tx.readRecordEntry(id, &got); err != nil || !found {
				return fmt.Errorf("read: %v", err)
			}
			want := new(recordEntry)
			json.Unmarshal(old[id], want)
			encoded, _ := json.Marshal(got)
			expected, _ := json.Marshal(want)
			if !bytes.Equal(encoded, expected) {
				return errors.New("record fields changed")
			}
			rec, err := tx.MetadataRecord(id)
			if err != nil || !rec.Found || rec.RawExpiredAt == nil || rec.DerivedExpiredAt == nil {
				return fmt.Errorf("metadata: %v", err)
			}
			identity, format, found, err := tx.RecordIdentity(id)
			if err != nil || !found || identity.EvidenceID() != id || format != contract.FormatSensorRecord {
				return errors.New("identity changed")
			}
			if _, _, err := tx.RawRecord(id); !errors.Is(err, ErrExpired) {
				return fmt.Errorf("expired record became raw-readable: %v", err)
			}
		}
		if len(tx.cohorts) != 1 {
			return fmt.Errorf("decoded cache count %d", len(tx.cohorts))
		}
		sp := tx.Savepoint()
		bad := bytes.Clone(frame)
		bad[len(bad)-1] ^= 1
		if err := tx.PutRaw(lifecycleCohortBucket, cohortID, bad); err != nil {
			return err
		}
		var got recordEntry
		if _, err := tx.readRecordEntry(ids[0], &got); !errors.Is(err, ErrIntegrity) {
			return errors.New("cached frame hid corruption")
		}
		tx.RollbackTo(sp)
		if _, err := tx.readRecordEntry(ids[0], &got); err != nil {
			return err
		}
		sp = tx.Savepoint()
		if err := tx.Delete(lifecycleCohortBucket, cohortID); err != nil {
			return err
		}
		if _, err := tx.readRecordEntry(ids[0], &got); !errors.Is(err, ErrIntegrity) {
			return errors.New("cached frame hid deletion")
		}
		tx.RollbackTo(sp)
		tx.DiscardReadCache()
		if len(tx.cohorts) != 0 {
			return errors.New("cache reset kept frames")
		}
		_, err := tx.readRecordEntry(ids[0], &got)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var local []string
	if err := s.EachLocalRecord(func(id string) error { local = append(local, id); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(local) != 1 || local[0] != live {
		t.Fatal("snapshot treated cohort metadata as local bytes", local)
	}
	noProblems(t, s)
}
func TestLifecycleRecordRejectsWrongContextAndNonterminalFacts(t *testing.T) {
	for _, mode := range []string{"slot", "part", "identity", "live", "missing", "broken"} {
		t.Run(mode, func(t *testing.T) {
			s := newEnv(t).open(t, nil)
			defer s.Close()
			ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
			cohortID, frame, _ := installRecordCohort(t, s, ids)
			if err := s.Update(func(tx *Tx) error {
				ref, _, err := ParseLifecycleReference(tx.GetRaw(bucketRecords, ids[0]))
				if err != nil {
					return err
				}
				switch mode {
				case "slot":
					ref.Slot = 1
				case "part":
					ref.Part = LifecycleRaw
				case "missing":
					return tx.Delete(lifecycleCohortBucket, cohortID)
				case "broken":
					bad := bytes.Clone(frame)
					bad[len(bad)-1] ^= 1
					return tx.PutRaw(lifecycleCohortBucket, cohortID, bad)
				default:
					c, err := lifecyclecohort.Decode(cohortID, frame)
					if err != nil {
						return err
					}
					var ms []lifecyclecohort.Member
					for _, r := range c.References() {
						m, err := c.Resolve(r)
						if err != nil {
							return err
						}
						ms = append(ms, m)
					}
					var e recordEntry
					if err := json.Unmarshal(ms[0].Record, &e); err != nil {
						return err
					}
					if mode == "live" {
						e.ExpiredAt = nil
					} else {
						e.Identity.Sequence++
					}
					ms[0].Record, _ = json.Marshal(e)
					id, b, _, err := lifecyclecohort.Encode(c.Source(), ms)
					if err != nil {
						return err
					}
					if err := tx.PutRaw(lifecycleCohortBucket, id, b); err != nil {
						return err
					}
					ref.CohortID = id
				}
				raw, err := EncodeLifecycleReference(ref)
				if err != nil {
					return err
				}
				return tx.PutRaw(bucketRecords, ids[0], raw)
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.View(func(tx *Tx) error { _, err := tx.MetadataRecord(ids[0]); return err }); err == nil {
				t.Fatal("invalid cohort record served")
			}
			if err := s.View(func(tx *Tx) error {
				problems, err := tx.ValidateIndexes(20)
				if err != nil {
					return err
				}
				if len(problems) == 0 {
					return errors.New("validation missed invalid cohort")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLifecycleValidationFindsOrphanFramesAndCacheIsBounded(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	var ids []string
	for i := 1; i <= maxCachedLifecycleCohorts+2; i++ {
		ids = append(ids, commitSensor(t, s, uint64(i)))
	}
	for _, id := range ids {
		installRecordCohort(t, s, []string{id})
	}
	if err := s.View(func(tx *Tx) error {
		for _, id := range ids {
			var e recordEntry
			if _, err := tx.readRecordEntry(id, &e); err != nil {
				return err
			}
			if len(tx.cohorts) > maxCachedLifecycleCohorts {
				return errors.New("cohort cache is unbounded")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.Delete(bucketRecords, ids[0]) }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		ps, err := tx.ValidateIndexes(20)
		if err != nil {
			return err
		}
		for _, p := range ps {
			if p.Check == "lifecycle_cohort" {
				return nil
			}
		}
		return errors.New("orphan cohort was invisible to validation")
	}); err != nil {
		t.Fatal(err)
	}
}
