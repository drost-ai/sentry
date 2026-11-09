package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestNativeMaterializationCopiesEffectivePriorAndInvalidatesPreparedPublication(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "claimed", true: "committed"}[committed], func(t *testing.T) {
			s, id, _, p := custodyPublicationFixture(t)
			if committed {
				if err := s.Update(func(tx *Tx) error {
					return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
				}); err != nil {
					t.Fatal(err)
				}
			}
			ev := p.Members()[0].Member.EvidenceID
			original := string(envelopeOf(t, s, ev))
			var before *NativeCustody
			if err := s.View(func(tx *Tx) error { var err error; before, _, err = tx.ResolveNativeCustody(ev); return err }); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *Tx) error {
				done, err := tx.MaterializeNativeCustody(ev, func(tx *Tx, prior NativeCustody) error {
					if !reflect.DeepEqual(prior.History, before.History) || prior.State != before.State {
						t.Fatal("invented prior", prior, before)
					}
					return tx.PutLegacy(sensorCustodyBucket, ev, prior)
				})
				if !done {
					t.Fatal("not materialized")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if got := string(envelopeOf(t, s, ev)); got != original {
				t.Fatal("materialization lost raw evidence")
			}
			if err := s.View(func(tx *Tx) error {
				c, handled, err := tx.ResolveNativeCustody(ev)
				if err != nil {
					return err
				}
				if !handled || !c.Ordinary || c.State != before.State || !reflect.DeepEqual(c.History, before.History) {
					t.Fatal("detached history changed")
				}
				h, err := tx.GroupCustodySeal(id)
				if err != nil {
					return err
				}
				v, err := tx.custodyCoverage(h)
				if err != nil {
					return err
				}
				if v.Excluded != 1 || (committed && v.Committed != 2) {
					t.Fatal("wrong transfer credit", v)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if !committed {
				if err := s.Update(func(tx *Tx) error {
					return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
				}); err == nil {
					t.Fatal("stale publication stole materialized member")
				}
			}
		})
	}
}
func TestNativeMaterializationFailureCannotCommitHalfTransfer(t *testing.T) {
	s, _, _, p := custodyPublicationFixture(t)
	ev := p.Members()[0].Member.EvidenceID
	abort := errors.New("copy failure")
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.MaterializeNativeCustody(ev, func(tx *Tx, prior NativeCustody) error {
			if err := tx.PutLegacy(sensorCustodyBucket, ev, prior); err != nil {
				return err
			}
			return abort
		})
		if !errors.Is(err, abort) {
			t.Fatal(err)
		}
		return nil
	}); err == nil {
		t.Fatal("ignored copy failure committed")
	}
	if err := s.View(func(tx *Tx) error {
		c, handled, err := tx.ResolveNativeCustody(ev)
		if err != nil {
			return err
		}
		if !handled || c.Ordinary || c.State != contract.ArchivePending {
			t.Fatal("partial transfer visible")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeMaterializationOfLaterPagePreservesEarlierUnclaimedCells(t *testing.T) {
	s, id, ids := sealedMembershipFixture(t, 257)
	if err := s.SealGroupCustody(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	ev := ids[256]
	if err := s.Update(func(tx *Tx) error {
		done, err := tx.MaterializeNativeCustody(ev, func(tx *Tx, c NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, ev, c) })
		if !done {
			t.Fatal("not detached")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 256)
	if err != nil {
		t.Fatal(err)
	}
	if p == nil || len(p.Members()) != 256 || p.Members()[0].Ordinal != 1 || p.Members()[255].Ordinal != 256 {
		t.Fatal("earlier free set lost")
	}
	if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	next, err := s.PrepareCustodyClaim(context.Background(), id, contract.NewID("sg"), 256)
	if err != nil || next != nil {
		t.Fatal("excluded last page was granted again", err)
	}
}

func TestNativeMaterializationRejectsWrongCommitClockAndNativeCustodyPlacement(t *testing.T) {
	for _, kind := range []string{"missing-time", "changed-time", "aliased-time", "native-placement"} {
		t.Run(kind, func(t *testing.T) {
			s, id, _, p := custodyPublicationFixture(t)
			if err := s.Update(func(tx *Tx) error {
				return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
			}); err != nil {
				t.Fatal(err)
			}
			ev := p.Members()[0].Member.EvidenceID
			err := s.Update(func(tx *Tx) error {
				_, err := tx.MaterializeNativeCustody(ev, func(tx *Tx, c NativeCustody) error {
					switch kind {
					case "missing-time":
						c.CommittedAt = nil
					case "changed-time":
						at := c.CommittedAt.Add(time.Hour)
						c.CommittedAt = &at
					case "aliased-time":
						*c.CommittedAt = c.CommittedAt.Add(time.Hour)
					case "native-placement":
						restore, err := tx.RouteGroup(id+"_d", sensorCustodyBucket)
						if err != nil {
							return err
						}
						defer restore()
						return tx.Put(sensorCustodyBucket, ev, c)
					}
					return tx.PutLegacy(sensorCustodyBucket, ev, c)
				})
				return err
			})
			if err == nil {
				t.Fatal("invalid detached prior accepted", kind)
			}
		})
	}
}

func TestNativeMaterializationCallbackCannotRemoveCopiedRawOrRecord(t *testing.T) {
	for _, bucket := range []string{bucketRecords, bucketEnvelopes, bucketSensorObs} {
		t.Run(bucket, func(t *testing.T) {
			s, _, _, p := custodyPublicationFixture(t)
			id := p.Members()[0].Member.EvidenceID
			before := string(envelopeOf(t, s, id))
			err := s.Update(func(tx *Tx) error {
				_, err := tx.MaterializeNativeCustody(id, func(tx *Tx, c NativeCustody) error {
					if err := tx.PutLegacy(sensorCustodyBucket, id, c); err != nil {
						return err
					}
					return tx.Delete(bucket, id)
				})
				return err
			})
			if err == nil {
				t.Fatal("partial copied state was excluded", bucket)
			}
			if after := string(envelopeOf(t, s, id)); after != before {
				t.Fatal("failed copy changed original bytes")
			}
		})
	}
}

func TestNativeQuarantineRejectsInventedLossHistory(t *testing.T) {
	for _, kind := range []string{"state", "revision", "future-time", "segment", "reason"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _, p := custodyPublicationFixture(t)
			id := p.Members()[0].Member.EvidenceID
			if err := s.Update(func(tx *Tx) error {
				raw := append([]byte(nil), tx.GetRaw(bucketEnvelopes, id)...)
				raw[len(raw)-1] ^= 1
				return tx.PutRaw(bucketEnvelopes, id, raw)
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *Tx) error {
				_, err := tx.QuarantineNativeCustody(id, func(tx *Tx, c NativeCustody) error {
					last := contract.CustodyRevision{Revision: len(c.History) + 1, State: contract.ArchiveLost, Transition: contract.CustodyLost, At: s.Now(), SegmentID: c.SegmentID, Reason: "positively corrupt local bytes"}
					switch kind {
					case "state":
						last.State = contract.ArchiveCommitted
					case "revision":
						last.Revision++
					case "future-time":
						last.At = last.At.Add(time.Hour)
					case "segment":
						last.SegmentID = "other"
					case "reason":
						last.Reason = ""
					}
					c.State = contract.ArchiveLost
					c.History = append(c.History, last)
					return tx.PutLegacy(sensorCustodyBucket, id, c)
				})
				if err == nil {
					t.Fatal("invented loss revision accepted", kind)
				}
				return nil
			}); err == nil {
				t.Fatal("ignored bad loss history committed", kind)
			}
			if err := s.View(func(tx *Tx) error {
				c, _, err := tx.ResolveNativeCustody(id)
				if err == nil && (c.Ordinary || c.State != contract.ArchivePending) {
					t.Fatal("failed loss transfer changed native authority", c)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
