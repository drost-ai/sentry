package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func independentMaterializedFixture(t *testing.T, committed bool) (*Store, string, string) {
	t.Helper()
	s, g, _, p := custodyPublicationFixture(t)
	if committed {
		if err := s.Update(func(tx *Tx) error {
			return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
	}
	return s, g, p.Members()[0].Member.EvidenceID
}
func TestIndependentNativeMaterializeRejectsBrokenCallbacks(t *testing.T) {
	for _, scenario := range []string{"missing_committed_at", "aliased_committed_at", "native_custody_placement", "drop_copied_envelope", "delete_detached_record"} {
		t.Run(scenario, func(t *testing.T) {
			s, g, id := independentMaterializedFixture(t, true)
			err := s.Update(func(tx *Tx) error {
				_, err := tx.MaterializeNativeCustody(id, func(tx *Tx, c NativeCustody) error {
					switch scenario {
					case "missing_committed_at":
						c.CommittedAt = nil
					case "aliased_committed_at":
						if c.CommittedAt == nil {
							t.Fatal("fixture missing commitment")
						}
						*c.CommittedAt = c.CommittedAt.Add(time.Second)
					case "native_custody_placement":
						restore, e := tx.RouteGroup(g+"_d", sensorCustodyBucket)
						if e != nil {
							return e
						}
						defer restore()
						return tx.Put(sensorCustodyBucket, id, c)
					}
					if err := tx.PutLegacy(sensorCustodyBucket, id, c); err != nil {
						return err
					}
					switch scenario {
					case "drop_copied_envelope":
						return tx.Delete(bucketEnvelopes, id)
					case "delete_detached_record":
						return tx.Delete(bucketRecords, id)
					}
					return nil
				})
				return err
			})
			if err == nil {
				var resolutionErr, envelopeErr error
				_ = s.View(func(tx *Tx) error {
					_, _, resolutionErr = tx.ResolveNativeCustody(id)
					_, envelopeErr = tx.RecordEnvelope(id)
					return nil
				})
				t.Fatalf("BROKEN callback committed: %s; later custody resolve=%v; envelope=%v", scenario, resolutionErr, envelopeErr)
			}
		})
	}
}
func TestIndependentNativeMaterializePoisonControls(t *testing.T) {
	for _, scenario := range []string{"noop", "ignored_error", "recovered_panic", "ignored_reentry"} {
		t.Run(scenario, func(t *testing.T) {
			s, _, id := independentMaterializedFixture(t, false)
			sentinel := errors.New("materialize abort")
			err := s.Update(func(tx *Tx) (result error) {
				defer func() {
					if recover() != nil {
						result = nil
					}
				}()
				_, _ = tx.MaterializeNativeCustody(id, func(tx *Tx, c NativeCustody) error {
					if scenario == "noop" {
						return nil
					}
					if err := tx.PutLegacy(sensorCustodyBucket, id, c); err != nil {
						return err
					}
					switch scenario {
					case "ignored_error":
						return sentinel
					case "recovered_panic":
						panic("after copy")
					case "ignored_reentry":
						_, _ = tx.MaterializeNativeCustody(id, func(*Tx, NativeCustody) error { return nil })
					}
					return nil
				})
				return nil
			})
			if err == nil {
				t.Fatal("ignored/recovered failure committed", scenario)
			}
			if err := s.View(func(tx *Tx) error {
				c, handled, e := tx.ResolveNativeCustody(id)
				if e != nil {
					return e
				}
				if !handled || c.Ordinary {
					t.Fatal("half transfer visible")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIndependentNativeMaterializePreservesCustodyAfterHooks(t *testing.T) {
	s, _, id := independentMaterializedFixture(t, true)
	s.AddGroupExceptionCopied(func(tx *Tx, got string) error { return tx.Delete(sensorCustodyBucket, got) })
	err := s.Update(func(tx *Tx) error {
		_, err := tx.MaterializeNativeCustody(id, func(tx *Tx, c NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, id, c) })
		return err
	})
	if err == nil {
		t.Fatal("extraction hook deleted validated custody yet exclusion committed")
	}
}
func TestIndependentNativeMaterializeConsumesExhaustedReadyQueue(t *testing.T) {
	s, g, ids := sealedMembershipFixture(t, 1)
	if err := s.SealGroupCustody(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.MaterializeNativeCustody(ids[0], func(tx *Tx, c NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, ids[0], c) })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ready, err := s.NativeCustodyQueueGroups(context.Background(), false, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(ready) != 0 {
		p, err := s.PrepareCustodyClaim(context.Background(), g, "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa", 256)
		t.Fatalf("exhausted group remains ready:groups=%d,claim=%v,err=%v", len(ready), p, err)
	}
}
func independentSharedNativeFixture(t *testing.T) (*Store, string, string, string) {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var row recordEntry
	var cipher []byte
	if err := s.View(func(tx *Tx) error {
		_, err := tx.readRecordEntry(id, &row)
		cipher = append([]byte(nil), tx.GetRaw(bucketEnvelopes, id)...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p, err := s.prepareSharedFile(row.Target, []sharedCipherMember{{EvidenceID: id, Ciphertext: cipher}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.release()
	if err := s.Update(func(tx *Tx) error { return tx.putSharedRecord(row, &preparedSharedSlot{file: p, index: 0}) }); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	for range 2 {
		if err := s.Update(func(tx *Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SealGroupCustody(context.Background(), row.Group); err != nil {
		t.Fatal(err)
	}
	return s, row.Group, id, p.facts.ID
}
func TestIndependentNativeMaterializeSharedReference(t *testing.T) {
	for _, bad := range []bool{false, true} {
		t.Run(map[bool]string{false: "preserve", true: "callback_deletes_resource"}[bad], func(t *testing.T) {
			s, _, id, file := independentSharedNativeFixture(t)
			var rev uint64
			if err := s.View(func(tx *Tx) error {
				var row sharedFileRow
				_, err := tx.Get(bucketSharedFiles, file, &row)
				rev = row.Revision
				return err
			}); err != nil {
				t.Fatal(err)
			}
			err := s.Update(func(tx *Tx) error {
				_, err := tx.MaterializeNativeCustody(id, func(tx *Tx, c NativeCustody) error {
					if err := tx.PutLegacy(sensorCustodyBucket, id, c); err != nil {
						return err
					}
					if bad {
						return tx.Delete(bucketSharedFiles, file)
					}
					return nil
				})
				return err
			})
			if bad {
				if err == nil {
					t.Fatal("copied shared pointer survived but callback deleted its resource row")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.View(func(tx *Tx) error {
				var row recordEntry
				_, err := tx.readRecordEntry(id, &row)
				if err != nil {
					return err
				}
				if row.Group != "" || row.SharedEnvelope == nil || row.SharedEnvelope.FileID != file {
					t.Fatal("shared reference changed")
				}
				var resource sharedFileRow
				_, err = tx.Get(bucketSharedFiles, file, &resource)
				if err != nil {
					return err
				}
				if resource.Revision != rev+1 {
					t.Fatal("shared collection revision not invalidated")
				}
				_, err = tx.RecordEnvelope(id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIndependentNativeMaterializeSparseCellAndStalePublication(t *testing.T) {
	t.Run("sparse_later_cell", func(t *testing.T) {
		s, g, ids := sealedMembershipFixture(t, 257)
		if err := s.SealGroupCustody(context.Background(), g); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *Tx) error {
			_, err := tx.MaterializeNativeCustody(ids[256], func(tx *Tx, c NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, ids[256], c) })
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.View(func(tx *Tx) error {
			h, err := tx.GroupCustodySeal(g)
			if err != nil {
				return err
			}
			v, err := tx.custodyCoverage(h)
			if err != nil {
				return err
			}
			if v.NextCell != 0 || v.CellsCreated != 0 || v.Allocated[0] != 2 {
				t.Fatalf("sparse state initialized predecessors: %+v", v)
			}
			var cell groupCoverageCell
			found, err := tx.coverageGet(g, coverageCellKey(g, 0), &cell)
			if err != nil {
				return err
			}
			if found {
				t.Fatal("unnecessary preceding cell written")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		p, err := s.PrepareCustodyClaim(context.Background(), g, "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa", 256)
		if err != nil {
			t.Fatal(err)
		}
		if p == nil || len(p.Members()) != 256 {
			t.Fatal("earlier members lost")
		}
		if err := s.Update(func(tx *Tx) error { return tx.ApplyCustodyClaim(p, func(*Tx) error { return nil }) }); err != nil {
			t.Fatal(err)
		}
		next, err := s.PrepareCustodyClaim(context.Background(), g, "sg_bbbbbbbbbbbbbbbbbbbbbbbbbb", 256)
		if err != nil || next != nil {
			t.Fatal("excluded tail regranted", err)
		}
		ready, err := s.NativeCustodyQueueGroups(context.Background(), false, 1)
		if err != nil || len(ready) != 0 {
			t.Fatal("exhausted sparse group remains queued", err)
		}
	})
	t.Run("old_publication", func(t *testing.T) {
		s, g, _, p := custodyPublicationFixture(t)
		id := p.Members()[0].Member.EvidenceID
		if err := s.Update(func(tx *Tx) error {
			_, err := tx.MaterializeNativeCustody(id, func(tx *Tx, c NativeCustody) error { return tx.PutLegacy(sensorCustodyBucket, id, c) })
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(func(tx *Tx) error {
			return tx.ApplyCustodyPublication(p, func(*Tx, CustodyObjectProof) error { return nil }, func(*Tx, time.Time) error { return nil })
		}); err == nil {
			t.Fatal("prepared publication crossed exclusion")
		}
		if err := s.View(func(tx *Tx) error {
			h, err := tx.GroupCustodySeal(g)
			if err != nil {
				return err
			}
			v, err := tx.custodyCoverage(h)
			if err != nil {
				return err
			}
			if v.Excluded != 1 || v.Committed != 0 {
				t.Fatal("stale publication got credit", v)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
