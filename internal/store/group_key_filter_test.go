package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func keyFilterFixture(t *testing.T) (*Store, []string, []string) {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	now := time.Now().UTC()
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.MaxRecords = 1
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
	now = now.Add(2 * time.Second)
	if err := sealTestEvidenceGroups(s); err != nil {
		t.Fatal(err)
	}
	var groups []string
	if err := s.View(func(tx *Tx) error {
		for _, id := range ids {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			if g == nil || g.SealedAt == nil {
				t.Fatal("fixture group not sealed", g)
			}
			groups = append(groups, g.ID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	return s, ids, groups
}

func TestCertifiedHeadCacheRechecksRestoredHistory(t *testing.T) {
	s, ids, groups := keyFilterFixture(t)
	certifyKeyGroups(t, s, groups)
	read := func() {
		t.Helper()
		if err := s.View(func(tx *Tx) error {
			for _, id := range ids {
				facts, err := tx.RecordFacts(id)
				if err != nil {
					return err
				}
				if !facts.Found {
					t.Fatal("history change hid committed evidence")
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	read()
	before := s.GroupKeyRoutingStatistics()
	if before.HeadEntries == 0 {
		t.Fatal("test did not populate authenticated head cache")
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_cachedfilterhistory"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read()
	after := s.GroupKeyRoutingStatistics()
	if after.Fallback <= before.Fallback {
		t.Fatal("cached authentication bypassed current restore history")
	}
	certifyKeyGroups(t, s, groups)
	read()
}

func TestCertifiedPublicationAbortDoesNotPublishHeadOrCache(t *testing.T) {
	s, _, groups := keyFilterFixture(t)
	prepared, err := s.PrepareGroupKeyFilter(context.Background(), groups[0])
	if err != nil || prepared == nil {
		t.Fatal(prepared, err)
	}
	original := s.db
	s.db = abortSettlementBackend{original}
	err = s.PublishGroupKeyFilter(prepared, func(*Tx) error { return nil })
	s.db = original
	if !errors.Is(err, ErrIntegrity) {
		t.Fatal("commit failure not exercised", err)
	}
	stats := s.GroupKeyRoutingStatistics()
	if stats.Published != 0 || stats.BitmapEntries != 0 {
		t.Fatal("aborted certificate entered the committed cache", stats)
	}
	if err := s.View(func(tx *Tx) error {
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		state, _, err := native.GroupState(groups[0] + "_d")
		if len(state.KeyFilterHead) != 0 {
			t.Fatal("aborted certificate head persisted")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestKeyFilterCacheOwnsBytesAndHasEntryAndByteBounds(t *testing.T) {
	runtime := &keyFilterRuntime{}
	value := []byte{1, 2, 3}
	runtime.put("original", value)
	value[0] = 0
	if runtime.get("original")[0] != 1 {
		t.Fatal("caller mutated an immutable cached bitmap")
	}
	for i := range 5000 {
		runtime.put(fmt.Sprintf("entry-%d", i), make([]byte, 256))
	}
	if len(runtime.cache) > 4096 || runtime.bytes > keyFilterCacheBytes {
		t.Fatal("small bitmaps escaped entry bound")
	}
	for i := range 70 {
		runtime.put(fmt.Sprintf("large-%d", i), make([]byte, 1<<20))
	}
	if len(runtime.cache) > 4096 || runtime.bytes > keyFilterCacheBytes {
		t.Fatal("large bitmaps escaped byte bound")
	}
}

func TestCertifiedGroupKeysDoNotRouteByIncomingKind(t *testing.T) {
	s, _, groups := keyFilterFixture(t)
	certifyKeyGroups(t, s, groups)
	if err := s.Update(func(tx *Tx) error {
		source, err := tx.SensorSource(layoutSensor.Target, layoutSensor.Producer)
		if err != nil {
			return err
		}
		source.Kinds = []string{contract.SensorProcessExec, contract.SensorProcessExit}
		return tx.PutSensorSource(*source)
	}); err != nil {
		t.Fatal(err)
	}
	record := layoutSensorRecord(1)
	record.Kind = contract.SensorProcessExit
	record.Exit = &contract.ProcessExit{Process: record.Exec.Process, OutcomeKnown: false}
	record.Exec = nil
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{record}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var api *contract.APIError
	if len(out) != 1 || !errors.As(out[0].Err, &api) || api.Code != contract.ErrIdentityConflict {
		t.Fatal("same identity under another kind escaped conflict discovery", out)
	}
}

func TestCertifiedGroupKeysKeepSaturatedFiltersAndUntrustedMetadataSafe(t *testing.T) {
	for _, scenario := range []string{"saturated", "transplanted", "corrupt_bitmap"} {
		t.Run(scenario, func(t *testing.T) {
			s, ids, groups := keyFilterFixture(t)
			first, err := s.PrepareGroupKeyFilter(context.Background(), groups[0])
			if err != nil || first == nil {
				t.Fatal(first, err)
			}
			if scenario == "saturated" {
				for i := range first.bitmap {
					first.bitmap[i] = 255 // every key is a safe false positive
				}
				digest := sha256.Sum256(first.bitmap)
				first.head.Digest = hex.EncodeToString(digest[:])
			}
			if err := s.PublishGroupKeyFilter(first, func(*Tx) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if scenario == "transplanted" {
				if err := s.Update(func(tx *Tx) error {
					native, err := tx.nativeGroups()
					if err != nil {
						return err
					}
					original, _, err := native.GroupState(groups[0] + "_d")
					if err != nil {
						return err
					}
					other, _, err := native.GroupState(groups[1] + "_d")
					if err != nil {
						return err
					}
					return tx.btx.(catalog.GroupMembershipTx).InstallGroupKeyFilter(other, original.KeyFilterHead, first.bitmap)
				}); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "corrupt_bitmap" {
				if err := s.Update(func(tx *Tx) error {
					native, err := tx.nativeGroups()
					if err != nil {
						return err
					}
					return native.PutGroup(groups[0]+"_d", catalog.RecordKeyFilterBucket, []byte("bitmap"), []byte{0})
				}); err != nil {
					t.Fatal(err)
				}
				s.keyFilters.Store(&keyFilterRuntime{}) // require disk validation
			}
			if err := s.View(func(tx *Tx) error {
				for _, id := range ids {
					facts, err := tx.RecordFacts(id)
					if err != nil {
						return err
					}
					if !facts.Found {
						t.Fatal("unsafe membership metadata hid real evidence", scenario, id)
					}
				}
				if tx.GetRaw(bucketRecords, layoutSensorRecord(999).Identity.EvidenceID()) != nil {
					t.Fatal("false positive invented evidence")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func certifyKeyGroups(t *testing.T, s *Store, groups []string) {
	t.Helper()
	for _, id := range groups {
		p, err := s.PrepareGroupKeyFilter(context.Background(), id)
		if err != nil || p == nil {
			t.Fatal("no preparation", id, err)
		}
		if err := s.PublishGroupKeyFilter(p, func(*Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCertifiedGroupKeysKeepReadsReplayAndGlobalDuplicateDetection(t *testing.T) {
	s, ids, groups := keyFilterFixture(t)
	var before []byte
	if err := s.View(func(tx *Tx) error {
		var err error
		before, err = tx.RecordEnvelope(ids[0])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	certifyKeyGroups(t, s, groups)
	if err := s.View(func(tx *Tx) error {
		if tx.GetRaw(bucketRecords, layoutSensorRecord(999).Identity.EvidenceID()) != nil {
			t.Fatal("filter invented an absent record")
		}
		after, err := tx.RecordEnvelope(ids[0])
		if !bytes.Equal(before, after) {
			t.Fatal("routing changed authenticated bytes")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if s.keyFilters.Load().excluded.Load() == 0 {
		t.Fatal("test did not exercise negative membership")
	}
	out, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(1)}, nil)
	if err != nil || len(out) != 1 || out[0].Err != nil || !out[0].Receipt.Duplicate {
		t.Fatal("certified discovery changed exact replay", out, err)
	}
	// Deliberate misplacement through a native API must invalidate the other
	// group's certificate and synchronously expose the duplicate key.
	if err := s.Update(func(tx *Tx) error {
		raw := tx.GetRaw(bucketRecords, ids[0])
		native, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return native.PutGroup(groups[1]+"_d", bucketRecords, []byte(ids[0]), raw)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { tx.GetRaw(bucketRecords, ids[0]); return nil }); !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
		t.Fatal("membership hid misplaced duplicate", err)
	}
	if _, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(1)}, nil); !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
		t.Fatal("admission accepted a duplicate native placement", err)
	}
}

func TestCertifiedGroupPreparationRejectsMutationRestoreAndLostOwner(t *testing.T) {
	for _, change := range []string{"membership", "restore", "owner"} {
		t.Run(change, func(t *testing.T) {
			s, ids, groups := keyFilterFixture(t)
			p, err := s.PrepareGroupKeyFilter(context.Background(), groups[0])
			if err != nil || p == nil {
				t.Fatal(p, err)
			}
			ownerError := errors.New("lost certifier ownership")
			authorize := func(*Tx) error { return nil }
			switch change {
			case "membership":
				if err := s.Update(func(tx *Tx) error {
					native, err := tx.nativeGroups()
					if err != nil {
						return err
					}
					return native.PutGroup(groups[0]+"_d", bucketRecords, []byte(ids[1]), tx.GetRaw(bucketRecords, ids[1]))
				}); err != nil {
					t.Fatal(err)
				}
			case "restore":
				if err := s.Update(func(tx *Tx) error {
					_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_keyfilterrestore"})
					return err
				}); err != nil {
					t.Fatal(err)
				}
			case "owner":
				authorize = func(*Tx) error { return ownerError }
			}
			err = s.PublishGroupKeyFilter(p, authorize)
			if !errors.Is(err, catalog.ErrGroupChanged) && !errors.Is(err, ownerError) {
				t.Fatal("stale prepared coverage published", change, err)
			}
			if err := s.View(func(tx *Tx) error {
				native, err := tx.nativeGroups()
				if err != nil {
					return err
				}
				state, _, err := native.GroupState(groups[0] + "_d")
				if len(state.KeyFilterHead) != 0 {
					t.Fatal("failed certification published a head")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
